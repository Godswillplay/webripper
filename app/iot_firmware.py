"""Firmware image unpacking + update-image checks (provided data only).

Bounded, in-memory listing analysis of firmware/update artifacts the
operator already has: zip/tar update packages, cpio initramfs (optionally
gzip/xz/bzip2 wrapped), squashfs and other embedded filesystems located
by magic at an offset, legacy uImage headers, Android boot / vbmeta,
FIT/DTB and TRX headers.  Nothing is extracted to disk, executed or
flashed; archive members are read in memory under member-count,
per-member, total-expanded and compression-ratio caps (archive-bomb
safe, following :mod:`app.ingest` patterns), unsafe member names and
link/device members are refused rather than followed, and nesting is
depth- and budget-bounded.

Update-image signature posture is assessed from what the package itself
carries -- signature members/fields, manifest hash algorithm,
verify/anti-rollback flags, cleartext update URLs -- never by claiming
a signature cryptographically verified.  Findings are ``observed``
tier; secret values never reach evidence (member contents are routed
through the iot_ot lane's redacting analysers).
"""
from __future__ import annotations

import bz2
import hashlib
import io
import json
import lzma
import posixpath
import re
import struct
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .ingest import is_safe_member_name
from .models import Finding, Severity

MAX_IMAGE_BYTES = 64 * 1024 * 1024
MAX_MEMBERS = 5000
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_TOTAL_EXPANDED = 64 * 1024 * 1024
MAX_RATIO = 200
MAX_DEPTH = 3
MAX_ANALYZED_MEMBERS = 300
MAX_TEXT_MEMBER_BYTES = 1024 * 1024
MAX_FINDINGS = 1000
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "iot_ot"

_SIGNATURE_SUFFIXES = (".sig", ".sign", ".p7s", ".p7m", ".cms", ".asc",
                       ".sigstore", ".minisig")
_CERT_SUFFIXES = (".pem", ".crt", ".cer", ".der", ".x509")
_FIRMWARE_MEMBER_RE = re.compile(
    r"(?i)(^|/)(rootfs|kernel|uimage|zimage|vmlinux|boot|system|vendor|"
    r"firmware|fw|update|upgrade|image|payload|initramfs|ramdisk|"
    r"squashfs|dtb|fit|vbmeta|recovery|ota)([._/-]|$)")
_MANIFEST_NAMES = {"manifest.json", "manifest.yaml", "manifest.yml",
                   "update.json", "ota.json", "firmware.json",
                   "metadata.json", "sw-description", "manifest.txt"}
_WEAK_HASHES = {"md5", "sha1", "sha-1", "crc32", "crc", "adler32", "none"}
_STRONG_HASHES = {"sha256", "sha-256", "sha384", "sha512", "sha3-256",
                  "blake2b", "blake2s"}


def _finding(sev: Severity, kind: str, title: str, description: str, *,
             evidence: str = "", confidence: str = "LIKELY",
             file_path: str = "", remediation: str = "",
             **meta: Any) -> Finding:
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind, "check_id": kind}
    metadata.update(meta)
    return Finding(
        severity=sev, category=CATEGORY, title=title[:200],
        description=description[:600],
        evidence=str(evidence or "")[:EVIDENCE_CHARS],
        file_path=file_path, confidence=confidence, metadata=metadata,
        tier=TIER,
        remediation=remediation or (
            "Confirm against the vendor update design; this is an "
            "observation from the provided image, not a live "
            "verification."))


@dataclass
class FirmwareResult:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    members: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "errors": list(self.errors),
            "members": list(self.members),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata}
                for f in self.findings],
        }


class _Budget:
    """Shared expansion budget across nested archives."""

    def __init__(self) -> None:
        self.expanded = 0
        self.members = 0
        self.analyzed = 0
        self.nested = 0
        self.max_depth = 0
        self.refused = 0
        self.bomb = False


# --------------------------------------------------------------------------
# Embedded filesystem / header magic scan
# --------------------------------------------------------------------------

# (type, magic, alignment hint) -- located by bounded search.
_MAGICS: Tuple[Tuple[str, bytes], ...] = (
    ("squashfs", b"hsqs"),
    ("squashfs", b"sqsh"),
    ("ubi", b"UBI#"),
    ("ubifs", b"\x31\x18\x10\x06"),
    ("cramfs", b"\x45\x3d\xcd\x28"),
    ("jffs2", b"\x85\x19"),
    ("android-boot", b"ANDROID!"),
    ("vbmeta", b"AVB0"),
    ("fit-dtb", b"\xd0\x0d\xfe\xed"),
    ("trx", b"HDR0"),
    ("cpio", b"070701"),
    ("cpio", b"070702"),
    ("gzip", b"\x1f\x8b\x08"),
    ("xz", b"\xfd7zXZ\x00"),
)


def scan_embedded(data: bytes) -> List[Dict[str, Any]]:
    """Locate embedded filesystem/header magics (bounded, first hits)."""
    found: List[Dict[str, Any]] = []
    seen_types: Dict[str, int] = {}
    for fs_type, magic in _MAGICS:
        start = 0
        hits = 0
        while hits < 4:
            offset = data.find(magic, start)
            if offset < 0:
                break
            # jffs2 magic is 2 bytes: only credible at eraseblock-ish
            # alignment with a plausible node type following.
            if fs_type == "jffs2" and offset % 4:
                start = offset + 1
                continue
            entry: Dict[str, Any] = {"type": fs_type, "offset": offset}
            if fs_type == "squashfs":
                entry.update(_squashfs_superblock(data, offset, magic))
            found.append(entry)
            seen_types[fs_type] = seen_types.get(fs_type, 0) + 1
            hits += 1
            start = offset + len(magic)
    # ext2/3/4 superblock magic lives 1080 bytes into the filesystem.
    start = 0
    while len(found) < 64:
        offset = data.find(b"\x53\xef", start)
        if offset < 0:
            break
        if offset >= 1080:
            found.append({"type": "ext", "offset": offset - 1080})
            break
        start = offset + 1
    found.sort(key=lambda e: e["offset"])
    return found[:64]


def _squashfs_superblock(data: bytes, offset: int,
                         magic: bytes) -> Dict[str, Any]:
    """Parse a squashfs superblock (either endianness by magic)."""
    endian = "<" if magic == b"hsqs" else ">"
    info: Dict[str, Any] = {}
    if offset + 96 > len(data):
        info["truncated"] = True
        return info
    try:
        fields = struct.unpack_from(endian + "IIIIIHHHHHHQQQQQQQQ",
                                    data, offset)
    except struct.error:
        return info
    (_magic, inodes, _mkfs_time, block_size, fragments, compression,
     _block_log, _flags, _no_ids, major, minor, _root,
     bytes_used) = fields[:13]
    compressors = {1: "zlib", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4",
                   6: "zstd"}
    info.update({
        "inodes": inodes, "block_size": block_size,
        "fragments": fragments,
        "compression": compressors.get(compression, str(compression)),
        "version": f"{major}.{minor}", "bytes_used": bytes_used,
    })
    if bytes_used and offset + bytes_used > len(data):
        info["truncated"] = True
    return info


# --------------------------------------------------------------------------
# Archive member listing (zip / tar / cpio), bomb-safe, nothing extracted
# --------------------------------------------------------------------------

@dataclass
class _Member:
    name: str
    size: int
    mode: Optional[int] = None
    type: str = "file"           # file/dir/symlink/hardlink/device/other
    link_target: str = ""
    data: Optional[bytes] = None
    refused: str = ""


def _check_member(member: _Member, budget: _Budget, findings: List[Finding],
                  source: str, compressed_size: int = 0) -> bool:
    """Apply safety/budget gates; True if content may be read."""
    budget.members += 1
    if budget.members > MAX_MEMBERS:
        budget.refused += 1
        member.refused = "member count cap"
        budget.bomb = True
        return False
    name = member.name
    unsafe = not is_safe_member_name(name)
    if member.type in ("symlink", "hardlink"):
        target = member.link_target or ""
        if target.startswith(("/", "\\")) or ".." in target.split("/"):
            unsafe = True
            member.refused = "link target escapes image root"
        else:
            member.refused = "link member not followed"
        budget.refused += 1
        if unsafe:
            findings.append(_finding(
                Severity.HIGH, "firmware-unsafe-archive-member",
                f"Unsafe link member in firmware archive: {name}",
                f"Member {name} is a {member.type} to "
                f"{target[:80]!r}; extracting it naively can write "
                "outside the image root or expose host files.",
                evidence=f"{name} -> {target[:80]}",
                file_path=source))
        return False
    if member.type in ("device", "other"):
        member.refused = f"{member.type} member refused"
        budget.refused += 1
        return False
    if unsafe:
        member.refused = "unsafe member path"
        budget.refused += 1
        findings.append(_finding(
            Severity.HIGH, "firmware-unsafe-archive-member",
            f"Unsafe member path in firmware archive: {name}",
            f"Member path {name!r} is absolute or traverses upward; "
            "a naive extractor (or the device updater) would write "
            "outside the intended root.",
            evidence=name[:200], file_path=source))
        return False
    if member.size > MAX_MEMBER_BYTES:
        member.refused = "member size cap"
        budget.refused += 1
        budget.bomb = True
        return False
    if (compressed_size > 0 and member.size > 1024 * 1024
            and member.size > MAX_RATIO * compressed_size):
        member.refused = "compression ratio cap"
        budget.refused += 1
        budget.bomb = True
        return False
    if budget.expanded + max(member.size, 0) > MAX_TOTAL_EXPANDED:
        member.refused = "total expanded cap"
        budget.refused += 1
        budget.bomb = True
        return False
    return True


def _list_zip(data: bytes, budget: _Budget, findings: List[Finding],
              source: str) -> List[_Member]:
    members: List[_Member] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        findings.append(_finding(
            Severity.MEDIUM, "firmware-corrupt-image-header",
            "Firmware zip archive is unreadable/corrupt",
            f"Provided image {source} claims zip structure but the "
            f"central directory cannot be parsed ({exc}).",
            evidence=str(exc)[:200], confidence="POSSIBLE",
            file_path=source))
        return members
    for info in infos[:MAX_MEMBERS + 1]:
        mode = (info.external_attr >> 16) & 0xFFFF
        kind_bits = mode & 0o170000
        mtype = "dir" if info.is_dir() else (
            "symlink" if kind_bits == 0o120000 else "file")
        member = _Member(name=info.filename, size=info.file_size,
                         mode=mode or None, type=mtype)
        if mtype == "symlink":
            try:
                member.link_target = zf.read(info)[:512].decode(
                    "utf-8", "ignore")
            except (OSError, RuntimeError, zipfile.BadZipFile):
                member.link_target = ""
        if mtype != "dir" and _check_member(
                member, budget, findings, source, info.compress_size):
            try:
                with zf.open(info, "r") as fh:
                    payload = fh.read(MAX_MEMBER_BYTES + 1)
            except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                member.refused = f"unreadable: {exc}"[:120]
                budget.refused += 1
                members.append(member)
                continue
            if len(payload) > MAX_MEMBER_BYTES:
                member.refused = "member size cap (actual)"
                budget.refused += 1
                budget.bomb = True
            else:
                member.data = payload
                budget.expanded += len(payload)
        members.append(member)
    return members


def _list_tar(data: bytes, budget: _Budget, findings: List[Finding],
              source: str) -> List[_Member]:
    members: List[_Member] = []
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
        infos = tf.getmembers()
    except (tarfile.TarError, OSError, EOFError) as exc:
        findings.append(_finding(
            Severity.MEDIUM, "firmware-corrupt-image-header",
            "Firmware tar archive is unreadable/corrupt",
            f"Provided image {source} claims tar structure but cannot "
            f"be parsed ({exc}).",
            evidence=str(exc)[:200], confidence="POSSIBLE",
            file_path=source))
        return members
    for info in infos[:MAX_MEMBERS + 1]:
        if info.isdir():
            mtype = "dir"
        elif info.issym():
            mtype = "symlink"
        elif info.islnk():
            mtype = "hardlink"
        elif info.isdev() or info.isfifo():
            mtype = "device"
        elif info.isfile():
            mtype = "file"
        else:
            mtype = "other"
        member = _Member(name=info.name, size=max(info.size, 0),
                         mode=info.mode, type=mtype,
                         link_target=info.linkname or "")
        # tarfile already decompressed the stream; ratio guard uses the
        # whole-archive size as the compressed base.
        if mtype == "file" and _check_member(
                member, budget, findings, source, len(data)):
            try:
                fh = tf.extractfile(info)
                payload = fh.read(MAX_MEMBER_BYTES + 1) if fh else b""
            except (OSError, tarfile.TarError) as exc:
                member.refused = f"unreadable: {exc}"[:120]
                budget.refused += 1
                members.append(member)
                continue
            if len(payload) > MAX_MEMBER_BYTES:
                member.refused = "member size cap (actual)"
                budget.refused += 1
                budget.bomb = True
            else:
                member.data = payload
                budget.expanded += len(payload)
        elif mtype != "file":
            _check_member(member, budget, findings, source)
        members.append(member)
    return members


def _list_cpio(data: bytes, budget: _Budget, findings: List[Finding],
               source: str) -> List[_Member]:
    """newc/crc cpio listing; headers are hex ASCII, 4-byte padded."""
    members: List[_Member] = []
    offset = 0
    while offset + 110 <= len(data) and len(members) <= MAX_MEMBERS:
        header = data[offset:offset + 110]
        if header[:6] not in (b"070701", b"070702"):
            break
        try:
            fields = [int(header[6 + i * 8:14 + i * 8], 16)
                      for i in range(13)]
        except ValueError:
            findings.append(_finding(
                Severity.MEDIUM, "firmware-corrupt-image-header",
                "cpio header in firmware image is corrupt",
                f"Provided image {source} has a cpio header with "
                "non-hex fields; the initramfs listing cannot be "
                "trusted past this point.",
                evidence=f"offset {offset}", confidence="POSSIBLE",
                file_path=source))
            break
        (_ino, mode, _uid, _gid, _nlink, _mtime, filesize, _major,
         _minor, _rmajor, _rminor, namesize, _check) = fields
        if namesize <= 0 or namesize > 4096 or filesize > MAX_IMAGE_BYTES:
            findings.append(_finding(
                Severity.MEDIUM, "firmware-corrupt-image-header",
                "cpio entry in firmware image has implausible sizes",
                f"Provided image {source} declares namesize="
                f"{namesize} filesize={filesize}; refused as corrupt "
                "or hostile.",
                evidence=f"offset {offset}", confidence="POSSIBLE",
                file_path=source))
            break
        name_start = offset + 110
        name = data[name_start:name_start + namesize - 1].decode(
            "utf-8", "ignore")
        data_start = name_start + namesize
        data_start += (-(110 + namesize)) % 4
        payload = data[data_start:data_start + filesize]
        offset = data_start + filesize + ((-filesize) % 4)
        if name == "TRAILER!!!":
            break
        kind_bits = mode & 0o170000
        mtype = ("dir" if kind_bits == 0o040000 else
                 "symlink" if kind_bits == 0o120000 else
                 "device" if kind_bits in (0o020000, 0o060000, 0o010000)
                 else "file")
        member = _Member(name=name, size=filesize, mode=mode, type=mtype)
        if mtype == "symlink":
            member.link_target = payload[:512].decode("utf-8", "ignore")
        if mtype == "file" and _check_member(
                member, budget, findings, source):
            if len(payload) < filesize:
                member.refused = "truncated member"
                budget.refused += 1
                findings.append(_finding(
                    Severity.MEDIUM, "firmware-truncated-image",
                    f"cpio member truncated in firmware image: {name}",
                    f"Member {name} declares {filesize} bytes but the "
                    "image ends early.",
                    evidence=name[:200], file_path=source))
            else:
                member.data = payload
                budget.expanded += len(payload)
        elif mtype != "file":
            _check_member(member, budget, findings, source)
        members.append(member)
    return members


def _decompress_bounded(data: bytes) -> Optional[Tuple[str, bytes]]:
    """gzip/xz/bzip2 wrapper -> (kind, bounded decompressed bytes)."""
    try:
        if data[:3] == b"\x1f\x8b\x08":
            obj = zlib.decompressobj(31)
            kind = "gzip"
        elif data[:6] == b"\xfd7zXZ\x00":
            obj = lzma.LZMADecompressor()
            kind = "xz"
        elif data[:3] == b"BZh":
            obj = bz2.BZ2Decompressor()
            kind = "bzip2"
        else:
            return None
        out = obj.decompress(data, MAX_TOTAL_EXPANDED + 1)
    except (zlib.error, lzma.LZMAError, OSError):
        return None
    return kind, out


# --------------------------------------------------------------------------
# Manifest / update-signature posture
# --------------------------------------------------------------------------

def _manifest_fields(members: Sequence[_Member]) -> Dict[str, Any]:
    fields: Dict[str, Any] = {}
    for member in members:
        base = posixpath.basename(member.name).lower()
        if base not in _MANIFEST_NAMES or member.data is None:
            continue
        text = member.data[:MAX_TEXT_MEMBER_BYTES].decode(
            "utf-8", "ignore")
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            doc = None
        if isinstance(doc, dict):
            stack = [doc]
            seen = 0
            while stack and seen < 500:
                node = stack.pop()
                seen += 1
                for key, value in node.items():
                    fields.setdefault(str(key).lower(), value)
                    if isinstance(value, dict):
                        stack.append(value)
        else:
            for line in text.splitlines()[:500]:
                m = re.match(r"\s*([\w.-]+)\s*[:=]\s*(\S+)", line)
                if m:
                    fields.setdefault(m.group(1).lower(),
                                      m.group(2).strip("'\""))
    return fields


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in (
        "true", "1", "yes", "on", "enabled")


def _falsy(value: Any) -> bool:
    if isinstance(value, bool):
        return not value
    return str(value or "").strip().lower() in (
        "false", "0", "no", "off", "disabled", "none")


def _update_posture(members: Sequence[_Member], source: str,
                    fmt: str) -> Tuple[List[Finding], Dict[str, Any]]:
    findings: List[Finding] = []
    fields = _manifest_fields(members)
    names = [m.name for m in members]
    signature_members = [n for n in names if n.lower().endswith(
        _SIGNATURE_SUFFIXES)]
    cert_members = [n for n in names if n.lower().endswith(_CERT_SUFFIXES)]
    firmware_context = bool(
        fields.get("firmware_version") or fields.get("firmware")
        or fields.get("model") and fields.get("version")
        or any(_FIRMWARE_MEMBER_RE.search(n) for n in names)
        or re.search(r"(?i)(firmware|update|upgrade|ota|\.fw$|\.upd$)",
                     source or ""))
    info: Dict[str, Any] = {
        "firmware_context": firmware_context,
        "signature_members": signature_members[:10],
        "certificate_members": cert_members[:10],
        "manifest_fields": sorted(fields)[:40],
    }
    if not firmware_context:
        return findings, info

    signature_field = any(
        fields.get(k) for k in ("signature", "sign", "signed_by",
                                "signature_file", "sig"))
    verify_off = any(
        _falsy(fields[k]) for k in fields
        if re.search(r"(verify|signature|signing)", k)
        and k not in ("signature", "signature_file"))
    allow_unsigned = any(
        _truthy(fields[k]) for k in fields if "allow_unsigned" in k)
    if verify_off or allow_unsigned:
        findings.append(_finding(
            Severity.CRITICAL, "unsigned-update",
            "Firmware update signature verification disabled",
            f"Provided update package {source} disables signature "
            "verification (or allows unsigned images) in its "
            "manifest.",
            evidence="verify/allow_unsigned flag in manifest",
            file_path=source,
            remediation="Require signed firmware with a pinned vendor "
                        "key and anti-rollback protection."))
    elif not signature_members and not signature_field:
        findings.append(_finding(
            Severity.HIGH, "firmware-unsigned-update-image",
            "No signature found in firmware update image",
            f"Provided update image {source} ({fmt}) carries no "
            "signature member or manifest signature field; if the "
            "device accepts it as-is, anyone able to reach the update "
            "path can install arbitrary firmware. (A signature "
            "appended outside the container would not be visible "
            "here -- confirm against the vendor format.)",
            evidence=f"members={len(names)} signature_members=0",
            confidence="POSSIBLE", file_path=source,
            remediation="Sign update images and verify against a "
                        "pinned vendor key on-device before install."))

    hash_algo = str(fields.get("hash_algorithm")
                    or fields.get("checksum_algorithm")
                    or fields.get("digest_algorithm") or "").lower()
    checksum_field = any(k in fields for k in (
        "checksum", "crc32", "md5", "sha1", "digest", "hash"))
    if hash_algo in _WEAK_HASHES or (
            checksum_field and not signature_members
            and not signature_field and hash_algo not in _STRONG_HASHES):
        findings.append(_finding(
            Severity.HIGH, "firmware-weak-update-integrity",
            "Firmware update integrity relies on a weak checksum/hash",
            f"Provided update package {source} declares "
            f"hash/checksum algorithm {hash_algo or '(unspecified)'}"
            " without a signature; CRC/MD5/SHA-1 checksums detect "
            "corruption, not tampering.",
            evidence=f"hash_algorithm={hash_algo or 'unspecified'}",
            file_path=source,
            remediation="Use a signature over a SHA-256+ digest; "
                        "checksums are not authenticity."))
    info["hash_algorithm"] = hash_algo

    downgrade = any(
        _truthy(fields[k]) for k in fields
        if re.search(r"(allow_downgrade|downgrade_allowed|"
                     r"rollback_allowed)", k)) or any(
        _falsy(fields[k]) for k in fields
        if re.search(r"(anti[_-]?rollback|rollback_protection|"
                     r"version_check)", k))
    if downgrade:
        findings.append(_finding(
            Severity.HIGH, "firmware-downgrade-allowed",
            "Firmware downgrade / rollback allowed by update manifest",
            f"Provided update package {source} permits installing "
            "older firmware; an attacker can roll a patched device "
            "back to a known-vulnerable version.",
            evidence="allow_downgrade/anti_rollback flag in manifest",
            file_path=source,
            remediation="Enforce monotonic version / anti-rollback "
                        "counters in the bootloader."))
    for key, value in fields.items():
        if re.search(r"(update|ota|firmware|upgrade)[_-]?(url|server|"
                     r"host)", key) and isinstance(value, str) and \
                value.lower().startswith(("http://", "tftp://",
                                          "ftp://")):
            findings.append(_finding(
                Severity.HIGH, "cleartext-update-channel",
                "Firmware update fetched over cleartext channel",
                f"Provided update manifest {source} fetches firmware "
                f"via {value.split('://')[0]}://, exposing updates "
                "to interception/substitution on the path.",
                evidence=f"{key}={value.split('://')[0]}://"
                         "[redacted-host]/...",
                file_path=source))
            break
    return findings, info


# --------------------------------------------------------------------------
# Member content routing (through the iot_ot lane's redacting analysers)
# --------------------------------------------------------------------------

def _inventory_path(name: str) -> str:
    path = name.replace("\\", "/").lstrip("./")
    parts = [p for p in path.split("/") if p]
    if parts and parts[0] in ("rootfs", "squashfs-root", "image",
                              "firmware", "update"):
        parts = parts[1:]
    return "/" + "/".join(parts)


def _analyze_members(members: Sequence[_Member], budget: _Budget,
                     source: str, depth: int) -> List[Finding]:
    from . import iot_ot  # lazy: iot_ot imports this module
    findings: List[Finding] = []
    inventory = [{
        "path": _inventory_path(m.name),
        "mode": m.mode if m.mode is not None else "",
        "type": m.type,
        "symlink_target": m.link_target,
        "size": m.size,
    } for m in members if m.type != "dir"]
    if inventory:
        findings += iot_ot.analyze_firmware_inventory(
            inventory, source=source)
    for member in members:
        if member.data is None or member.type != "file":
            continue
        if budget.analyzed >= MAX_ANALYZED_MEMBERS:
            break
        base = posixpath.basename(member.name).lower()
        if b"PRIVATE KEY-----" in member.data[:65536]:
            budget.analyzed += 1
            digest = hashlib.sha256(member.data).hexdigest()[:8]
            findings.append(_finding(
                Severity.CRITICAL, "firmware-embedded-private-key",
                f"Private key material embedded in firmware: "
                f"{member.name}",
                f"Member {member.name} contains private-key material "
                f"([redacted sha256:{digest}]); every device running "
                "this image shares the same key.",
                evidence=f"{member.name} [redacted sha256:{digest}]",
                file_path=member.name,
                remediation="Generate keys per-device on first boot; "
                            "never bake private keys into images."))
            continue
        # Nested archive: recurse under the shared budget.
        if depth < MAX_DEPTH and _looks_like_archive(member.data):
            budget.nested += 1
            budget.max_depth = max(budget.max_depth, depth + 1)
            sub = _analyze_image(member.data, member.name, budget,
                                 depth + 1)
            findings += sub.findings
            continue
        if len(member.data) > MAX_TEXT_MEMBER_BYTES:
            continue
        if b"\x00" in member.data[:8192]:
            continue
        text = member.data.decode("utf-8", "ignore")
        if base in _MANIFEST_NAMES:
            continue  # manifest posture handled separately
        budget.analyzed += 1
        findings += iot_ot.analyze_text_artifact(member.name, text)
    return findings


def _looks_like_archive(data: bytes) -> bool:
    """Archive or nested firmware image worth recursing into."""
    return (data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"hsqs",
                         b"sqsh", b"\x27\x05\x19\x56", b"AVB0")
            or data[:8] == b"ANDROID!"
            or data[:6] in (b"070701", b"070702")
            or data[257:262] == b"ustar"
            or data[:3] in (b"\x1f\x8b\x08", b"BZh")
            or data[:6] == b"\xfd7zXZ\x00")


# --------------------------------------------------------------------------
# Top level
# --------------------------------------------------------------------------

def _detect_format(data: bytes, source: str) -> str:
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if data[:6] in (b"070701", b"070702"):
        return "cpio"
    if data[257:262] == b"ustar":
        return "tar"
    if data[:4] == b"\x27\x05\x19\x56":
        return "uimage"
    if data[:4] in (b"hsqs", b"sqsh"):
        return "squashfs"
    if data[:8] == b"ANDROID!":
        return "android-boot"
    if data[:4] == b"AVB0":
        return "vbmeta"
    if data[:4] == b"\xd0\x0d\xfe\xed":
        return "fit-dtb"
    if data[:4] == b"HDR0":
        return "trx"
    if data[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if data[:3] == b"BZh":
        return "bzip2"
    # tar variants without ustar magic (old v7) via tarfile probe.
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            if tf.next() is not None:
                return "tar"
    except (tarfile.TarError, OSError, EOFError):
        pass
    return "raw"


def _uimage_findings(data: bytes, source: str) -> List[Finding]:
    findings: List[Finding] = []
    if len(data) < 64:
        return [_finding(
            Severity.MEDIUM, "firmware-truncated-image",
            "uImage header truncated",
            f"Provided image {source} is shorter than a 64-byte "
            "legacy uImage header.",
            evidence=f"size={len(data)}", file_path=source)]
    (_magic, header_crc, _time, size, _load, _entry, data_crc,
     _os, _arch, _type, _comp) = struct.unpack_from(">IIIIIIIBBBB", data)
    name = data[32:64].split(b"\x00")[0].decode("utf-8", "ignore")
    zeroed = data[:4] + b"\x00\x00\x00\x00" + data[8:64]
    if (zlib.crc32(zeroed) & 0xFFFFFFFF) != header_crc:
        findings.append(_finding(
            Severity.MEDIUM, "firmware-corrupt-image-header",
            "uImage header CRC mismatch",
            f"Provided uImage {source} ({name}) header CRC does not "
            "match the header contents; the image is corrupt or was "
            "modified after packaging.",
            evidence=f"name={name}", file_path=source))
    payload = data[64:64 + size]
    if len(payload) < size:
        findings.append(_finding(
            Severity.MEDIUM, "firmware-truncated-image",
            "uImage payload truncated",
            f"Provided uImage {source} declares {size} payload bytes "
            f"but only {len(payload)} are present.",
            evidence=f"name={name} declared={size} present="
                     f"{len(payload)}", file_path=source))
    elif data_crc and (zlib.crc32(payload) & 0xFFFFFFFF) != data_crc:
        findings.append(_finding(
            Severity.MEDIUM, "firmware-corrupt-image-header",
            "uImage payload CRC mismatch",
            f"Provided uImage {source} ({name}) payload CRC does not "
            "match; CRC is corruption detection only, not a "
            "signature.",
            evidence=f"name={name}", file_path=source))
    findings.append(_finding(
        Severity.HIGH, "firmware-unsigned-update-image",
        "Legacy uImage carries no signature (CRC only)",
        f"Provided uImage {source} ({name}) relies on header/data "
        "CRC32; the legacy format has no signature field, so a "
        "bootloader accepting it without verified boot (FIT "
        "signatures / secure boot) installs arbitrary kernels.",
        evidence=f"name={name} size={size}", confidence="POSSIBLE",
        file_path=source,
        remediation="Use signed FIT images with verified boot, or "
                    "secure-boot enforcement in the bootloader."))
    return findings


def _analyze_image(data: bytes, source: str, budget: _Budget,
                   depth: int) -> FirmwareResult:
    findings: List[Finding] = []
    errors: List[str] = []
    fmt = _detect_format(data, source)
    members: List[_Member] = []
    embedded = scan_embedded(data) if fmt in (
        "raw", "squashfs", "android-boot", "trx", "fit-dtb",
        "vbmeta") else []
    posture: Dict[str, Any] = {}

    if fmt == "zip":
        members = _list_zip(data, budget, findings, source)
    elif fmt == "tar":
        members = _list_tar(data, budget, findings, source)
    elif fmt == "cpio":
        members = _list_cpio(data, budget, findings, source)
    elif fmt in ("gzip", "xz", "bzip2"):
        unpacked = _decompress_bounded(data)
        if unpacked is None:
            errors.append(f"{source}: {fmt} stream unreadable")
            findings.append(_finding(
                Severity.MEDIUM, "firmware-corrupt-image-header",
                f"{fmt} firmware stream is corrupt",
                f"Provided image {source} cannot be decompressed as "
                f"{fmt} within bounds.",
                evidence=fmt, confidence="POSSIBLE", file_path=source))
        else:
            _kind, inner = unpacked
            if len(inner) > MAX_TOTAL_EXPANDED:
                budget.bomb = True
                inner = inner[:MAX_TOTAL_EXPANDED]
            budget.expanded += len(inner)
            inner_fmt = _detect_format(inner, source)
            if inner_fmt == "cpio":
                members = _list_cpio(inner, budget, findings, source)
                fmt = f"{fmt}+cpio"
            elif inner_fmt == "tar":
                members = _list_tar(inner, budget, findings, source)
                fmt = f"{fmt}+tar"
            else:
                embedded = scan_embedded(inner)
                fmt = f"{fmt}+{inner_fmt}"
    elif fmt == "uimage":
        findings += _uimage_findings(data, source)
    elif fmt == "squashfs":
        for entry in embedded:
            if entry.get("truncated"):
                findings.append(_finding(
                    Severity.MEDIUM, "firmware-truncated-image",
                    "Squashfs filesystem truncated in firmware image",
                    f"Provided image {source} squashfs superblock "
                    f"declares bytes_used={entry.get('bytes_used')} "
                    "beyond the end of the image.",
                    evidence=f"offset={entry['offset']} "
                             f"bytes_used={entry.get('bytes_used')}",
                    file_path=source))
            version = str(entry.get("version") or "")
            if version and not version.startswith("4."):
                findings.append(_finding(
                    Severity.LOW, "firmware-legacy-filesystem",
                    f"Legacy squashfs version {version} in image",
                    f"Provided image {source} embeds squashfs "
                    f"{version}; pre-4.0 squashfs tooling is "
                    "unmaintained and its parsers have a long CVE "
                    "history.",
                    evidence=f"version={version}", confidence="POSSIBLE",
                    file_path=source))
    elif fmt == "raw":
        for entry in embedded:
            if entry.get("truncated"):
                findings.append(_finding(
                    Severity.MEDIUM, "firmware-truncated-image",
                    f"Embedded {entry['type']} truncated in image",
                    f"Provided image {source} embeds {entry['type']} "
                    f"at offset {entry['offset']} extending past the "
                    "end of the image.",
                    evidence=f"offset={entry['offset']}",
                    file_path=source))

    if members:
        findings += _analyze_members(members, budget, source, depth)
        posture_findings, posture = _update_posture(members, source, fmt)
        findings += posture_findings
    if budget.bomb and depth == 0:
        findings.append(_finding(
            Severity.HIGH, "firmware-archive-bomb-risk",
            "Firmware archive exceeds safe expansion bounds",
            f"Provided image {source} hits member-count, size, "
            "total-expanded or compression-ratio caps; a device "
            "updater or extraction tool without those bounds risks "
            "disk/memory exhaustion (archive bomb).",
            evidence=f"members={budget.members} "
                     f"refused={budget.refused} "
                     f"expanded={budget.expanded}",
            file_path=source,
            remediation="Bound updater extraction (member count, "
                        "per-member and total size, ratio) and "
                        "refuse unsafe paths/links."))

    summary: Dict[str, Any] = {
        "format": fmt,
        "size": len(data),
        "members": len(members),
        "refused_members": budget.refused if depth == 0 else 0,
        "expanded_bytes": budget.expanded if depth == 0 else 0,
        "nested_archives": budget.nested if depth == 0 else 0,
        "max_depth_reached": budget.max_depth if depth == 0 else depth,
        "embedded_filesystems": embedded,
        "tier": TIER,
    }
    summary.update({k: v for k, v in posture.items()})
    return FirmwareResult(
        findings=findings[:MAX_FINDINGS], summary=summary,
        errors=errors,
        members=[{"name": m.name[:200], "size": m.size,
                  "mode": oct(m.mode) if m.mode is not None else "",
                  "type": m.type,
                  "link_target": m.link_target[:200],
                  "refused": m.refused}
                 for m in members[:1000]])


def analyze_firmware_image(data: Any, *, source: str = "") -> FirmwareResult:
    """Analyse one provided firmware/update image (never raises)."""
    source = str(source or "firmware-image")[:200]
    if isinstance(data, str):
        raw = data.encode("utf-8", "ignore")
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    else:
        return FirmwareResult(
            summary={"format": "unsupported", "size": 0, "members": 0,
                     "embedded_filesystems": [], "tier": TIER},
            errors=[f"{source}: unsupported firmware input "
                    f"{type(data).__name__}"])
    budget = _Budget()
    truncated = len(raw) > MAX_IMAGE_BYTES
    if truncated:
        raw = raw[:MAX_IMAGE_BYTES]
    try:
        result = _analyze_image(raw, source, budget, 0)
    except Exception as exc:  # hostile input must never crash the lane
        return FirmwareResult(
            summary={"format": "unparsed", "size": len(raw),
                     "members": 0, "embedded_filesystems": [],
                     "tier": TIER},
            errors=[f"{source}: {type(exc).__name__}: {exc}"[:200]])
    if truncated:
        result.errors.append(
            f"{source}: image truncated at {MAX_IMAGE_BYTES} bytes")
        result.summary["truncated"] = True
    # De-duplicate identical findings from nested/member routing.
    seen = set()
    unique: List[Finding] = []
    for finding in result.findings:
        key = (finding.metadata.get("kind"), finding.title,
               finding.file_path)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    result.findings = unique[:MAX_FINDINGS]
    result.summary["findings"] = len(result.findings)
    return result
