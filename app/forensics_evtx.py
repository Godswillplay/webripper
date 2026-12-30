"""Clean-room Windows EVTX and binary artifact parsers for the forensics lane.

Everything here analyses operator-provided bytes/files offline.  Nothing is
fetched, probed, or executed.  All findings are ``tier="observed"``,
``category="forensics"``, and capped below ``VERIFIED``.

Supported binary / structured formats:
* Windows Event Log (``.evtx``) -- header/chunk/record validation, clean-room
  BinXML subset decoder (fragments, template instances, substitution arrays,
  common value types) with bounded safe fallback;
* Windows Event Log XML exports (``<Events><Event>...</Event></Events>``) via
  :func:`app.ingest.parse_xml_bounded` (XXE / billion-laughs refused);
* PE32 / PE32+ executables (``.exe``, ``.dll``, ``.sys``, ``.scr``) -- COFF &
  optional headers, section flags (RWX), Shannon entropy packing check
  (skipping resource-only ``.rsrc``), compile timestamp anomalies, large
  overlays;
* ELF 32/64 binaries -- program headers (``PT_GNU_STACK`` executable stack),
  section headers (RWX ``SHF_WRITE|SHF_EXECINSTR``);
* Windows Shell Links (``.lnk``) -- header flags, ShowCommand, StringData
  (RelativePath, WorkingDir, CommandLineArguments), LOLBin/script/hidden
  shortcut detection;
* Windows Prefetch (``.pf``, uncompressed v17/v23/v26/v30 + MAM header
  detection) -- executable name, hash, run count, last-run FILETIME.
"""

from __future__ import annotations

import math
import os
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .ingest import parse_xml_bounded
from .models import Finding, Severity

TIER = "observed"
CATEGORY = "forensics"

EVTX_MAGIC = b"ElfFile\x00"
EVTX_CHUNK_MAGIC = b"ElfChnk\x00"
EVTX_RECORD_MAGIC = 0x00002A2A
EVTX_CHUNK_SIZE = 0x10000
EVTX_FIRST_CHUNK_OFFSET = 0x1000

MAX_EVTX_BYTES = 32_000_000
MAX_EVTX_CHUNKS = 256
MAX_EVTX_RECORDS = 50_000
MAX_BINXML_TOKENS = 4096
MAX_BINXML_DEPTH = 32
MAX_BINARY_BYTES = 16_000_000
MAX_SECTIONS = 128

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_MAX_FILETIME = 2650467743999999999  # 9999-12-31

EVTX_CHECK_IDS: Tuple[str, ...] = (
    "evtx-account-created",
    "evtx-explicit-credential-logon",
    "evtx-log-cleared",
    "evtx-powershell-script-block",
    "evtx-privileged-group-change",
    "evtx-process-access-lsass",
    "evtx-remote-thread-injection",
    "evtx-scheduled-task-created",
    "evtx-service-installed",
    "evtx-suspicious-process-exec",
)

BINARY_CHECK_IDS: Tuple[str, ...] = (
    "binary-elf-exec-stack",
    "binary-elf-rwx-section",
    "binary-lnk-suspicious-target",
    "binary-pe-overlay-large",
    "binary-pe-packed-section",
    "binary-pe-rwx-section",
    "binary-pe-suspicious-timestamp",
    "binary-prefetch-suspicious-exec",
)

_EVENT_ID_KINDS: Dict[str, str] = {
    "4624": "auth_success",
    "4625": "auth_failure",
    "4648": "explicit_creds",
    "4672": "privilege_use",
    "4688": "exec",
    "4697": "service_install",
    "4698": "scheduled_task",
    "4720": "account_created",
    "4726": "account_deleted",
    "4728": "group_change",
    "4732": "group_change",
    "4756": "group_change",
    "4768": "kerberos",
    "4769": "kerberos",
    "4771": "kerberos",
    "4776": "ntlm_auth",
    "1102": "log_cleared",
    "104": "log_cleared",
    "7045": "service_install",
    "7036": "service_state",
    "4103": "powershell_module",
    "4104": "script_block",
    # Sysmon
    "1": "exec",
    "3": "network_connect",
    "8": "remote_thread",
    "10": "process_access",
    "11": "file_create",
    "12": "registry_event",
    "13": "registry_event",
    "14": "registry_event",
}

_PRIVILEGED_GROUPS = {
    "administrators",
    "domain admins",
    "enterprise admins",
    "schema admins",
    "account operators",
    "backup operators",
    "server operators",
    "print operators",
    "group policy creator owners",
    "dnsadmins",
}

_SUSPICIOUS_CMD_RE = re.compile(
    r"(?i)(?:"
    r"powershell(?:\.exe)?\b.*(?:-enc\b|-encodedcommand\b|-w\s+hidden\b|"
    r"-windowstyle\s+hidden\b|downloadstring|invoke-expression|\biex\s*\(|"
    r"amsiutils|frombase64string)|"
    r"\bpwsh(?:\.exe)?\b.*(?:-enc\b|-encodedcommand\b|-w\s+hidden\b)|"
    r"\bcertutil(?:\.exe)?\b.*(?:-urlcache|/urlcache|-decode|/decode)|"
    r"\bbitsadmin(?:\.exe)?\b.*(?:/transfer|-transfer)|"
    r"\bmshta(?:\.exe)?\b.*(?:https?:|javascript:|vbscript:)|"
    r"\bregsvr32(?:\.exe)?\b.*(?:/i:\s*https?|scrobj\.dll)|"
    r"\brundll32(?:\.exe)?\b.*(?:javascript:|mshtml|comsvcs\.dll.*minidump)|"
    r"\bvssadmin(?:\.exe)?\b.*delete\s+shadows|"
    r"\bwmic(?:\.exe)?\b.*shadowcopy\s+delete|"
    r"\bwevtutil(?:\.exe)?\b.*\bcl\b|"
    r"\bbcdedit(?:\.exe)?\b.*recoveryenabled\s+no|"
    r"\bprocdump(?:\.exe)?\b.*lsass|"
    r"\bmimikatz\b|"
    r"\b(wscript|cscript)(?:\.exe)?\b.*\.(vbs|js|jse|wsf)"
    r")"
)

_SUSPICIOUS_PS_RE = re.compile(
    r"(?i)(?:downloadstring|downloadfile|invoke-expression|\biex\s*\(|"
    r"frombase64string|amsiinitfailed|amsiutils|virtualalloc|"
    r"invoke-mimikatz|invoke-reflectivepeinjection|net\.webclient|"
    r"reflection\.assembly.*load|start-bitstransfer|set-mppreference\s+"
    r"-disable)"
)

_USER_WRITABLE_WIN_RE = re.compile(
    r"(?i)(?:\\users\\public\\|\\appdata\\|\\temp\\|\\downloads\\|"
    r"\\programdata\\|c:\\perflogs\\|/tmp/|/dev/shm/)",
)

_LSASS_ACCESS_MASKS = {
    0x1010, 0x1410, 0x1438, 0x143A, 0x1F0FFF, 0x1F1FFF, 0x1F2FFF, 0x1F3FFF,
    0x1FFFFF, 0x1038,
}

_LOLBIN_NAMES = {
    "certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe",
    "wscript.exe", "cscript.exe", "cmstp.exe", "installutil.exe",
    "msbuild.exe", "regasm.exe", "regsvcs.exe", "procdump.exe",
    "procdump64.exe", "psexec.exe", "psexec64.exe", "mimikatz.exe",
    "rubeus.exe", "sharphound.exe", "vssadmin.exe", "wevtutil.exe",
}

_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
_PREFETCH_VERSIONS = {17, 23, 26, 30}


@dataclass
class EvtxParseResult:
    events: List[Any] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    chunks: int = 0
    records: int = 0
    format: str = "evtx"


@dataclass
class BinaryArtifactInfo:
    name: str
    artifact_type: str
    size: int
    metadata: Dict[str, Any] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "type": self.artifact_type,
            "size": self.size,
            "metadata": dict(self.metadata),
            "findings_count": len(self.findings),
            "errors": list(self.errors),
        }


def _filetime_to_dt(ft: int) -> Optional[datetime]:
    if not ft or ft < 0 or ft > _MAX_FILETIME:
        return None
    try:
        return _FILETIME_EPOCH + timedelta(microseconds=ft // 10)
    except (OverflowError, ValueError):
        return None


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / length
        ent -= p * math.log2(p)
    return ent


def _make_finding(
    sev: Severity,
    kind: str,
    title: str,
    description: str,
    *,
    evidence: str = "",
    confidence: str = "LIKELY",
    file_path: str = "",
    **meta: Any,
) -> Finding:
    from .forensics import redact_text

    # Never emit VERIFIED from provided offline artifacts.
    safe_conf = confidence if confidence != "VERIFIED" else "LIKELY"
    metadata: Dict[str, Any] = {
        "tier": TIER,
        "mode_lane": CATEGORY,
        "kind": kind,
        "check_id": kind,
    }
    metadata.update(meta)
    return Finding(
        severity=sev,
        category=CATEGORY,
        title=title,
        description=description,
        evidence=redact_text(evidence, 400),
        file_path=file_path,
        confidence=safe_conf,
        metadata=metadata,
        tier=TIER,
        remediation=(
            "Correlate with the full provided evidence set and the asset "
            "owner before treating this observation as compromise."
        ),
    )


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _format_sid(raw: bytes) -> str:
    if len(raw) < 8:
        return ""
    rev = raw[0]
    sub_count = raw[1]
    if 8 + sub_count * 4 > len(raw):
        return ""
    auth = int.from_bytes(raw[2:8], "big")
    subs = [
        str(struct.unpack_from("<I", raw, 8 + i * 4)[0])
        for i in range(sub_count)
    ]
    return "S-" + str(rev) + "-" + str(auth) + ("-" + "-".join(subs) if subs else "")


def _format_guid(raw: bytes) -> str:
    if len(raw) != 16:
        return ""
    d1, d2, d3 = struct.unpack_from("<IHH", raw, 0)
    d4 = raw[8:10].hex()
    d5 = raw[10:16].hex()
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4}-{d5}"


def _read_name_at(buf: bytes, pos: int, limit: int) -> Tuple[str, int]:
    """Read a BinXML name record: hash(2) + char_count(2) + utf16le + null(2)."""
    if pos + 4 > limit:
        return "", pos
    _h, char_count = struct.unpack_from("<HH", buf, pos)
    if char_count > 256:
        return "", pos
    str_start = pos + 4
    str_end = str_start + char_count * 2
    if str_end > limit:
        return "", pos
    name = buf[str_start:str_end].decode("utf-16le", errors="replace")
    next_pos = str_end
    if next_pos + 2 <= limit and buf[next_pos:next_pos + 2] == b"\x00\x00":
        next_pos += 2
    return name, next_pos


def _decode_binxml_value(buf: bytes, pos: int, limit: int, vtype: int) -> Tuple[str, int]:
    """Decode one BinXML typed value starting at *pos*."""
    base = vtype & 0x7F
    if pos > limit:
        return "", limit
    if base == 0x00:  # Null
        return "", pos
    if base == 0x01:  # StringType UTF-16LE (length-prefixed in chars)
        if pos + 2 > limit:
            return "", limit
        count = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        byte_len = count * 2
        if pos + byte_len > limit:
            raw = buf[pos:limit]
            return raw.decode("utf-16le", errors="replace").rstrip("\x00"), limit
        val = buf[pos:pos + byte_len].decode("utf-16le", errors="replace").rstrip("\x00")
        return val, pos + byte_len
    if base == 0x02:  # AnsiString
        if pos + 2 > limit:
            return "", limit
        count = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        end = min(pos + count, limit)
        return buf[pos:end].decode("latin-1", errors="replace").rstrip("\x00"), end
    fixed_fmt = {
        0x03: ("<b", 1),
        0x04: ("<B", 1),
        0x05: ("<h", 2),
        0x06: ("<H", 2),
        0x07: ("<i", 4),
        0x08: ("<I", 4),
        0x09: ("<q", 8),
        0x0A: ("<Q", 8),
        0x0B: ("<f", 4),
        0x0C: ("<d", 8),
        0x0D: ("<I", 4),  # Bool
    }
    if base in fixed_fmt:
        fmt, sz = fixed_fmt[base]
        if pos + sz > limit:
            return "", limit
        val = struct.unpack_from(fmt, buf, pos)[0]
        if base == 0x0D:
            return "true" if val else "false", pos + sz
        return str(val), pos + sz
    if base == 0x0E:  # Binary (length-prefixed UInt32)
        if pos + 4 > limit:
            return "", limit
        blen = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        if blen > 4096 or pos + blen > limit:
            return "", min(limit, pos + max(0, min(blen, limit - pos)))
        return buf[pos:pos + blen].hex(), pos + blen
    if base == 0x0F:  # GUID
        if pos + 16 > limit:
            return "", limit
        return _format_guid(buf[pos:pos + 16]), pos + 16
    if base == 0x10:  # SizeT
        if pos + 8 > limit:
            return "", limit
        return str(struct.unpack_from("<Q", buf, pos)[0]), pos + 8
    if base == 0x11:  # FileTime
        if pos + 8 > limit:
            return "", limit
        dt = _filetime_to_dt(struct.unpack_from("<Q", buf, pos)[0])
        return (dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if dt else ""), pos + 8
    if base == 0x12:  # SysTime
        if pos + 16 > limit:
            return "", limit
        yr, mo, _dw, dy, hh, mm, ss, ms = struct.unpack_from("<HHHHHHHH", buf, pos)
        try:
            dt = datetime(yr, mo, dy, hh, mm, ss, ms * 1000, tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), pos + 16
        except ValueError:
            return "", pos + 16
    if base == 0x13:  # SID
        if pos + 8 > limit:
            return "", limit
        sub_count = buf[pos + 1]
        sz = 8 + sub_count * 4
        if pos + sz > limit:
            return "", limit
        return _format_sid(buf[pos:pos + sz]), pos + sz
    if base == 0x14:  # HexInt32
        if pos + 4 > limit:
            return "", limit
        return hex(struct.unpack_from("<I", buf, pos)[0]), pos + 4
    if base == 0x15:  # HexInt64
        if pos + 8 > limit:
            return "", limit
        return hex(struct.unpack_from("<Q", buf, pos)[0]), pos + 8
    return "", limit


def _parse_binxml_record(
    chunk: bytes,
    start: int,
    end: int,
    templates: Dict[int, Tuple[int, int]],
) -> Dict[str, Any]:
    """Clean-room BinXML subset decoder returning structured event fields."""
    fields: Dict[str, Any] = {}
    stack: List[Tuple[str, Dict[str, str]]] = []
    pos = start
    tokens = 0

    def _record_value(val: str) -> None:
        if not val or not stack:
            return
        cur_name, cur_attrs = stack[-1]
        parent_name = stack[-2][0] if len(stack) >= 2 else ""
        if cur_name == "Data" and "Name" in cur_attrs:
            fields[cur_attrs["Name"]] = val
        elif cur_name == "EventID":
            fields["EventID"] = val
        elif cur_name == "Computer":
            fields["Computer"] = val
        elif cur_name == "Channel":
            fields["Channel"] = val
        elif cur_name == "Provider" and "Name" in cur_attrs:
            fields["Provider"] = cur_attrs["Name"]
        elif cur_name == "TimeCreated" and "SystemTime" in cur_attrs:
            fields["TimeCreated"] = cur_attrs["SystemTime"]
        elif parent_name == "EventData" and cur_name:
            fields[cur_name] = val
        elif cur_name and cur_name not in ("Event", "System", "EventData", "UserData"):
            fields.setdefault(cur_name, val)

    def _record_attrs(name: str, attrs: Dict[str, str]) -> None:
        if name == "Provider" and "Name" in attrs:
            fields["Provider"] = attrs["Name"]
        elif name == "TimeCreated" and "SystemTime" in attrs:
            fields["TimeCreated"] = attrs["SystemTime"]

    def _decode_stream(buf: bytes, cur: int, lim: int, subs: Optional[List[str]] = None) -> int:
        nonlocal tokens
        # Optional BinXML fragment header (0x0F, maj, min, flags)
        if cur + 4 <= lim and buf[cur] == 0x0F:
            cur += 4
        while cur < lim and tokens < MAX_BINXML_TOKENS:
            tokens += 1
            tok = buf[cur]
            cur += 1
            if tok == 0x00:  # EOF
                break
            base = tok & 0x0F
            if tok in (0x01, 0x41):  # OpenStartElement (with/without attr list)
                if len(stack) >= MAX_BINXML_DEPTH:
                    break
                if cur + 10 > lim:
                    break
                _dep = struct.unpack_from("<H", buf, cur)[0]
                _el_size = struct.unpack_from("<I", buf, cur + 2)[0]
                name_off = struct.unpack_from("<I", buf, cur + 6)[0]
                cur += 10
                # Name may be inline right after name_off, or referenced by chunk offset.
                el_name = ""
                if name_off < len(chunk) and buf is chunk and name_off + 4 <= len(chunk):
                    cand, nxt = _read_name_at(chunk, name_off, len(chunk))
                    if cand and all(c.isprintable() for c in cand):
                        el_name = cand
                        if name_off == cur:
                            cur = nxt
                if not el_name:
                    cand, nxt = _read_name_at(buf, cur, lim)
                    if cand and all(c.isprintable() for c in cand):
                        el_name = cand
                        cur = nxt
                attrs: Dict[str, str] = {}
                if tok == 0x41:  # Attribute list present
                    if cur + 4 > lim:
                        break
                    attr_list_len = struct.unpack_from("<I", buf, cur)[0]
                    cur += 4
                    attr_end = min(lim, cur + attr_list_len)
                    while cur < attr_end and tokens < MAX_BINXML_TOKENS:
                        tokens += 1
                        atok = buf[cur]
                        cur += 1
                        if atok not in (0x06, 0x46):
                            break
                        if cur + 4 > attr_end:
                            break
                        aname_off = struct.unpack_from("<I", buf, cur)[0]
                        cur += 4
                        aname = ""
                        if aname_off < len(chunk) and buf is chunk and aname_off + 4 <= len(chunk):
                            cand, nxt = _read_name_at(chunk, aname_off, len(chunk))
                            if cand and all(c.isprintable() for c in cand):
                                aname = cand
                                if aname_off == cur:
                                    cur = nxt
                        if not aname:
                            cand, nxt = _read_name_at(buf, cur, attr_end)
                            if cand and all(c.isprintable() for c in cand):
                                aname = cand
                                cur = nxt
                        aval = ""
                        if cur < attr_end and buf[cur] in (0x05, 0x45):
                            cur += 1
                            if cur < attr_end:
                                vtype = buf[cur]
                                cur += 1
                                aval, cur = _decode_binxml_value(buf, cur, attr_end, vtype)
                        elif cur < attr_end and buf[cur] in (0x0D, 0x0E) and subs is not None:
                            sub_tok = buf[cur]
                            cur += 1
                            if cur + 3 <= attr_end:
                                sub_id, _sub_type = struct.unpack_from("<HB", buf, cur)
                                cur += 3
                                if sub_id < len(subs):
                                    aval = subs[sub_id]
                                elif sub_tok == 0x0E:
                                    aval = ""
                        if aname:
                            attrs[aname] = aval
                        if atok == 0x06:
                            break
                    cur = max(cur, attr_end)
                _record_attrs(el_name, attrs)
                stack.append((el_name, attrs))
                if cur < lim and buf[cur] == 0x03:  # CloseEmptyElement
                    cur += 1
                    stack.pop()
                elif cur < lim and buf[cur] == 0x02:  # CloseStartElement
                    cur += 1
            elif tok == 0x02:  # CloseStartElement
                continue
            elif tok == 0x03:  # CloseEmptyElement
                if stack:
                    stack.pop()
            elif tok == 0x04:  # CloseElement
                if stack:
                    stack.pop()
            elif tok in (0x05, 0x45):  # Value
                if cur >= lim:
                    break
                vtype = buf[cur]
                cur += 1
                val, cur = _decode_binxml_value(buf, cur, lim, vtype)
                _record_value(val)
            elif tok in (0x0D, 0x0E) and subs is not None:  # Substitution
                if cur + 3 > lim:
                    break
                sub_id, _sub_type = struct.unpack_from("<HB", buf, cur)
                cur += 3
                if sub_id < len(subs):
                    _record_value(subs[sub_id])
            elif tok == 0x0C:  # TemplateInstance
                if cur + 9 > lim:
                    break
                _unknown = buf[cur]
                _tid = struct.unpack_from("<I", buf, cur + 1)[0]
                tpl_off = struct.unpack_from("<I", buf, cur + 5)[0]
                cur += 9
                tpl_start = 0
                tpl_end = 0
                if tpl_off == cur and cur + 24 <= lim:
                    # Inline template definition: unknown(1) + id(4) + next_off(4)? -> standard 24-byte header
                    guid = buf[cur + 4:cur + 20] if cur + 24 <= lim else b""
                    tpl_data_len = struct.unpack_from("<I", buf, cur + 20)[0]
                    tpl_start = cur + 24
                    tpl_end = min(lim, tpl_start + tpl_data_len)
                    if tpl_end > tpl_start:
                        templates[tpl_off] = (tpl_start, tpl_end)
                    cur = tpl_end
                elif tpl_off in templates:
                    tpl_start, tpl_end = templates[tpl_off]
                # Read substitution array
                sub_vals: List[str] = []
                if cur + 4 <= lim:
                    num_subs = struct.unpack_from("<I", buf, cur)[0]
                    cur += 4
                    if num_subs <= 256 and cur + num_subs * 4 <= lim:
                        descriptors = [
                            struct.unpack_from("<HBB", buf, cur + i * 4)
                            for i in range(num_subs)
                        ]
                        cur += num_subs * 4
                        for sz, stype, _pad in descriptors:
                            if cur + sz > lim:
                                sub_vals.append("")
                                cur = lim
                                continue
                            raw_val = buf[cur:cur + sz]
                            cur += sz
                            if stype == 0x01:
                                sub_vals.append(raw_val.decode("utf-16le", errors="replace").rstrip("\x00"))
                            elif stype == 0x02:
                                sub_vals.append(raw_val.decode("latin-1", errors="replace").rstrip("\x00"))
                            elif stype == 0x06 and sz == 2:
                                sub_vals.append(str(struct.unpack("<H", raw_val)[0]))
                            elif stype == 0x08 and sz == 4:
                                sub_vals.append(str(struct.unpack("<I", raw_val)[0]))
                            elif stype == 0x0A and sz == 8:
                                sub_vals.append(str(struct.unpack("<Q", raw_val)[0]))
                            elif stype == 0x11 and sz == 8:
                                dt = _filetime_to_dt(struct.unpack("<Q", raw_val)[0])
                                sub_vals.append(dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if dt else "")
                            elif stype == 0x13:
                                sub_vals.append(_format_sid(raw_val))
                            elif stype == 0x0F and sz == 16:
                                sub_vals.append(_format_guid(raw_val))
                            elif stype == 0x14 and sz == 4:
                                sub_vals.append(hex(struct.unpack("<I", raw_val)[0]))
                            elif stype == 0x15 and sz == 8:
                                sub_vals.append(hex(struct.unpack("<Q", raw_val)[0]))
                            else:
                                sub_vals.append(raw_val.decode("utf-16le", errors="replace").rstrip("\x00"))
                if tpl_start and tpl_end > tpl_start:
                    _decode_stream(chunk, tpl_start, tpl_end, sub_vals)
            elif tok == 0x08:  # CharRef
                if cur + 2 > lim:
                    break
                cur += 2
            elif tok == 0x09:  # EntityRef
                if cur + 4 > lim:
                    break
                cur += 4
            elif base == 0x0F:  # nested fragment header
                if cur + 3 > lim:
                    break
                cur += 3
            else:
                # Unknown token: stop gracefully so we never misalign/spin.
                break
        return cur

    _decode_stream(chunk, pos, end, None)
    return fields


def _evtx_fields_to_event(
    fields: Dict[str, Any],
    *,
    source: str,
    line_no: int,
    fallback_ts: Optional[datetime] = None,
):
    from .forensics import ForensicEvent, parse_timestamp, redact_text, _is_secret_key

    event_id = str(fields.get("EventID") or "").strip()
    kind = _EVENT_ID_KINDS.get(event_id, "evtx_event")
    ts = parse_timestamp(fields.get("TimeCreated")) or fallback_ts
    host = str(fields.get("Computer") or "")
    actor = str(
        fields.get("SubjectUserName")
        or fields.get("User")
        or fields.get("AccountName")
        or fields.get("TargetUserName")
        or ""
    )
    src_ip = str(
        fields.get("IpAddress")
        or fields.get("SourceIp")
        or fields.get("ClientAddress")
        or ""
    )
    if src_ip in ("-", "::1", ""):
        if src_ip == "-":
            src_ip = ""
    cmd = str(fields.get("CommandLine") or fields.get("ScriptBlockText") or fields.get("ImagePath") or "")
    msg_parts = [f"EventID={event_id}"] if event_id else []
    if cmd:
        msg_parts.append(cmd)
    elif fields.get("TargetImage"):
        msg_parts.append(f"TargetImage={fields['TargetImage']}")
    elif fields.get("MemberName"):
        msg_parts.append(f"Member={fields['MemberName']}")
    elif fields.get("TargetUserName"):
        msg_parts.append(f"Target={fields['TargetUserName']}")
    clean_fields: Dict[str, Any] = {}
    for k, v in fields.items():
        if _is_secret_key(k):
            continue
        if isinstance(v, str):
            clean_fields[k] = redact_text(v, 400)
        else:
            clean_fields[k] = v
    if event_id:
        clean_fields["EventID"] = event_id
    if "NewProcessName" in clean_fields and "Image" not in clean_fields:
        clean_fields["Image"] = clean_fields["NewProcessName"]
    if src_ip and "IpAddress" not in clean_fields:
        clean_fields["IpAddress"] = src_ip
    return ForensicEvent(
        kind=kind,
        ts=ts,
        source=source,
        line_no=line_no,
        actor=actor,
        src_ip=src_ip,
        host=host,
        message=redact_text(" ".join(msg_parts), 400),
        fields=clean_fields,
    )


def parse_evtx_bytes(
    data: bytes,
    *,
    source: str = "evtx",
    max_chunks: int = MAX_EVTX_CHUNKS,
    max_records: int = MAX_EVTX_RECORDS,
) -> EvtxParseResult:
    """Parse a Windows EVTX binary file from provided bytes (bounded)."""
    res = EvtxParseResult(format="evtx")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        res.errors.append(f"{source}: expected bytes for EVTX input")
        return res
    raw = bytes(data)
    if len(raw) > MAX_EVTX_BYTES:
        res.errors.append(f"{source}: EVTX exceeds size cap ({MAX_EVTX_BYTES} bytes)")
        return res
    if len(raw) < EVTX_FIRST_CHUNK_OFFSET or raw[:8] != EVTX_MAGIC:
        res.errors.append(f"{source}: invalid or truncated EVTX file header")
        return res
    chunk_count = struct.unpack_from("<H", raw, 0x2A)[0]
    available_chunks = (len(raw) - EVTX_FIRST_CHUNK_OFFSET) // EVTX_CHUNK_SIZE
    if available_chunks == 0:
        res.errors.append(f"{source}: EVTX contains no complete chunks")
        return res
    to_read = min(max_chunks, available_chunks, chunk_count or available_chunks)

    rec_num = 0
    for ci in range(to_read):
        coff = EVTX_FIRST_CHUNK_OFFSET + ci * EVTX_CHUNK_SIZE
        chunk = raw[coff:coff + EVTX_CHUNK_SIZE]
        if chunk[:8] != EVTX_CHUNK_MAGIC:
            res.errors.append(f"{source}: chunk {ci} has invalid magic")
            continue
        res.chunks += 1
        free_space_off = struct.unpack_from("<I", chunk, 0x30)[0]
        limit = min(EVTX_CHUNK_SIZE, free_space_off if free_space_off >= 0x200 else EVTX_CHUNK_SIZE)
        pos = 0x200
        templates: Dict[int, Tuple[int, int]] = {}
        while pos + 28 <= limit and rec_num < max_records:
            magic, size = struct.unpack_from("<II", chunk, pos)
            if magic == 0 and size == 0:
                break
            if magic != EVTX_RECORD_MAGIC:
                res.errors.append(f"{source}: chunk {ci} invalid record magic at 0x{pos:x}")
                break
            if size < 28 or pos + size > EVTX_CHUNK_SIZE:
                res.errors.append(f"{source}: chunk {ci} invalid record size {size} at 0x{pos:x}")
                break
            tail_size = struct.unpack_from("<I", chunk, pos + size - 4)[0]
            if tail_size != size:
                res.errors.append(f"{source}: chunk {ci} record size mismatch at 0x{pos:x}")
                break
            _rid, filetime = struct.unpack_from("<QQ", chunk, pos + 8)
            ts = _filetime_to_dt(filetime)
            payload_start = pos + 24
            payload_end = pos + size - 4
            fields = _parse_binxml_record(chunk, payload_start, payload_end, templates)
            rec_num += 1
            res.records += 1
            if fields:
                res.events.append(
                    _evtx_fields_to_event(fields, source=source, line_no=rec_num, fallback_ts=ts)
                )
            pos += size
    return res


def parse_evtx_xml(text: str, *, source: str = "evtx.xml") -> EvtxParseResult:
    """Parse an exported Windows Event Log XML document (XXE-safe)."""
    res = EvtxParseResult(format="evtx_xml")
    parsed = parse_xml_bounded(text, max_bytes=MAX_EVTX_BYTES)
    if parsed.errors:
        res.errors.extend(f"{source}: {e}" for e in parsed.errors)
        return res
    root = parsed.value
    if root is None:
        return res
    event_nodes = [root] if _strip_ns(root.tag) == "Event" else [
        el for el in root.iter() if _strip_ns(el.tag) == "Event"
    ]
    for idx, ev in enumerate(event_nodes[:MAX_EVTX_RECORDS], start=1):
        fields: Dict[str, Any] = {}
        for child in ev:
            cname = _strip_ns(child.tag)
            if cname == "System":
                for sc in child:
                    sname = _strip_ns(sc.tag)
                    if sname == "Provider" and sc.attrib.get("Name"):
                        fields["Provider"] = sc.attrib["Name"]
                    elif sname == "TimeCreated" and sc.attrib.get("SystemTime"):
                        fields["TimeCreated"] = sc.attrib["SystemTime"]
                    elif sname == "EventID" and (sc.text or "").strip():
                        fields["EventID"] = sc.text.strip()
                    elif sname == "Computer" and (sc.text or "").strip():
                        fields["Computer"] = sc.text.strip()
                    elif sname == "Channel" and (sc.text or "").strip():
                        fields["Channel"] = sc.text.strip()
            elif cname in ("EventData", "UserData"):
                for dc in child.iter():
                    if dc is child:
                        continue
                    dname = _strip_ns(dc.tag)
                    if dname == "Data" and dc.attrib.get("Name"):
                        fields[dc.attrib["Name"]] = (dc.text or "").strip()
                    elif dname != "Data" and (dc.text or "").strip():
                        fields[dname] = dc.text.strip()
        if fields:
            res.records += 1
            res.events.append(_evtx_fields_to_event(fields, source=source, line_no=idx))
    return res


def analyze_evtx_events(events: Sequence[Any]) -> List[Finding]:
    """Run Windows Event Log / Sysmon detectors over normalized ForensicEvents."""
    findings: List[Finding] = []
    for ev in events:
        fields = getattr(ev, "fields", None) or {}
        event_id = str(fields.get("EventID") or "").strip()
        if not event_id:
            continue
        src = getattr(ev, "source", "")
        host = getattr(ev, "host", "")
        actor = getattr(ev, "actor", "")
        cmd = str(fields.get("CommandLine") or "")
        image = str(fields.get("Image") or fields.get("NewProcessName") or "")
        img_base = os.path.basename(image.replace("\\", "/")).lower() if image else ""

        if event_id in ("1102", "104"):
            findings.append(_make_finding(
                Severity.HIGH, "evtx-log-cleared",
                f"Windows audit log cleared (EventID {event_id})",
                f"EventID {event_id} recorded audit/event log clearing"
                + (f" on {host}" if host else "")
                + (f" by {actor}" if actor else "") + ".",
                evidence=ev.message, file_path=src, host=host, actor=actor,
                event_id=event_id,
            ))
        elif event_id in ("4688", "1"):
            if cmd and _SUSPICIOUS_CMD_RE.search(cmd):
                findings.append(_make_finding(
                    Severity.HIGH, "evtx-suspicious-process-exec",
                    f"Suspicious process command line ({img_base or 'process'})",
                    f"EventID {event_id} observed suspicious command-line "
                    f"execution on {host or 'unknown host'}.",
                    evidence=cmd, file_path=image or src, host=host, actor=actor,
                    event_id=event_id,
                ))
            elif image and _USER_WRITABLE_WIN_RE.search(image) and img_base in _LOLBIN_NAMES:
                findings.append(_make_finding(
                    Severity.MEDIUM, "evtx-suspicious-process-exec",
                    f"LOLBin executed from user-writable path ({img_base})",
                    f"EventID {event_id} observed {img_base} running from a "
                    f"user-writable location on {host or 'unknown host'}.",
                    evidence=cmd or image, file_path=image, host=host, actor=actor,
                    event_id=event_id, confidence="POSSIBLE",
                ))
        elif event_id == "4104":
            sb = str(fields.get("ScriptBlockText") or "")
            if sb and _SUSPICIOUS_PS_RE.search(sb):
                findings.append(_make_finding(
                    Severity.HIGH, "evtx-powershell-script-block",
                    "Suspicious PowerShell ScriptBlock (EventID 4104)",
                    "PowerShell ScriptBlock logging captured encoded, "
                    "download-cradle, or defense-evasion primitives.",
                    evidence=sb, file_path=src, host=host, actor=actor,
                    event_id=event_id,
                ))
        elif event_id == "4720":
            target = str(fields.get("TargetUserName") or "")
            findings.append(_make_finding(
                Severity.MEDIUM, "evtx-account-created",
                f"Account created: {target or 'unknown'} (EventID 4720)",
                f"A user account ({target or 'unknown'}) was created"
                + (f" by {actor}" if actor else "")
                + (f" on {host}" if host else "") + ".",
                evidence=ev.message, file_path=src, host=host, actor=actor,
                target_user=target, event_id=event_id,
            ))
        elif event_id in ("4728", "4732", "4756"):
            group = str(fields.get("TargetUserName") or "").strip()
            if group.lower() in _PRIVILEGED_GROUPS:
                member = str(fields.get("MemberName") or fields.get("MemberSid") or "")
                findings.append(_make_finding(
                    Severity.HIGH, "evtx-privileged-group-change",
                    f"Privileged group modified: {group} (EventID {event_id})",
                    f"Member {member or 'unknown'} was added to privileged "
                    f"group {group} on {host or 'unknown host'}.",
                    evidence=ev.message, file_path=src, host=host, actor=actor,
                    group=group, member=member, event_id=event_id,
                ))
        elif event_id in ("7045", "4697"):
            img_path = str(fields.get("ImagePath") or fields.get("ServiceFileName") or "")
            svc_name = str(fields.get("ServiceName") or "")
            if img_path and (
                _USER_WRITABLE_WIN_RE.search(img_path)
                or _SUSPICIOUS_CMD_RE.search(img_path)
                or any(k in img_path.lower() for k in ("powershell", "cmd.exe", "mshta", "rundll32", "regsvr32"))
            ):
                findings.append(_make_finding(
                    Severity.HIGH, "evtx-service-installed",
                    f"Suspicious service installed: {svc_name or 'unknown'}",
                    f"EventID {event_id} recorded service {svc_name or '(unnamed)'} "
                    f"pointing at a script or user-writable path on {host or 'unknown host'}.",
                    evidence=img_path, file_path=src, host=host, actor=actor,
                    service=svc_name, event_id=event_id,
                ))
        elif event_id == "4698":
            task_name = str(fields.get("TaskName") or "")
            task_content = str(fields.get("TaskContent") or ev.message)
            if _USER_WRITABLE_WIN_RE.search(task_content) or _SUSPICIOUS_CMD_RE.search(task_content):
                findings.append(_make_finding(
                    Severity.HIGH, "evtx-scheduled-task-created",
                    f"Suspicious scheduled task created: {task_name or 'unknown'}",
                    f"EventID 4698 recorded a scheduled task referencing a "
                    f"script, LOLBin, or user-writable path on {host or 'unknown host'}.",
                    evidence=task_content, file_path=src, host=host, actor=actor,
                    task=task_name, event_id=event_id,
                ))
        elif event_id == "4648":
            proc = str(fields.get("ProcessName") or "")
            ip = str(fields.get("IpAddress") or "")
            if (proc and _USER_WRITABLE_WIN_RE.search(proc)) or (
                ip and not ip.startswith(("10.", "127.", "192.168.", "172.16.", "::1"))
            ):
                findings.append(_make_finding(
                    Severity.MEDIUM, "evtx-explicit-credential-logon",
                    "Logon using explicit credentials (EventID 4648)",
                    f"Explicit credential logon observed on {host or 'unknown host'}"
                    + (f" from {ip}" if ip else "") + ".",
                    evidence=ev.message, file_path=proc or src, host=host,
                    actor=actor, src_ip=ip, event_id=event_id,
                    confidence="POSSIBLE",
                ))
        elif event_id == "8":  # Sysmon CreateRemoteThread
            src_img = str(fields.get("SourceImage") or "")
            tgt_img = str(fields.get("TargetImage") or "")
            findings.append(_make_finding(
                Severity.HIGH, "evtx-remote-thread-injection",
                "Remote thread creation observed (Sysmon EventID 8)",
                f"{src_img or 'unknown'} created a remote thread in "
                f"{tgt_img or 'unknown'} on {host or 'unknown host'}.",
                evidence=f"{src_img} -> {tgt_img}", file_path=src_img or src,
                host=host, source_image=src_img, target_image=tgt_img,
                event_id=event_id,
            ))
        elif event_id == "10":  # Sysmon ProcessAccess
            tgt_img = str(fields.get("TargetImage") or "")
            access_raw = str(fields.get("GrantedAccess") or "").strip().lower()
            if os.path.basename(tgt_img.replace("\\", "/")).lower() == "lsass.exe":
                try:
                    mask = int(access_raw, 16) if access_raw.startswith("0x") else int(access_raw)
                except ValueError:
                    mask = 0
                if mask in _LSASS_ACCESS_MASKS or (mask & 0x1010) == 0x1010:
                    src_img = str(fields.get("SourceImage") or "")
                    findings.append(_make_finding(
                        Severity.HIGH, "evtx-process-access-lsass",
                        "Suspicious LSASS process access (Sysmon EventID 10)",
                        f"{src_img or 'unknown'} accessed lsass.exe with "
                        f"mask {access_raw or 'unknown'} on {host or 'unknown host'}.",
                        evidence=f"{src_img} -> {tgt_img} ({access_raw})",
                        file_path=src_img or src, host=host,
                        granted_access=access_raw, event_id=event_id,
                    ))
    return findings


# --------------------------------------------------------------------------
# Binary artifact detection & parsers (PE, ELF, LNK, Prefetch)
# --------------------------------------------------------------------------

def detect_binary_artifact_type(data: bytes) -> str:
    """Identify supported binary artifact type by magic bytes."""
    if not data or len(data) < 8:
        return ""
    if data[:8] == EVTX_MAGIC:
        return "evtx"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"MZ" and len(data) >= 0x40:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if 0x40 <= pe_off <= len(data) - 4 and data[pe_off:pe_off + 4] == b"PE\x00\x00":
            return "pe"
    if len(data) >= 20 and struct.unpack_from("<I", data, 0)[0] == 0x4C and data[4:20] == _LNK_CLSID:
        return "lnk"
    if len(data) >= 8 and data[4:8] == b"SCCA":
        ver = struct.unpack_from("<I", data, 0)[0]
        if ver in _PREFETCH_VERSIONS:
            return "prefetch"
    if data[:4] == b"MAM\x04":
        return "prefetch_compressed"
    return ""


def _parse_pe(data: bytes, name: str) -> BinaryArtifactInfo:
    info = BinaryArtifactInfo(name=name, artifact_type="pe", size=len(data))
    if len(data) < 0x40:
        info.errors.append(f"{name}: truncated DOS header")
        return info
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        info.errors.append(f"{name}: invalid PE signature")
        return info
    coff = pe_off + 4
    machine, num_sec, timestamp, _sym, _nsym, opt_size, chars = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    if num_sec > MAX_SECTIONS:
        info.errors.append(f"{name}: section count {num_sec} exceeds cap {MAX_SECTIONS}")
        num_sec = MAX_SECTIONS
    opt = coff + 20
    if opt + opt_size > len(data) or opt_size < 2:
        info.errors.append(f"{name}: truncated PE optional header")
        return info
    opt_magic = struct.unpack_from("<H", data, opt)[0]
    dll_chars = 0
    if opt_size >= 72 and opt_magic in (0x10B, 0x20B):
        dll_chars = struct.unpack_from("<H", data, opt + 70)[0]
    compile_dt: Optional[datetime] = None
    if timestamp > 0:
        try:
            compile_dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            compile_dt = None
    now = datetime.now(timezone.utc)
    info.metadata = {
        "machine": hex(machine),
        "sections": num_sec,
        "pe_format": "PE32+" if opt_magic == 0x20B else "PE32" if opt_magic == 0x10B else hex(opt_magic),
        "compile_time": compile_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if compile_dt else "",
        "aslr": bool(dll_chars & 0x0040),
        "nx": bool(dll_chars & 0x0100),
        "cfg": bool(dll_chars & 0x4000),
        "characteristics": hex(chars),
    }
    if compile_dt and compile_dt > now + timedelta(days=7):
        info.findings.append(_make_finding(
            Severity.LOW, "binary-pe-suspicious-timestamp",
            f"Suspicious PE compile timestamp in {name}",
            f"{name} records a future compile timestamp ({info.metadata['compile_time']}).",
            evidence=info.metadata["compile_time"], file_path=name,
            confidence="POSSIBLE",
        ))
    elif compile_dt and compile_dt.year < 1995:
        info.findings.append(_make_finding(
            Severity.LOW, "binary-pe-suspicious-timestamp",
            f"Suspicious PE compile timestamp in {name}",
            f"{name} records a pre-1995 compile timestamp ({info.metadata['compile_time']}).",
            evidence=info.metadata["compile_time"], file_path=name,
            confidence="POSSIBLE",
        ))

    sec_table = opt + opt_size
    max_raw_end = 0
    sec_summaries: List[Dict[str, Any]] = []
    for i in range(num_sec):
        off = sec_table + i * 40
        if off + 40 > len(data):
            info.errors.append(f"{name}: truncated section table at index {i}")
            break
        raw_name = data[off:off + 8].split(b"\x00", 1)[0]
        sname = raw_name.decode("ascii", errors="replace")
        vsize, _vaddr, raw_size, raw_ptr, _rp, _rl, _nr, _nl, schars = struct.unpack_from(
            "<IIIIIIHHI", data, off + 8
        )
        end = raw_ptr + raw_size
        if raw_size > 0 and raw_ptr > 0:
            max_raw_end = max(max_raw_end, min(end, len(data)))
        ent = 0.0
        if raw_size > 0 and raw_ptr < len(data):
            sec_bytes = data[raw_ptr:min(end, len(data))]
            ent = round(_shannon_entropy(sec_bytes), 2)
        is_rwx = bool((schars & 0x20000000) and (schars & 0x40000000) and (schars & 0x80000000))
        sec_summaries.append({
            "name": sname, "virtual_size": vsize, "raw_size": raw_size,
            "entropy": ent, "rwx": is_rwx,
        })
        if is_rwx:
            info.findings.append(_make_finding(
                Severity.HIGH, "binary-pe-rwx-section",
                f"PE RWX section {sname!r} in {name}",
                f"Section {sname!r} in {name} is simultaneously readable, "
                "writable, and executable (common in packed or injected binaries).",
                evidence=f"section={sname} chars={hex(schars)} entropy={ent}",
                file_path=name, section=sname, entropy=ent,
            ))
        # High-entropy packing check -- skip resource-only .rsrc (icons/PNGs).
        if sname.lower() != ".rsrc" and raw_size >= 4096 and ent >= 7.2:
            info.findings.append(_make_finding(
                Severity.MEDIUM, "binary-pe-packed-section",
                f"High-entropy PE section {sname!r} in {name}",
                f"Section {sname!r} ({raw_size} bytes) has Shannon entropy "
                f"{ent:.2f}, consistent with packing, compression, or encryption.",
                evidence=f"section={sname} raw_size={raw_size} entropy={ent:.2f}",
                file_path=name, section=sname, entropy=ent, confidence="POSSIBLE",
            ))
    info.metadata["section_details"] = sec_summaries
    overlay = max(0, len(data) - max_raw_end) if max_raw_end > 0 else 0
    info.metadata["overlay_bytes"] = overlay
    if overlay >= 100_000 and len(data) > 0 and overlay / len(data) >= 0.25:
        info.findings.append(_make_finding(
            Severity.LOW, "binary-pe-overlay-large",
            f"Large PE overlay in {name}",
            f"{name} carries {overlay} bytes of trailing overlay data "
            f"({overlay * 100 // len(data)}% of file size).",
            evidence=f"overlay_bytes={overlay} total={len(data)}",
            file_path=name, overlay_bytes=overlay, confidence="POSSIBLE",
        ))
    return info


def _parse_elf(data: bytes, name: str) -> BinaryArtifactInfo:
    info = BinaryArtifactInfo(name=name, artifact_type="elf", size=len(data))
    if len(data) < 52:
        info.errors.append(f"{name}: truncated ELF header")
        return info
    ei_class = data[4]  # 1=32-bit, 2=64-bit
    ei_data = data[5]   # 1=LE, 2=BE
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        info.errors.append(f"{name}: invalid ELF class/endianness")
        return info
    endian = "<" if ei_data == 1 else ">"
    if ei_class == 2:
        if len(data) < 64:
            info.errors.append(f"{name}: truncated ELF64 header")
            return info
        e_type, e_machine, _ev, e_entry, e_phoff, e_shoff, _ef, _ehsz, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, _ev, e_entry, e_phoff, e_shoff, _ef, _ehsz, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIIIIIHHHHHH", data, 16
        )
    info.metadata = {
        "class": "ELF64" if ei_class == 2 else "ELF32",
        "endian": "little" if ei_data == 1 else "big",
        "type": e_type,
        "machine": e_machine,
        "entry": hex(e_entry),
    }
    # Program headers: check PT_GNU_STACK (0x6474e551) with PF_X (0x1)
    for i in range(min(e_phnum, MAX_SECTIONS)):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        if ei_class == 2 and e_phentsize >= 8:
            p_type, p_flags = struct.unpack_from(endian + "II", data, off)
        elif ei_class == 1 and e_phentsize >= 28:
            p_type = struct.unpack_from(endian + "I", data, off)[0]
            p_flags = struct.unpack_from(endian + "I", data, off + 24)[0]
        else:
            continue
        if p_type == 0x6474E551 and (p_flags & 0x1):
            info.findings.append(_make_finding(
                Severity.MEDIUM, "binary-elf-exec-stack",
                f"Executable stack (PT_GNU_STACK) in {name}",
                f"{name} marks its stack segment executable (PF_X).",
                evidence=f"PT_GNU_STACK p_flags={hex(p_flags)}",
                file_path=name,
            ))
    # Section header string table
    shstrtab = b""
    if e_shoff and e_shentsize >= (64 if ei_class == 2 else 40) and e_shstrndx < e_shnum:
        str_hdr = e_shoff + e_shstrndx * e_shentsize
        if str_hdr + e_shentsize <= len(data):
            if ei_class == 2:
                str_off, str_size = struct.unpack_from(endian + "QQ", data, str_hdr + 24)
            else:
                str_off, str_size = struct.unpack_from(endian + "II", data, str_hdr + 16)
            if str_off + str_size <= len(data):
                shstrtab = data[str_off:str_off + str_size]
    # Section headers: check RWX (SHF_WRITE=1 | SHF_EXECINSTR=4)
    for i in range(min(e_shnum, MAX_SECTIONS)):
        off = e_shoff + i * e_shentsize
        if off + e_shentsize > len(data):
            break
        if ei_class == 2 and e_shentsize >= 64:
            sh_name, _sh_type, sh_flags = struct.unpack_from(endian + "IIQ", data, off)
        elif ei_class == 1 and e_shentsize >= 40:
            sh_name, _sh_type, sh_flags = struct.unpack_from(endian + "III", data, off)
        else:
            continue
        if (sh_flags & 0x1) and (sh_flags & 0x4):
            sname = ""
            if shstrtab and sh_name < len(shstrtab):
                sname = shstrtab[sh_name:].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            info.findings.append(_make_finding(
                Severity.HIGH, "binary-elf-rwx-section",
                f"ELF RWX section {sname or i} in {name}",
                f"Section {sname or i} in {name} is both writable and executable.",
                evidence=f"section={sname or i} sh_flags={hex(sh_flags)}",
                file_path=name, section=sname or str(i),
            ))
    return info


def _parse_lnk(data: bytes, name: str) -> BinaryArtifactInfo:
    info = BinaryArtifactInfo(name=name, artifact_type="lnk", size=len(data))
    if len(data) < 76:
        info.errors.append(f"{name}: truncated LNK header")
        return info
    flags = struct.unpack_from("<I", data, 20)[0]
    show_cmd = struct.unpack_from("<I", data, 60)[0]
    is_unicode = bool(flags & 0x80)
    pos = 76
    # Optional LinkTargetIDList
    if flags & 0x01:
        if pos + 2 > len(data):
            info.errors.append(f"{name}: truncated LNK IDList")
            return info
        id_size = struct.unpack_from("<H", data, pos)[0]
        pos += 2 + id_size
    # Optional LinkInfo
    if flags & 0x02:
        if pos + 4 > len(data):
            info.errors.append(f"{name}: truncated LNK LinkInfo")
            return info
        li_size = struct.unpack_from("<I", data, pos)[0]
        pos += max(4, li_size)

    def _read_counted() -> str:
        nonlocal pos
        if pos + 2 > len(data):
            return ""
        cnt = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        blen = cnt * (2 if is_unicode else 1)
        if pos + blen > len(data):
            return ""
        raw = data[pos:pos + blen]
        pos += blen
        return raw.decode("utf-16le" if is_unicode else "latin-1", errors="replace")

    strings: Dict[str, str] = {}
    for flag_bit, key in (
        (0x04, "name"),
        (0x08, "relative_path"),
        (0x10, "working_dir"),
        (0x20, "arguments"),
        (0x40, "icon_location"),
    ):
        if flags & flag_bit:
            strings[key] = _read_counted()
    info.metadata = {"flags": hex(flags), "show_cmd": show_cmd, **strings}
    combined = " ".join(v for v in (strings.get("relative_path", ""), strings.get("arguments", "")) if v)
    rel_base = os.path.basename(strings.get("relative_path", "").replace("\\", "/")).lower()
    reasons: List[str] = []
    if rel_base in _LOLBIN_NAMES or rel_base in ("powershell.exe", "pwsh.exe", "cmd.exe"):
        if strings.get("arguments"):
            reasons.append(f"invokes {rel_base}")
    if _SUSPICIOUS_CMD_RE.search(combined):
        reasons.append("suspicious command arguments")
    if _USER_WRITABLE_WIN_RE.search(strings.get("relative_path", "")):
        reasons.append("target in user-writable location")
    if show_cmd in (0, 7) and (strings.get("arguments") or reasons):
        reasons.append(f"hidden/minimized ShowCommand={show_cmd}")
    if reasons:
        info.findings.append(_make_finding(
            Severity.HIGH, "binary-lnk-suspicious-target",
            f"Suspicious Windows shortcut target in {name}",
            f"Shortcut {name} exhibits suspicious execution traits: "
            + ", ".join(reasons) + ".",
            evidence=combined or strings.get("relative_path", ""),
            file_path=name, reasons=reasons,
        ))
    return info


def _parse_prefetch(data: bytes, name: str) -> BinaryArtifactInfo:
    if data[:4] == b"MAM\x04":
        return BinaryArtifactInfo(
            name=name,
            artifact_type="prefetch_compressed",
            size=len(data),
            metadata={"compressed": True, "format": "MAM\\x04 (Win10+)"},
        )
    info = BinaryArtifactInfo(name=name, artifact_type="prefetch", size=len(data))
    if len(data) < 0x88:
        info.errors.append(f"{name}: truncated Prefetch header")
        return info
    ver = struct.unpack_from("<I", data, 0)[0]
    exe_raw = data[0x10:0x4C]
    exe_name = exe_raw.decode("utf-16le", errors="replace").split("\x00", 1)[0].strip()
    pf_hash = struct.unpack_from("<I", data, 0x4C)[0]
    run_count = 0
    if ver == 26 and len(data) >= 0xD4:
        run_count = struct.unpack_from("<I", data, 0xD0)[0]
    elif ver == 23 and len(data) >= 0x9C:
        run_count = struct.unpack_from("<I", data, 0x98)[0]
    elif ver == 17 and len(data) >= 0x94:
        run_count = struct.unpack_from("<I", data, 0x90)[0]
    last_run = _filetime_to_dt(struct.unpack_from("<Q", data, 0x80)[0])
    info.metadata = {
        "version": ver,
        "executable": exe_name,
        "hash": f"{pf_hash:08X}",
        "run_count": run_count,
        "last_run": last_run.strftime("%Y-%m-%dT%H:%M:%SZ") if last_run else "",
    }
    if exe_name.lower() in _LOLBIN_NAMES:
        info.findings.append(_make_finding(
            Severity.MEDIUM, "binary-prefetch-suspicious-exec",
            f"Prefetch evidence for LOLBin {exe_name}",
            f"Windows Prefetch artifact {name} records execution of "
            f"{exe_name} (run_count={run_count}).",
            evidence=f"exe={exe_name} hash={info.metadata['hash']} runs={run_count}",
            file_path=name, executable=exe_name, confidence="POSSIBLE",
        ))
    return info


def parse_binary_artifact_bytes(data: bytes, *, name: str = "artifact") -> BinaryArtifactInfo:
    """Parse one supported binary artifact from bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return BinaryArtifactInfo(name=name, artifact_type="unknown", size=0,
                                  errors=[f"{name}: expected bytes"])
    raw = bytes(data)
    if len(raw) > MAX_BINARY_BYTES:
        return BinaryArtifactInfo(name=name, artifact_type="unknown", size=len(raw),
                                  errors=[f"{name}: exceeds binary size cap"])
    atype = detect_binary_artifact_type(raw)
    if atype == "pe":
        return _parse_pe(raw, name)
    if atype == "elf":
        return _parse_elf(raw, name)
    if atype == "lnk":
        return _parse_lnk(raw, name)
    if atype in ("prefetch", "prefetch_compressed"):
        return _parse_prefetch(raw, name)
    return BinaryArtifactInfo(name=name, artifact_type=atype or "unknown", size=len(raw),
                              errors=[f"{name}: unrecognized binary artifact format"])


def analyze_binary_artifacts(
    artifacts: Sequence[Dict[str, Any]],
) -> List[Finding]:
    """Analyse a sequence of ``{"name": ..., "bytes": ...}`` binary artifacts."""
    findings: List[Finding] = []
    for item in artifacts:
        if not isinstance(item, dict):
            continue
        raw = item.get("bytes")
        if raw is None:
            raw = item.get("data")
        if raw is None:
            continue
        name = str(item.get("name") or item.get("path") or "artifact")
        info = parse_binary_artifact_bytes(raw, name=name)
        findings.extend(info.findings)
    return findings
