"""Ingest hardening: one audited way to read hostile provided data.

WebRipper parses artifacts an operator was handed -- exports, configs,
archives, manifests -- which may themselves be attacker-crafted, so a
parser bug here is code execution / disk exhaustion on the operator.
This module generalizes the bounds the lanes grew individually
(mobile's zip-slip + XML entity refusal, privacy's flatten budget,
cloud/container file caps, the template YAML subset parser) into one
library every lane can share:

- bounded file / directory reading (count, per-file and total bytes);
- safe archive handling for zip and tar (zip-slip, absolute/drive
  paths, symlinks/devices, member count, per-member and total bytes
  actually written/read, compression-ratio cap);
- hardened JSON / YAML-subset / XML parsing (size + depth caps,
  XXE / billion-laughs refusal, YAML anchor/tag refusal);
- bounded text decoding and flatten-to-lines for config-shaped data.

Contract: malformed input returns an :class:`IngestResult` with
``errors`` populated -- these functions never raise on bad input and
never shell out or eval.  ``value`` is ``None`` when nothing usable
was produced; partial success (some archive members skipped) returns
the usable part plus one error per skipped item.  ``truncated`` marks
that a bound cut the input, so callers can say so instead of silently
analyzing a prefix.
"""
from __future__ import annotations

import io
import json
import posixpath
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

# Defaults mirror the strictest lane bounds already in the tree.
DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_FILES = 2000
DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_MEMBERS = 5000
DEFAULT_MAX_MEMBER_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_RATIO = 200
DEFAULT_MAX_DEPTH = 64
DEFAULT_MAX_LINES = 200_000
DEFAULT_MAX_LINE_CHARS = 8192
DEFAULT_MAX_NODES = 50_000


@dataclass
class IngestResult:
    value: Any = None
    errors: List[str] = field(default_factory=list)
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.value is not None and not self.errors


def _bad_limits(**limits: int) -> Optional[str]:
    for name, value in limits.items():
        if not isinstance(value, int) or value <= 0:
            return f"invalid limit {name}={value!r}"
    return None


# --------------------------------------------------------------------- files
def read_file_bounded(path: Union[str, Path],
                      max_bytes: int = DEFAULT_MAX_FILE_BYTES
                      ) -> IngestResult:
    """Read one file, refusing (not truncating) anything over the cap."""
    if (err := _bad_limits(max_bytes=max_bytes)):
        return IngestResult(errors=[err])
    try:
        p = Path(path)
        size = p.stat().st_size
        if size > max_bytes:
            return IngestResult(
                errors=[f"{p.name}: {size} bytes exceeds cap {max_bytes}"],
                truncated=True)
        with p.open("rb") as fh:
            data = fh.read(max_bytes + 1)
    except (OSError, ValueError) as exc:
        return IngestResult(errors=[f"{path}: {exc}"])
    if len(data) > max_bytes:  # grew between stat and read
        return IngestResult(
            errors=[f"{Path(path).name}: exceeds cap {max_bytes}"],
            truncated=True)
    return IngestResult(value=data)


def read_dir_bounded(root: Union[str, Path],
                     max_files: int = DEFAULT_MAX_FILES,
                     max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
                     max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
                     extensions: Optional[Sequence[str]] = None,
                     ) -> IngestResult:
    """Read a directory tree into {relative posix path: bytes}, bounded.

    Symlinks are not followed (a planted link must not pull the
    operator's files into a scan).  Files over a cap are skipped with
    an error entry; hitting the count/total cap stops the walk and
    sets ``truncated``.
    """
    if (err := _bad_limits(max_files=max_files,
                           max_file_bytes=max_file_bytes,
                           max_total_bytes=max_total_bytes)):
        return IngestResult(errors=[err])
    root = Path(root)
    if not root.is_dir():
        return IngestResult(errors=[f"{root}: not a directory"])
    exts = None
    if extensions is not None:
        exts = {e.lower() if e.startswith(".") else "." + e.lower()
                for e in extensions}
    out: Dict[str, bytes] = {}
    errors: List[str] = []
    total = 0
    truncated = False
    try:
        candidates = sorted(
            (p for p in root.rglob("*")
             if p.is_file() and not p.is_symlink()),
            key=lambda p: p.relative_to(root).as_posix())
    except OSError as exc:
        return IngestResult(errors=[f"{root}: {exc}"])
    for path in candidates:
        rel = path.relative_to(root).as_posix()
        if exts is not None and path.suffix.lower() not in exts:
            continue
        if len(out) >= max_files:
            truncated = True
            errors.append(f"file count cap {max_files} reached at {rel}")
            break
        res = read_file_bounded(path, max_bytes=max_file_bytes)
        if res.value is None:
            errors.extend(res.errors)
            truncated = truncated or res.truncated
            continue
        if total + len(res.value) > max_total_bytes:
            truncated = True
            errors.append(
                f"total byte cap {max_total_bytes} reached at {rel}")
            break
        total += len(res.value)
        out[rel] = res.value
    return IngestResult(value=out, errors=errors, truncated=truncated)


# ---------------------------------------------------------------------- text
def decode_text_bounded(data: Union[bytes, str],
                        max_chars: int = DEFAULT_MAX_FILE_BYTES
                        ) -> IngestResult:
    """Decode bytes to text with BOM sniffing; never raises.

    Undecodable bytes become U+FFFD and are reported, so a lane sees
    "this was not clean UTF-8" instead of silently scanning mojibake.
    """
    if (err := _bad_limits(max_chars=max_chars)):
        return IngestResult(errors=[err])
    if isinstance(data, str):
        text, errors = data, []
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
        errors = []
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = raw.decode("utf-16", errors="replace")
        elif raw.startswith(b"\xef\xbb\xbf"):
            text = raw.decode("utf-8-sig", errors="replace")
        else:
            text = raw.decode("utf-8", errors="replace")
        if "�" in text:
            errors.append("undecodable bytes replaced during decode")
    else:
        return IngestResult(
            errors=[f"cannot decode {type(data).__name__} as text"])
    truncated = len(text) > max_chars
    return IngestResult(value=text[:max_chars], errors=errors,
                        truncated=truncated)


# ------------------------------------------------------------------- archives
def is_safe_member_name(name: str) -> bool:
    """True if an archive member name cannot escape the destination."""
    if not name or "\x00" in name:
        return False
    if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        return False
    normalized = name.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return False
    joined = posixpath.normpath(normalized)
    return not (joined.startswith("../") or joined == ".."
                or joined.startswith("/"))


def _archive_members(data: bytes) -> Tuple[str, List[Tuple[str, int, Any]]]:
    """(kind, [(name, declared_size, opener)]) or raise ValueError."""
    if zipfile.is_zipfile(io.BytesIO(data)):
        zf = zipfile.ZipFile(io.BytesIO(data))
        members = []
        for info in zf.infolist():
            if info.is_dir():
                continue
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:  # unix symlink stored in a zip
                members.append((info.filename, -1, None, 0))
                continue
            members.append((info.filename, info.file_size,
                            (zf, info), info.compress_size))
        return "zip", members
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError as exc:
        raise ValueError(f"not a zip or tar archive: {exc}") from exc
    members = []
    for info in tf.getmembers():
        if info.isdir():
            continue
        if not info.isfile():  # symlink/hardlink/device/fifo/...
            members.append((info.name, -1, None, 0))
            continue
        members.append((info.name, info.size, (tf, info), 0))
    return "tar", members


def _read_member(kind: str, opener: Any, cap: int) -> bytes:
    """Read at most cap+1 bytes of one member (declared sizes lie)."""
    if kind == "zip":
        zf, info = opener
        with zf.open(info, "r") as fh:
            return fh.read(cap + 1)
    tf, info = opener
    fh = tf.extractfile(info)
    if fh is None:
        raise ValueError("member has no readable content")
    with fh:
        return fh.read(cap + 1)


def _walk_archive(data: Union[bytes, str, Path], max_members: int,
                  max_member_bytes: int, max_total_bytes: int,
                  max_ratio: int) -> IngestResult:
    """Shared bounded walk; value = [(name, bytes)], errors per skip."""
    if (err := _bad_limits(max_members=max_members,
                           max_member_bytes=max_member_bytes,
                           max_total_bytes=max_total_bytes,
                           max_ratio=max_ratio)):
        return IngestResult(errors=[err])
    if isinstance(data, (str, Path)):
        res = read_file_bounded(
            data, max_bytes=max(max_total_bytes, DEFAULT_MAX_TOTAL_BYTES))
        if res.value is None:
            return IngestResult(errors=res.errors, truncated=res.truncated)
        raw = res.value
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    else:
        return IngestResult(
            errors=[f"cannot read archive from {type(data).__name__}"])
    try:
        kind, members = _archive_members(raw)
    except (ValueError, OSError, RuntimeError) as exc:
        return IngestResult(errors=[str(exc)])
    errors: List[str] = []
    truncated = False
    if len(members) > max_members:
        truncated = True
        errors.append(
            f"member count {len(members)} exceeds cap {max_members}")
        members = members[:max_members]
    out: List[Tuple[str, bytes]] = []
    total = 0
    for name, declared, opener, compressed in members:
        if opener is None:
            errors.append(f"{name}: link/device members are refused")
            continue
        if not is_safe_member_name(name):
            errors.append(f"{name}: unsafe member path refused")
            continue
        if declared > max_member_bytes:
            truncated = True
            errors.append(
                f"{name}: {declared} bytes exceeds member cap "
                f"{max_member_bytes}")
            continue
        # Per-member ratio when the format reports compressed size
        # (zip); whole-archive ratio as the tar fallback.
        ratio_base = compressed if compressed > 0 else len(raw)
        if declared > 0 and ratio_base > 0 and \
                declared > max_ratio * ratio_base:
            truncated = True
            errors.append(f"{name}: compression ratio cap exceeded")
            continue
        try:
            payload = _read_member(kind, opener, max_member_bytes)
        except (OSError, RuntimeError, ValueError, tarfile.TarError,
                zipfile.BadZipFile) as exc:
            errors.append(f"{name}: unreadable member ({exc})")
            continue
        if len(payload) > max_member_bytes:
            truncated = True
            errors.append(f"{name}: exceeds member cap {max_member_bytes}")
            continue
        if total + len(payload) > max_total_bytes:
            truncated = True
            errors.append(
                f"total byte cap {max_total_bytes} reached at {name}")
            break
        total += len(payload)
        out.append((posixpath.normpath(name.replace("\\", "/")), payload))
    return IngestResult(value=out, errors=errors, truncated=truncated)


def read_archive_members_bounded(
        data: Union[bytes, str, Path],
        max_members: int = DEFAULT_MAX_MEMBERS,
        max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        max_ratio: int = DEFAULT_MAX_RATIO) -> IngestResult:
    """Archive -> {member name: bytes} in memory, nothing written."""
    res = _walk_archive(data, max_members, max_member_bytes,
                        max_total_bytes, max_ratio)
    if res.value is None:
        return res
    return IngestResult(value=dict(res.value), errors=res.errors,
                        truncated=res.truncated)


def safe_extract_archive(
        data: Union[bytes, str, Path], dest: Union[str, Path],
        max_members: int = DEFAULT_MAX_MEMBERS,
        max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        max_ratio: int = DEFAULT_MAX_RATIO) -> IngestResult:
    """Extract an archive under ``dest``; value = relative paths written.

    Members are fully validated and read (bounded) before anything is
    written, and each target is re-checked to resolve inside ``dest``
    at write time, so neither zip-slip names nor a pre-planted symlink
    in the destination can redirect a write outside it.
    """
    res = _walk_archive(data, max_members, max_member_bytes,
                        max_total_bytes, max_ratio)
    if res.value is None:
        return res
    dest = Path(dest)
    errors = list(res.errors)
    written: List[str] = []
    try:
        dest.mkdir(parents=True, exist_ok=True)
        dest_resolved = dest.resolve()
    except OSError as exc:
        return IngestResult(errors=errors + [f"{dest}: {exc}"],
                            truncated=res.truncated)
    for name, payload in res.value:
        target = dest / name
        try:
            if dest_resolved not in target.resolve().parents \
                    and target.resolve() != dest_resolved:
                errors.append(f"{name}: resolves outside destination")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                errors.append(f"{name}: destination is a symlink, refused")
                continue
            with target.open("wb") as fh:
                fh.write(payload)
        except OSError as exc:
            errors.append(f"{name}: {exc}")
            continue
        written.append(name)
    return IngestResult(value=written, errors=errors,
                        truncated=res.truncated)


# -------------------------------------------------------------------- parsers
def _as_text(data: Union[bytes, str], max_bytes: int
             ) -> Tuple[Optional[str], IngestResult]:
    if isinstance(data, (bytes, bytearray)):
        if len(data) > max_bytes:
            return None, IngestResult(
                errors=[f"input {len(data)} bytes exceeds cap {max_bytes}"],
                truncated=True)
        res = decode_text_bounded(bytes(data), max_chars=max_bytes)
        return res.value, res
    if isinstance(data, str):
        if len(data) > max_bytes:
            return None, IngestResult(
                errors=[f"input {len(data)} chars exceeds cap {max_bytes}"],
                truncated=True)
        return data, IngestResult(value=data)
    return None, IngestResult(
        errors=[f"cannot parse {type(data).__name__}"])


def _json_depth(text: str) -> int:
    """Max bracket depth, ignoring brackets inside strings."""
    depth = peak = 0
    in_str = escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            peak = max(peak, depth)
        elif ch in "]}":
            depth -= 1
    return peak


def parse_json_bounded(data: Union[bytes, str],
                       max_bytes: int = DEFAULT_MAX_FILE_BYTES,
                       max_depth: int = DEFAULT_MAX_DEPTH) -> IngestResult:
    """JSON with size/depth caps; NaN/Infinity and giant ints refused."""
    if (err := _bad_limits(max_bytes=max_bytes, max_depth=max_depth)):
        return IngestResult(errors=[err])
    text, res = _as_text(data, max_bytes)
    if text is None:
        return res
    if _json_depth(text) > max_depth:
        return IngestResult(
            errors=[f"JSON nesting exceeds depth cap {max_depth}"],
            truncated=True)

    def _reject_constant(name: str) -> Any:
        raise ValueError(f"non-JSON constant {name} refused")

    def _bounded_int(digits: str) -> int:
        if len(digits) > 4300:  # int<->str digit DoS guard
            raise ValueError("integer literal too large")
        return int(digits)

    try:
        value = json.loads(text, parse_constant=_reject_constant,
                           parse_int=_bounded_int)
    except (ValueError, RecursionError) as exc:
        return IngestResult(errors=[f"invalid JSON: {exc}"])
    return IngestResult(value=value)


_YAML_ANCHOR_RE = re.compile(r"(?:^|[\s\[{,])[&*][A-Za-z0-9_-]+")
_YAML_TAG_RE = re.compile(r"(?:^|[\s\[{,])!{1,2}[A-Za-z]")


def parse_yaml_bounded(data: Union[bytes, str],
                       max_bytes: int = DEFAULT_MAX_FILE_BYTES,
                       max_depth: int = DEFAULT_MAX_DEPTH) -> IngestResult:
    """YAML subset (the template loader) with hostile-input refusals.

    Anchors/aliases and custom tags are refused outright: alias
    expansion is the YAML billion-laughs vector and no config lane
    needs them.  Multi-document input returns a list of documents.
    """
    if (err := _bad_limits(max_bytes=max_bytes, max_depth=max_depth)):
        return IngestResult(errors=[err])
    text, res = _as_text(data, max_bytes)
    if text is None:
        return res
    # Depth pre-check: block indentation and flow brackets both count.
    for line in text.splitlines():
        stripped = line.lstrip(" ")
        indent = (len(line) - len(stripped)) // 2
        if indent > max_depth:
            return IngestResult(
                errors=[f"YAML nesting exceeds depth cap {max_depth}"],
                truncated=True)
    if _json_depth(text) > max_depth:
        return IngestResult(
            errors=[f"YAML flow nesting exceeds depth cap {max_depth}"],
            truncated=True)
    if _YAML_ANCHOR_RE.search(text):
        return IngestResult(
            errors=["YAML anchors/aliases refused (expansion risk)"])
    if _YAML_TAG_RE.search(text):
        return IngestResult(errors=["YAML custom tags refused"])
    from .templates.yaml_loader import YamlParseError, load_yaml

    docs = [d for d in re.split(r"(?m)^---[ \t]*$", text)
            if d.strip() and d.strip() != "..."]
    if not docs:
        return IngestResult(value=None)
    try:
        values = [load_yaml(doc) for doc in docs]
    except (YamlParseError, RecursionError, ValueError) as exc:
        return IngestResult(errors=[f"invalid YAML: {exc}"])
    return IngestResult(value=values[0] if len(values) == 1 else values)


def parse_xml_bounded(data: Union[bytes, str],
                      max_bytes: int = DEFAULT_MAX_FILE_BYTES,
                      max_depth: int = DEFAULT_MAX_DEPTH,
                      max_elements: int = DEFAULT_MAX_NODES,
                      allow_plist_doctype: bool = False) -> IngestResult:
    """XML with XXE / billion-laughs refusal and depth/element caps.

    Any DOCTYPE with an internal subset, and any ENTITY declaration,
    is refused before the parser runs, so external entities are never
    resolved and entity expansion cannot start.  The one exception is
    the standard external-only Apple plist DOCTYPE when
    ``allow_plist_doctype`` is set (it declares no entities).
    """
    if (err := _bad_limits(max_bytes=max_bytes, max_depth=max_depth,
                           max_elements=max_elements)):
        return IngestResult(errors=[err])
    text, res = _as_text(data, max_bytes)
    if text is None:
        return res
    if re.search(r"<!\s*ENTITY\b", text, re.IGNORECASE):
        return IngestResult(errors=["XML ENTITY declarations refused"])
    if re.search(r"<!\s*DOCTYPE\b[^>]*\[", text, re.IGNORECASE):
        return IngestResult(
            errors=["XML DOCTYPE internal subset refused"])
    if re.search(r"<!\s*DOCTYPE\b", text, re.IGNORECASE):
        plist_ok = allow_plist_doctype and re.search(
            r"<!\s*DOCTYPE\s+plist\s+PUBLIC\s+"
            r"[\"']-//Apple//DTD PLIST 1\.0//EN[\"']\s+"
            r"[\"']http://www\.apple\.com/DTDs/PropertyList-1\.0\.dtd"
            r"[\"']\s*>", text, re.IGNORECASE)
        if not plist_ok:
            return IngestResult(errors=["XML DOCTYPE declarations refused"])
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError, RecursionError) as exc:
        return IngestResult(errors=[f"invalid XML: {exc}"])
    # Iterative walk: depth/element caps without recursion.
    count = 0
    stack: List[Tuple[Any, int]] = [(root, 1)]
    while stack:
        elem, depth = stack.pop()
        count += 1
        if count > max_elements:
            return IngestResult(
                errors=[f"XML element count exceeds cap {max_elements}"],
                truncated=True)
        if depth > max_depth:
            return IngestResult(
                errors=[f"XML nesting exceeds depth cap {max_depth}"],
                truncated=True)
        stack.extend((child, depth + 1) for child in elem)
    return IngestResult(value=root)


# -------------------------------------------------------------------- flatten
def flatten_to_lines(data: Any,
                     max_lines: int = DEFAULT_MAX_LINES,
                     max_line_chars: int = DEFAULT_MAX_LINE_CHARS,
                     max_nodes: int = DEFAULT_MAX_NODES,
                     max_depth: int = DEFAULT_MAX_DEPTH) -> IngestResult:
    """Flatten nested config data to ``path = value`` lines, bounded.

    Generalized from the privacy lane's flatten: dict/list/tuple/set
    nesting becomes dotted paths, multi-line strings split, cycles and
    runaway structures stop at the node/depth/line budgets with
    ``truncated`` set instead of hanging.
    """
    if (err := _bad_limits(max_lines=max_lines,
                           max_line_chars=max_line_chars,
                           max_nodes=max_nodes, max_depth=max_depth)):
        return IngestResult(errors=[err])
    lines: List[str] = []
    errors: List[str] = []
    truncated = False
    nodes = 0
    # Iterative DFS; (value, prefix, depth, container_ids_on_path)
    stack: List[Tuple[Any, str, int, frozenset]] = [(data, "", 0, frozenset())]
    while stack:
        value, prefix, depth, seen = stack.pop()
        nodes += 1
        if nodes > max_nodes or len(lines) >= max_lines:
            truncated = True
            break
        if depth > max_depth:
            truncated = True
            continue
        if isinstance(value, (dict, list, tuple, set)):
            if id(value) in seen:
                errors.append(f"cycle at {prefix or '<root>'} skipped")
                continue
            seen = seen | {id(value)}
            if isinstance(value, dict):
                items = [(f"{prefix}.{k}" if prefix else str(k), v)
                         for k, v in value.items()]
            else:
                seq = sorted(value, key=repr) if isinstance(value, set) \
                    else list(value)
                items = [(f"{prefix}[{i}]", v) for i, v in enumerate(seq)]
            for name, child in reversed(items):
                stack.append((child, name[:512], depth + 1, seen))
            continue
        if isinstance(value, str) and "\n" in value and not prefix:
            produced = value.splitlines()
        elif isinstance(value, bool):
            produced = [f"{prefix} = {str(value).lower()}"]
        elif value is None:
            produced = [f"{prefix} = none"]
        elif isinstance(value, str) and "\n" in value:
            produced = [f"{prefix} = {part}" for part in value.splitlines()]
        elif prefix:
            produced = [f"{prefix} = {value}"]
        else:
            produced = [str(value)]
        for line in produced:
            if len(lines) >= max_lines:
                truncated = True
                break
            if len(line) > max_line_chars:
                truncated = True
                line = line[:max_line_chars]
            if line.strip():
                lines.append(line)
    return IngestResult(value=lines, errors=errors, truncated=truncated)
