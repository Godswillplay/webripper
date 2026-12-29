"""
Minimal, safe, zero-dependency YAML subset parser for HTTP check templates.

Supported subset:
  - Block mappings (nested dicts) and block sequences (including `- key: val`)
  - Flow mappings ({k: v}) and flow sequences ([a, b, c])
  - Single- and double-quoted strings with standard escape handling
  - Literal (|) and folded (>) block scalars with optional chomping (-, +)
  - Booleans, null (~, null, empty), integers, floats, plain strings
  - Comments (# ...) and document markers (---, ...)

Safety guarantees:
  - Never executes arbitrary Python constructors or YAML tags (e.g. !!python/*).
  - Returns only plain Python primitives: dict, list, str, int, float, bool, None.
"""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple


class YamlParseError(ValueError):
    """Raised when a YAML template document cannot be parsed safely."""


# Hostile-template guards: deeply nested flow/block collections recurse
# in this parser, so cap depth (and input size) well below Python's
# recursion limit and report a parse error instead of crashing.
MAX_YAML_DEPTH = 100
MAX_YAML_CHARS = 2_000_000


_UNSAFE_TAG_RE = re.compile(r"^!!(?:python|binary|ruby|java|js)\b|^![A-Za-z0-9_]", re.IGNORECASE)
_INT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)\.[0-9]+(?:[eE][+-]?[0-9]+)?$")


def _strip_inline_comment(line: str) -> str:
    """Strip an unquoted `# ...` comment from a YAML line."""
    in_single = False
    in_double = False
    escaped = False
    i = 0
    length = len(line)
    while i < length:
        ch = line[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if i + 1 < length and line[i + 1] == "'":
                    i += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _unescape_double_quoted(raw: str) -> str:
    """Decode standard escape sequences inside a double-quoted YAML scalar."""
    out: List[str] = []
    i = 0
    n = len(raw)
    escapes = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "\\": "\\",
        '"': '"',
        "'": "'",
        "/": "/",
        "0": "\0",
        "b": "\b",
        "f": "\f",
    }
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < n:
                hex_part = raw[i + 2 : i + 4]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    i += 4
                    continue
            if nxt == "u" and i + 5 < n:
                hex_part = raw[i + 2 : i + 6]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    i += 6
                    continue
            out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _find_matching_delim(text: str, start: int, open_ch: str, close_ch: str) -> int:
    """Find matching closing bracket/brace outside quotes."""
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def _split_flow_items(inner: str) -> List[str]:
    """Split a flow sequence/mapping interior on top-level commas."""
    items: List[str] = []
    buf: List[str] = []
    depth_sq = 0
    depth_br = 0
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if in_double:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            buf.append(ch)
            if ch == "'":
                if i + 1 < n and inner[i + 1] == "'":
                    buf.append("'")
                    i += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
                buf.append(ch)
            elif ch == "'":
                in_single = True
                buf.append(ch)
            elif ch == "[":
                depth_sq += 1
                buf.append(ch)
            elif ch == "]":
                depth_sq -= 1
                buf.append(ch)
            elif ch == "{":
                depth_br += 1
                buf.append(ch)
            elif ch == "}":
                depth_br -= 1
                buf.append(ch)
            elif ch == "," and depth_sq == 0 and depth_br == 0:
                piece = "".join(buf).strip()
                if piece:
                    items.append(piece)
                buf = []
            else:
                buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _split_mapping_kv(text: str, line_no: int) -> Optional[Tuple[str, str]]:
    """Split `key: value` on the first unquoted colon followed by whitespace or EOL."""
    in_single = False
    in_double = False
    escaped = False
    depth_sq = 0
    depth_br = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq = max(0, depth_sq - 1)
            elif ch == "{":
                depth_br += 1
            elif ch == "}":
                depth_br = max(0, depth_br - 1)
            elif ch == ":" and depth_sq == 0 and depth_br == 0:
                if i + 1 == n or text[i + 1] in (" ", "\t"):
                    key_raw = text[:i].strip()
                    val_raw = text[i + 1 :].strip()
                    if not key_raw:
                        raise YamlParseError(f"Line {line_no}: empty mapping key")
                    key = _parse_scalar(key_raw, line_no, force_str=True)
                    return str(key), val_raw
        i += 1
    return None


def _parse_scalar(raw: str, line_no: int, force_str: bool = False,
                  _depth: int = 0) -> Any:
    """Parse a YAML scalar or inline flow collection."""
    if _depth > MAX_YAML_DEPTH:
        raise YamlParseError(f"Line {line_no}: nesting deeper than {MAX_YAML_DEPTH}")
    s = raw.strip()
    if not s:
        return "" if force_str else None

    if _UNSAFE_TAG_RE.match(s):
        raise YamlParseError(f"Line {line_no}: unsupported or unsafe YAML tag '{s.split()[0]}'")

    # Quoted strings
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return _unescape_double_quoted(s[1:-1])
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")

    # Flow sequence
    if not force_str and s.startswith("["):
        end = _find_matching_delim(s, 0, "[", "]")
        if end != len(s) - 1:
            raise YamlParseError(f"Line {line_no}: invalid flow sequence '{s}'")
        inner = s[1:end].strip()
        if not inner:
            return []
        return [_parse_scalar(item, line_no, _depth=_depth + 1)
                for item in _split_flow_items(inner)]

    # Flow mapping
    if not force_str and s.startswith("{"):
        end = _find_matching_delim(s, 0, "{", "}")
        if end != len(s) - 1:
            raise YamlParseError(f"Line {line_no}: invalid flow mapping '{s}'")
        inner = s[1:end].strip()
        if not inner:
            return {}
        mapping: dict = {}
        for item in _split_flow_items(inner):
            kv = _split_mapping_kv(item, line_no)
            if kv is None:
                raise YamlParseError(f"Line {line_no}: expected 'key: value' inside flow mapping, got '{item}'")
            k, v = kv
            mapping[k] = _parse_scalar(v, line_no, _depth=_depth + 1)
        return mapping

    if force_str:
        return s

    lower = s.lower()
    if lower in ("null", "~"):
        return None
    if lower == "true":
        return True
    if lower == "false":
        return False
    if _INT_RE.match(s):
        try:
            return int(s)
        except ValueError:
            return s
    if _FLOAT_RE.match(s):
        try:
            return float(s)
        except ValueError:
            return s
    return s


class _Line:
    __slots__ = ("indent", "text", "raw", "line_no")

    def __init__(self, indent: int, text: str, raw: str, line_no: int) -> None:
        self.indent = indent
        self.text = text
        self.raw = raw
        self.line_no = line_no


def _preprocess(source: str) -> List[_Line]:
    """Strip comments/blank lines and compute indentation levels."""
    lines: List[_Line] = []
    # Normalize CRLF/CR
    raw_lines = source.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for idx, raw in enumerate(raw_lines, start=1):
        if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
            raise YamlParseError(f"Line {idx}: tabs are not supported for indentation")
        stripped_comment = _strip_inline_comment(raw)
        if not stripped_comment.strip():
            continue
        content = stripped_comment.lstrip(" ")
        indent = len(stripped_comment) - len(content)
        lines.append(_Line(indent=indent, text=content, raw=raw, line_no=idx))
    return lines


def _is_seq_item(text: str) -> bool:
    return text == "-" or text.startswith("- ")


def _consume_block_scalar(
    raw_lines: List[str],
    start_raw_idx: int,
    parent_indent: int,
    indicator: str,
) -> Tuple[str, int]:
    """Consume a literal (|) or folded (>) block scalar from raw lines.

    Returns (text, next_line_no_1based).
    """
    style = indicator[0]
    chomp = ""
    if len(indicator) > 1 and indicator[1] in ("-", "+"):
        chomp = indicator[1]

    collected: List[str] = []
    content_indent: Optional[int] = None
    idx = start_raw_idx
    total = len(raw_lines)
    while idx < total:
        raw = raw_lines[idx]
        if not raw.strip():
            collected.append("")
            idx += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent <= parent_indent:
            break
        if content_indent is None:
            content_indent = indent
        slice_at = min(content_indent, indent)
        collected.append(raw[slice_at:])
        idx += 1

    # Handle chomping of trailing blank lines
    trailing_blanks = 0
    while collected and collected[-1] == "":
        collected.pop()
        trailing_blanks += 1

    if style == "|":
        result = "\n".join(collected)
    else:
        # Folded: single newlines become spaces, blank lines preserve paragraph breaks
        parts: List[str] = []
        para: List[str] = []
        for entry in collected:
            if entry == "":
                if para:
                    parts.append(" ".join(para))
                    para = []
                parts.append("")
            else:
                para.append(entry.strip())
        if para:
            parts.append(" ".join(para))
        result = "\n".join(parts)

    if chomp == "-":
        pass
    elif chomp == "+":
        result = result + ("\n" * (trailing_blanks + (1 if collected else 0)))
    else:
        if collected:
            result = result + "\n"

    return result, idx + 1  # 1-based line number of next line to parse


class _Parser:
    def __init__(self, source: str) -> None:
        self._raw_lines = source.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self._lines = _preprocess(source)
        self._pos = 0

    def _skip_until_line_no(self, min_line_no: int) -> None:
        while self._pos < len(self._lines) and self._lines[self._pos].line_no < min_line_no:
            self._pos += 1

    def parse(self) -> Any:
        # Skip leading document markers (---)
        while self._pos < len(self._lines) and self._lines[self._pos].text in ("---", "..."):
            if self._lines[self._pos].text == "...":
                return None
            self._pos += 1
        if self._pos >= len(self._lines):
            return None
        val = self._parse_node(self._lines[self._pos].indent)
        return val

    def _parse_node(self, expected_indent: int, _depth: int = 0) -> Any:
        if _depth > MAX_YAML_DEPTH:
            raise YamlParseError(f"nesting deeper than {MAX_YAML_DEPTH}")
        if self._pos >= len(self._lines):
            return None
        cur = self._lines[self._pos]
        if cur.text in ("---", "..."):
            return None
        if cur.indent < expected_indent:
            return None
        if _is_seq_item(cur.text):
            return self._parse_sequence(cur.indent, _depth)
        if _split_mapping_kv(cur.text, cur.line_no) is not None:
            return self._parse_mapping(cur.indent, _depth=_depth)
        self._pos += 1
        return _parse_scalar(cur.text, cur.line_no)

    def _parse_value(self, val_raw: str, parent_indent: int, line_no: int,
                     _depth: int = 0) -> Any:
        if val_raw in ("|", "|-", "|+", ">", ">-", ">+"):
            text, next_line_no = _consume_block_scalar(
                self._raw_lines, line_no, parent_indent, val_raw
            )
            self._skip_until_line_no(next_line_no)
            return text
        if val_raw == "":
            if self._pos < len(self._lines):
                nxt = self._lines[self._pos]
                if nxt.indent > parent_indent:
                    return self._parse_node(nxt.indent, _depth + 1)
                # Standard YAML allows sequence items aligned with mapping key indent
                if nxt.indent == parent_indent and _is_seq_item(nxt.text):
                    return self._parse_sequence(nxt.indent, _depth + 1)
            return None
        return _parse_scalar(val_raw, line_no)

    def _parse_mapping(self, indent: int, initial: Optional[dict] = None,
                       _depth: int = 0) -> dict:
        result: dict = dict(initial) if initial is not None else {}
        while self._pos < len(self._lines):
            cur = self._lines[self._pos]
            if cur.text in ("---", "..."):
                break
            if cur.indent < indent:
                break
            if cur.indent > indent:
                raise YamlParseError(f"Line {cur.line_no}: unexpected indentation ({cur.indent} > {indent})")
            if _is_seq_item(cur.text):
                break
            kv = _split_mapping_kv(cur.text, cur.line_no)
            if kv is None:
                raise YamlParseError(f"Line {cur.line_no}: expected 'key: value', got '{cur.text}'")
            key, val_raw = kv
            self._pos += 1
            result[key] = self._parse_value(val_raw, indent, cur.line_no, _depth)
        return result

    def _parse_sequence(self, indent: int, _depth: int = 0) -> list:
        result: list = []
        while self._pos < len(self._lines):
            cur = self._lines[self._pos]
            if cur.text in ("---", "..."):
                break
            if cur.indent < indent:
                break
            if cur.indent > indent:
                raise YamlParseError(f"Line {cur.line_no}: unexpected sequence indentation ({cur.indent} > {indent})")
            if not _is_seq_item(cur.text):
                break
            rest = cur.text[1:].lstrip(" ")
            item_indent = cur.indent + (len(cur.text) - len(rest))
            self._pos += 1

            if rest == "":
                if self._pos < len(self._lines) and self._lines[self._pos].indent > indent:
                    result.append(self._parse_node(self._lines[self._pos].indent, _depth + 1))
                else:
                    result.append(None)
                continue

            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                text, next_line_no = _consume_block_scalar(
                    self._raw_lines, cur.line_no, indent, rest
                )
                self._skip_until_line_no(next_line_no)
                result.append(text)
                continue

            kv = _split_mapping_kv(rest, cur.line_no)
            if kv is not None:
                key, val_raw = kv
                first_val = self._parse_value(val_raw, item_indent, cur.line_no, _depth)
                item_map: dict = {key: first_val}
                if self._pos < len(self._lines) and self._lines[self._pos].indent == item_indent:
                    item_map = self._parse_mapping(item_indent, initial=item_map, _depth=_depth)
                elif self._pos < len(self._lines) and self._lines[self._pos].indent > indent:
                    nxt = self._lines[self._pos]
                    if not _is_seq_item(nxt.text):
                        item_map = self._parse_mapping(nxt.indent, initial=item_map, _depth=_depth)
                result.append(item_map)
            else:
                result.append(_parse_scalar(rest, cur.line_no))
        return result


def load_yaml(text: str) -> Any:
    """Parse a safe YAML subset string into plain Python objects."""
    if not isinstance(text, str):
        raise YamlParseError("YAML input must be a string")
    if len(text) > MAX_YAML_CHARS:
        raise YamlParseError(f"YAML input exceeds {MAX_YAML_CHARS} characters")
    try:
        return _Parser(text).parse()
    except RecursionError as exc:  # belt-and-braces behind the depth cap
        raise YamlParseError("YAML nesting too deep") from exc
