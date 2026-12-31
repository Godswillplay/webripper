"""Real frontend-bundle route extraction (clean-room, static, bounded).

Production SPA bundles (Angular/esbuild, webpack, Vite) hide their
surface differently from hand-written pages:

* route tables use *relative* paths (``{path:"search",...}``) with
  nested ``children:[...]`` and lazy ``loadComponent:()=>import(...)``;
* API bases live in variables/properties (``this.host =
  this.hostServer + "/api/Widgets"``) and call sites use only the
  variable (``this.http.get(this.host + "/search?q=" + term)``), with
  the same property name reused by every service class in the bundle;
* webpack lazy chunks are named by a runtime filename function over
  an id->hash map, never by a literal ``import("...js")``;
* source maps carry the original sources (routes/API calls that
  minification renamed away);
* templates hint at well-known surface with relative references
  (``ftp/legal.md``, bare ``security.txt``);
* minified locals are single letters reused by every method/class
  (``let r=this.host+`/walletExploitAddress``` in one service, a
  constructor param ``r`` in the next): a bare short name is a
  value being interpolated, never a bundle-wide constant, except
  as the whole URL argument right after its own assignment.

This module extracts that surface without executing JS.  Everything
is count/size bounded so a multi-MB minified bundle stays cheap.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

MAX_TEXT_BYTES = 4_000_000
MAX_ITEMS = 600
MAX_CHUNK_REFS = 64
MAX_MAP_REFS = 8
MAX_HINT_CANDIDATES = 24
_MAX_INLINE_MAP_B64 = 6_000_000

_ASSET_EXTS = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css", ".scss", ".less",
    ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".avif", ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".wav", ".ogg", ".webm", ".pdf", ".zip", ".tar",
    ".gz", ".rar", ".7z",
)
_IGNORED_PREFIXES = (
    "/node_modules/", "/__webpack", "/_next/static/", "/static/js/",
    "/static/css/", "/static/img/", "/static/images/", "/static/fonts/",
    "/images/", "/img/", "/fonts/", "/css/", "/assets/",
)
_RELATIVE_API_HEADS = frozenset({
    "rest", "api", "graphql", "auth", "oauth", "oauth2", "rpc",
})
_BASE_NAME = re.compile(
    r"(?:host|base|origin|server|endpoint|api[_-]?(?:url|host|base)|"
    r"backend|gateway)", re.IGNORECASE)
_IDENT = re.compile(r"^[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*$")
_STRING_LITERAL = re.compile(
    r"'(?:\\.|[^'\\\n]){0,400}'|\"(?:\\.|[^\"\\\n]){0,400}\"")
_TEMPLATE_LITERAL = re.compile(r"`(?:\\.|[^`\\]){0,600}`", re.DOTALL)
_ROUTE_PATH = re.compile(r"""\bpath\s*:\s*['"`]([^'"`]{0,200})['"`]""")
_REDIRECT_TO = re.compile(r"""\bredirectTo\s*:\s*['"`]([^'"`]{1,200})['"`]""")
_CHILDREN = re.compile(r"\bchildren\s*:\s*\[")
_ASSIGN = re.compile(
    r"(?:^|[;{,\n])\s*"
    r"((?:(?:const|let|var|private|public|protected|readonly|static|declare)\s+)*)"
    r"((?:this|self)\.[A-Za-z_$][\w$]*|[A-Za-z_$][\w$]*)"
    r"(?:\s*:\s*[A-Za-z_$][\w$<>\[\]| ]{0,40})?"
    r"\s*=(?![=>])\s*")
_CALL = re.compile(
    r"(?:\b(?P<plain>fetch|axios)"
    r"(?:\.(?P<plain_verb>get|post|put|patch|delete|head|options))?"
    r"|\.(?:http|api|client|request|httpClient|_http|restClient)"
    r"\.(?P<verb>get|post|put|patch|delete|head|options)"
    r")"
    r"\s*(?:<[^<>()]{0,80}>)?\s*\(")
_METHOD_OPT = re.compile(
    r"""\bmethod\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]""",
    re.IGNORECASE)
_JSON_BODY = re.compile(r"JSON\s*\.\s*stringify\s*\(\s*\{([^}]{0,1000})\}")
_OBJECT_KEY = re.compile(r"""(?:^|[,{\s])['"]?([A-Za-z_$][\w$-]*)['"]?\s*:""")
_DYNAMIC_IMPORT = re.compile(
    r"""(?:\bimport\s*\(|\bfrom\s*|\bimport\s*)['"`]([^'"`]+\.(?:mjs|cjs|js))['"`]""")
_SOURCE_MAP_REF = re.compile(r"sourceMappingURL=([^\s'\"]+)")
_PUBLIC_PATH = re.compile(
    r"""(?:__webpack_require__\s*\.\s*p|__webpack_public_path__)\s*=\s*['"`]([^'"`]*)['"`]""")
_MAP_ENTRY = re.compile(
    r"""(?:"([^"]{1,80})"|'([^']{1,80})'|(\d{1,10}))\s*:\s*['"`]([^'"`]{1,80})['"`]""")
# webpack filename fn, name+hash maps:
#   "static/js/"+({12:"admin"}[e]||e)+"."+{12:"a1b2"}[e]+".chunk.js"
_WP_NAME_HASH = re.compile(
    r"""['"`]([^'"`]{0,120})['"`]\s*\+\s*\(\s*\{([^{}]{1,4000})\}\s*"""
    r"""\[\s*[A-Za-z_$][\w$]*\s*\]\s*\|\|\s*[A-Za-z_$][\w$]*\s*\)\s*\+\s*"""
    r"""['"`]([^'"`]{0,40})['"`]\s*\+\s*\{([^{}]{1,4000})\}\s*"""
    r"""\[\s*[A-Za-z_$][\w$]*\s*\]\s*\+\s*['"`]([^'"`]{0,40}\.js)['"`]""")
# webpack filename fn, id+hash map:
#   "js/"+e+"."+{101:"aa11"}[e]+".chunk.js"
_WP_ID_HASH = re.compile(
    r"""['"`]([^'"`]{0,120})['"`]\s*\+\s*[A-Za-z_$][\w$]*\s*\+\s*"""
    r"""['"`]([^'"`]{0,40})['"`]\s*\+\s*\{([^{}]{1,4000})\}\s*"""
    r"""\[\s*[A-Za-z_$][\w$]*\s*\]\s*\+\s*['"`]([^'"`]{0,40}\.js)['"`]""")
_CONCAT_LITERALS = re.compile(
    r"""(?:'(?:\\.|[^'\\\n]){1,300}'|"(?:\\.|[^"\\\n]){1,300}")"""
    r"""(?:\s*\+\s*(?:'(?:\\.|[^'\\\n]){1,300}'|"(?:\\.|[^"\\\n]){1,300}"))+""")
_LITERAL_PLUS_IDENT = re.compile(
    r"""['"`](/(?:[A-Za-z0-9_\-./{}:?=&%]+))['"`]\s*\+\s*"""
    r"""([A-Za-z_$][\w$.]*)(?:\s*\+\s*['"`]([^'"`]{0,120})['"`])?""")
_HINT_DIR_FILE = re.compile(
    r"^(ftp|uploads?|backups?|files|downloads?|docs|swagger-ui|api-docs)"
    r"/([A-Za-z0-9_\-./{}]+)$")
_BARE_WELL_KNOWN = {
    "security.txt": ("/.well-known/security.txt", "/security.txt"),
    "robots.txt": ("/robots.txt",),
    "sitemap.xml": ("/sitemap.xml",),
    "humans.txt": ("/humans.txt",),
    "manifest.json": ("/manifest.json",),
    "manifest.webmanifest": ("/manifest.webmanifest",),
    "openapi.json": ("/openapi.json",),
    "openapi.yaml": ("/openapi.yaml",),
    "swagger.json": ("/swagger.json",),
    "openid-configuration": ("/.well-known/openid-configuration",),
    "oauth-authorization-server": ("/.well-known/oauth-authorization-server",),
    "jwks.json": ("/.well-known/jwks.json",),
    "swagger-ui": ("/swagger-ui/",),
    "api-docs": ("/api-docs",),
}


@dataclass
class BundleSurface:
    routes: List[str] = field(default_factory=list)
    api_calls: List[Dict[str, Any]] = field(default_factory=list)
    paths: List[str] = field(default_factory=list)
    chunk_refs: List[str] = field(default_factory=list)
    source_map_refs: List[str] = field(default_factory=list)
    inline_source_maps: List[str] = field(default_factory=list)
    well_known_candidates: List[str] = field(default_factory=list)
    source: str = ""


# ---------------------------------------------------------------------------
# Small JS-expression helpers (bounded, never execute)
# ---------------------------------------------------------------------------

def _split_top(expr: str, sep: str = "+") -> List[str]:
    """Split on top-level sep; string/template/bracket aware.

    Template interpolations (``${...}``) nest code inside a template,
    so quote state is a stack: entering ``${`` pushes a marker with
    the bracket depth, the matching ``}`` pops back to the template.
    """
    parts: List[str] = []
    depth = 0
    stack: List[Tuple[str, int]] = []  # (quote char or "${", depth)
    escaped = False
    cur: List[str] = []
    i = 0
    while i < len(expr):
        ch = expr[i]
        top = stack[-1][0] if stack else ""
        if escaped:
            cur.append(ch)
            escaped = False
        elif top in ("'", '"'):
            cur.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == top:
                stack.pop()
        elif top == "`":
            cur.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == "$" and expr[i + 1:i + 2] == "{":
                cur.append("{")
                depth += 1
                stack.append(("${", depth))
                i += 1
            elif ch == "`":
                stack.pop()
        elif ch in ("'", '"', "`"):
            stack.append((ch, depth))
            cur.append(ch)
        elif ch in "({[":
            depth += 1
            cur.append(ch)
        elif ch in ")}]":
            if ch == "}" and stack and stack[-1] == ("${", depth):
                stack.pop()
            depth -= 1
            cur.append(ch)
        elif ch == sep and depth == 0 and not stack:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    if cur or expr.strip():
        parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _balanced_end(text: str, start: int, limit: int = 4000) -> int:
    """Index just past the bracket matching text[start]."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    open_ch = text[start]
    close_ch = pairs.get(open_ch, ")")
    depth = 0
    quote = ""
    escaped = False
    end = min(len(text), start + limit)
    pos = start
    while pos < end:
        ch = text[pos]
        if escaped:
            escaped = False
        elif quote:
            if ch == "\\":
                escaped = True
            elif quote == "`" and ch == "$" and text[pos + 1:pos + 2] == "{":
                pos = _balanced_end(text, pos + 1, limit)
                continue
            elif ch == quote:
                quote = ""
        elif ch in ("'", '"', "`"):
            quote = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return pos + 1
        elif ch in pairs:
            pos = _balanced_end(text, pos, limit)
            continue
        pos += 1
    return end


def _rhs_end(text: str, start: int, limit: int = 500) -> int:
    """End of an assignment RHS: top-level , ; } or newline."""
    depth = 0
    quote = ""
    escaped = False
    end = min(len(text), start + limit)
    pos = start
    while pos < end:
        ch = text[pos]
        if escaped:
            escaped = False
        elif quote:
            if ch == "\\":
                escaped = True
            elif quote == "`" and ch == "$" and text[pos + 1:pos + 2] == "{":
                pos = _balanced_end(text, pos + 1, limit)
                continue
            elif ch == quote:
                quote = ""
        elif ch in ("'", '"', "`"):
            quote = ch
        elif ch in "({[":
            depth += 1
        elif ch in ")}]":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and ch in ",;\n":
            break
        pos += 1
    return pos


def _looks_like_path(path: str) -> bool:
    if not path or not path.startswith("/") or "//" in path:
        return False
    if len(path) < 3 or len(path) > 300:
        return False
    only = path.split("?", 1)[0].split("#", 1)[0]
    # Vendor bundles carry regex/base64 alphabets ("/UO~O$^/VO$",
    # "/g,`") that start with a slash but are not paths.
    if not re.fullmatch(r"/[A-Za-z0-9_\-./{}%~+@:=&]*", only):
        return False
    low = only.lower()
    if low.startswith(_IGNORED_PREFIXES) or low.endswith(_ASSET_EXTS):
        return False
    if re.fullmatch(r"/\d{4}/\d{1,2}(?:/\d{1,2})?", only):
        return False  # date string, not a route
    segments = [s for s in only.split("/") if s]
    if not segments:
        return False
    first = segments[0]
    # "/20", "/403" (route tables keep those), "/{id}": a first
    # segment with no letter is a fragment, not surface.
    if len(first) < 2 or not re.search(r"[A-Za-z]", first) \
            or first.startswith("{") \
            or (first.startswith(".") and first != ".well-known"):
        return False
    return True


# ---------------------------------------------------------------------------
# Constant propagation: this.host = this.hostServer + "/api/Widgets"
# ---------------------------------------------------------------------------

# (position, key, value, kind) -- value "" marks an origin/base
# variable; kind is "prop" (this.host, name survives minification)
# or "var" (plain variable).  The kinds never cross-resolve: a
# ``this.value = r`` constructor param must not inherit a path
# constant that some other method stored in a local ``r``.
_Assignment = Tuple[int, str, str, str]

# A minified local used as the whole URL argument resolves only
# against an assignment this close before it (its own method).
_LOCAL_WHOLE_MAX_DIST = 1000


def _is_minified_name(key: str) -> bool:
    return len(key) <= 2


def _placeholder(key: str) -> str:
    # ``{t}`` says nothing; minified names normalize to ``{id}``.
    return "{id}" if _is_minified_name(key) else "{" + key + "}"


def _lookup(assignments: List[_Assignment], key: str, pos: int,
            kind: Optional[str] = None,
            max_dist: Optional[int] = None) -> Optional[str]:
    """Nearest preceding assignment of key (classes reuse this.host)."""
    best: Optional[str] = None
    best_pos = -1
    for apos, akey, value, akind in assignments:
        if akey == key and apos <= pos and apos > best_pos \
                and (kind is None or akind in (kind, "both")):
            best, best_pos = value, apos
    if best is not None:
        if max_dist is not None and pos - best_pos > max_dist:
            return None
        return best
    if max_dist is not None:
        return None
    # Fall back to the only/first assignment overall.
    for apos, akey, value, akind in assignments:
        if akey == key and (kind is None or akind in (kind, "both")):
            return value
    return None


def _ident_value(expr: str, pos: int,
                 assignments: List[_Assignment]) -> Optional[str]:
    """Constant value of an identifier expression, or None.

    Dotted names are properties (``this.host``, ``env.hostServer``)
    and resolve against property assignments.  Bare descriptive
    names resolve against plain variables.  Bare minified names
    (``t``, ``r``, ``id``) never resolve here: in a minified bundle
    they are per-method locals/params, so the nearest preceding
    ``let t = <path>`` in an unrelated method is poison, not a
    constant.  The one exception is a minified local used as the
    whole URL argument, handled by the caller.
    """
    key = expr.split(".")[-1].strip()
    if "." in expr:
        return _lookup(assignments, key, pos, kind="prop")
    if _is_minified_name(key):
        return None
    return _lookup(assignments, key, pos, kind="var")


def _resolve_expr(expr: str, pos: int,
                  assignments: List[_Assignment], *,
                  allow_local_whole: bool = False) -> str:
    """Resolve a URL expression to a path, or "" if not recognizable.

    Literals/templates/concatenation join; known variables substitute
    their constant value; unknown leading variables are origin bases
    and drop out; other unknowns become ``{name}`` placeholders
    (``{id}`` for minified names).  ``allow_local_whole`` is for
    call sites only: ``http.post(r, body)`` where ``r`` was assigned
    a URL in the same method a few tokens earlier.
    """
    expr = (expr or "").strip()
    if not expr or len(expr) > 600:
        return ""
    parts = _split_top(expr, "+")
    out: List[str] = []
    leading_unknown = ""  # key of an unresolved leading variable
    for idx, part in enumerate(parts):
        part = part.strip()
        if len(part) >= 2 and part[0] in ("'", '"') and part[-1] == part[0]:
            out.append(part[1:-1])
        elif len(part) >= 2 and part[0] == "`" and part[-1] == "`":
            inner = part[1:-1]
            leading_keys: List[str] = []

            def _sub(m: "re.Match[str]") -> str:
                inner_expr = m.group(1).strip()
                if _IDENT.match(inner_expr):
                    key = inner_expr.split(".")[-1].strip()
                    value = _ident_value(inner_expr, pos, assignments)
                    if value is not None:
                        return value
                    if m.start() == 0 and not any(out):
                        leading_keys.append(key)
                        return ""  # leading origin/base variable
                    return _placeholder(key)
                return "{id}"

            resolved = re.sub(r"\$\{([^{}]+)\}", _sub, inner)
            if "${" in resolved:
                return ""
            if leading_keys and not leading_unknown:
                leading_unknown = leading_keys[0]
            out.append(resolved)
        elif _IDENT.match(part):
            key = part.split(".")[-1].strip()
            value = _ident_value(part, pos, assignments)
            if value is None and allow_local_whole \
                    and len(parts) == 1 and "." not in part \
                    and _is_minified_name(key):
                value = _lookup(assignments, key, pos, kind="var",
                                max_dist=_LOCAL_WHOLE_MAX_DIST)
            if value is not None:
                out.append(value)
            elif idx == 0 and len(parts) > 1:
                leading_unknown = key
                out.append("")  # leading origin/base variable
            elif idx == 0 and len(parts) == 1:
                return ""  # bare unknown variable: not a URL we know
            else:
                out.append(_placeholder(key))
        else:
            m = re.match(
                r"(?:encodeURIComponent|String)\s*\(\s*(.+?)\s*\)$",
                part, re.DOTALL)
            if m and _IDENT.match(m.group(1).strip()):
                out.append(_placeholder(
                    m.group(1).strip().split(".")[-1]))
            else:
                return ""
    url = "".join(out)
    if leading_unknown:
        # {host}/application-version is a fragment of a path-valued
        # base we could not resolve; only origin/base-named variables
        # or full API-path suffixes may drop the leading variable.
        base_like = re.search(
            r"base|origin|server|backend|gateway|api_?url|api_?host",
            leading_unknown, re.IGNORECASE)
        api_head = re.match(
            r"/(?:api|rest|auth|graphql|oauth2?|ftp|v[0-9]+)(?:/|$|\?)",
            url, re.IGNORECASE)
        if not base_like and not api_head:
            return ""
    if url.startswith("{"):
        # {base}/rest/... -> /rest/... ; {id} alone is not a path.
        m = re.match(r"^\{[A-Za-z_$][\w$]*\}(/.*)$", url, re.DOTALL)
        if not m:
            return ""
        url = m.group(1)
    if not url.startswith("/"):
        head = url.split("/", 1)[0].lower()
        if head in _RELATIVE_API_HEADS and "/" in url:
            url = "/" + url
        else:
            return ""
    if any(ch in url for ch in (" ", "<", ">", "\\", '"', "'")):
        return ""
    # whoami${queryParam} / whoami+queryVar: a query-string variable
    # glued to the last path segment is not part of the path.  A
    # placeholder glued before a file extension (order_{id}.pdf)
    # stays: it is part of the filename.
    url = re.sub(r"(?<=[A-Za-z0-9])\{[A-Za-z_$][\w$]*\}(?=$|[/?#])",
                 "", url)
    return url[:300]


def _collect_assignments(text: str) -> List[_Assignment]:
    assignments: List[_Assignment] = []
    for m in _ASSIGN.finditer(text):
        if len(assignments) >= 4000:
            break
        decl, name = m.group(1), m.group(2)
        key = name.split(".")[-1]
        rhs_start = m.end()
        rhs = text[rhs_start:_rhs_end(text, rhs_start)].strip()
        if not rhs or len(rhs) > 500:
            continue
        # Arrow functions / object literals / calls are not path consts,
        # unless the call is a plain wrapper around a literal.
        if rhs.startswith(("{", "[", "function", "class")) or "=>" in rhs:
            continue
        # this.host -> prop; let/const/var -> var; a bare descriptive
        # name is an Angular class field in minified bundles
        # (``host=this.hostServer+`/api/X```, no ``this.`` on the
        # declaration) and resolves as both.
        if "." in name:
            kind = "prop"
        elif re.search(r"\b(?:let|const|var)\b", decl):
            kind = "var"
        elif decl.strip():
            kind = "prop"  # TS field modifiers (private/readonly/...)
        elif _is_minified_name(key):
            kind = "var"
        else:
            kind = "both"
        value = _resolve_expr(rhs, m.start(), assignments)
        if value and _looks_like_path(value.split("?")[0]):
            assignments.append(
                (m.start(), key, value.split("?")[0], kind))
        elif _BASE_NAME.search(key) and _IDENT.match(rhs):
            # this.hostServer = environment.hostServer -> origin base.
            assignments.append((m.start(), key, "", kind))
    return assignments


# ---------------------------------------------------------------------------
# Route tables (relative Angular/React/Vue paths, nested children)
# ---------------------------------------------------------------------------

def _clean_route(raw: str) -> str:
    val = (raw or "").strip()
    if not val or val in ("**", "*") or val.endswith("/**"):
        val = val[:-3] if val.endswith("/**") else ""
        if not val:
            return ""
    if any(ch in val for ch in (" ", "<", ">", "\\", ".", '"', "'")):
        return ""
    if val.endswith("/") and len(val) > 1:
        return ""  # asset/dir prefix, not a route-table entry
    if not val.startswith("/"):
        if not re.fullmatch(r"[A-Za-z0-9_\-/:*]+", val):
            return ""
        val = "/" + val
    return val[:300]


def _join_route(prefix: str, child: str) -> str:
    child = (child or "").strip()
    if not child:
        return _clean_route(prefix)
    if child.startswith("/"):
        return _clean_route(child)
    base = _clean_route(prefix)
    if not base:
        return _clean_route(child)
    return (base.rstrip("/") + "/" + child.strip("/"))[:300]


def _parse_route_array(array_text: str, prefix: str, routes: Set[str]) -> None:
    i = 0
    while i < len(array_text) and len(routes) < MAX_ITEMS:
        brace = array_text.find("{", i)
        if brace < 0:
            return
        end = _balanced_end(array_text, brace, 20000)
        item = array_text[brace:end]
        pm = _ROUTE_PATH.search(item)
        if pm:
            full = _join_route(prefix, pm.group(1))
            if full:
                routes.add(full)
            cm = _CHILDREN.search(item)
            if cm:
                arr_start = cm.end() - 1
                arr_end = _balanced_end(item, arr_start, 20000)
                _parse_route_array(item[arr_start:arr_end],
                                   full or prefix, routes)
        i = end


def _extract_routes(text: str) -> Set[str]:
    routes: Set[str] = set()
    consumed: List[Tuple[int, int]] = []
    for m in _ROUTE_PATH.finditer(text):
        if len(routes) >= MAX_ITEMS:
            break
        if any(a <= m.start() < b for a, b in consumed):
            continue
        window = text[m.end():m.end() + 3000]
        cm = _CHILDREN.search(window)
        if cm and not _ROUTE_PATH.search(window[:cm.start()]):
            arr_start = m.end() + cm.end() - 1
            arr_end = _balanced_end(text, arr_start, 20000)
            consumed.append((arr_start, arr_end))
            parent = _clean_route(m.group(1)) or "/"
            if parent != "/":
                routes.add(parent)
            _parse_route_array(text[arr_start:arr_end], parent, routes)
            continue
        route = _clean_route(m.group(1))
        if route:
            routes.add(route)
    for m in _REDIRECT_TO.finditer(text):
        route = _clean_route(m.group(1))
        if route:
            routes.add(route)
    return routes


# ---------------------------------------------------------------------------
# Chunk references (dynamic import, webpack runtime map, Vite mapDeps)
# ---------------------------------------------------------------------------

def _parse_chunk_map(map_text: str) -> Dict[str, str]:
    entries: Dict[str, str] = {}
    for m in _MAP_ENTRY.finditer(map_text):
        key = m.group(1) or m.group(2) or m.group(3) or ""
        if key:
            entries[key] = m.group(4)
    return entries


def extract_chunk_refs(text: str) -> List[str]:
    """Lazy chunk filenames a bundle can load, in discovery order."""
    if not text:
        return []
    content = text[:MAX_TEXT_BYTES]
    refs: List[str] = []

    def _add(ref: str) -> None:
        ref = (ref or "").strip()
        if not ref or ref.startswith(("http://", "https://", "//", "data:")):
            return
        if ref not in refs and len(refs) < MAX_CHUNK_REFS:
            refs.append(ref)

    public_path = ""
    pm = _PUBLIC_PATH.search(content)
    if pm:
        public_path = pm.group(1)

    def _with_public(filename: str) -> str:
        if filename.startswith("/") or not public_path:
            return filename
        if public_path.startswith(("http://", "https://", "//")):
            return ""  # cross-origin chunk host: out of scope here
        return public_path.rstrip("/") + "/" + filename.lstrip("/")

    wp_matches = _WP_NAME_HASH.finditer(content) \
        if ("__webpack" in content or ".chunk.js" in content) else []
    for m in wp_matches:
        prefix, name_map, mid, hash_map, suffix = m.groups()
        names = _parse_chunk_map(name_map)
        hashes = _parse_chunk_map(hash_map)
        for chunk_id, digest in hashes.items():
            filename = (prefix + names.get(chunk_id, chunk_id) + mid
                        + digest + suffix)
            _add(_with_public(filename))
    wp_id_matches = _WP_ID_HASH.finditer(content) \
        if ("__webpack" in content or ".chunk.js" in content) else []
    for m in wp_id_matches:
        prefix, mid, hash_map, suffix = m.groups()
        for chunk_id, digest in _parse_chunk_map(hash_map).items():
            _add(_with_public(prefix + chunk_id + mid + digest + suffix))
    for m in _DYNAMIC_IMPORT.finditer(content):
        ref = m.group(1)
        if ref.startswith(("./", "../", "/")):
            _add(ref)
    # Vite: __vite__mapDeps=(i,m=...,d=(m.f||(m.f=["assets/a.js",...])))
    for m in re.finditer(r"__vite__mapDeps", content):
        window = content[m.start():m.start() + 4000]
        arr = re.search(r"m\.f\s*=\s*\[([^\]]{1,3000})\]", window)
        if arr:
            for sm in _STRING_LITERAL.finditer(arr.group(1)):
                literal = sm.group(0)[1:-1]
                if literal.endswith((".js", ".mjs", ".cjs")):
                    _add(literal)
    return refs


# ---------------------------------------------------------------------------
# Source maps + well-known hints
# ---------------------------------------------------------------------------

def extract_source_map_refs(text: str) -> Tuple[List[str], List[str]]:
    """(external refs, decoded inline map documents)."""
    refs: List[str] = []
    inline: List[str] = []
    if not text:
        return refs, inline
    for m in _SOURCE_MAP_REF.finditer(text[:MAX_TEXT_BYTES]):
        ref = m.group(1).strip().rstrip("*/")
        if ref.startswith("data:"):
            if len(inline) >= 2:
                continue
            header, _, payload = ref.partition(",")
            if "base64" not in header or len(payload) > _MAX_INLINE_MAP_B64:
                continue
            try:
                decoded = base64.b64decode(payload, validate=False)
                doc = json.loads(decoded.decode("utf-8", "ignore"))
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            if isinstance(doc, dict) and doc.get("sources"):
                inline.append(decoded.decode("utf-8", "ignore"))
        elif ref and ref not in refs and len(refs) < MAX_MAP_REFS:
            if not ref.startswith(("http://", "https://", "//")):
                refs.append(ref)
    return refs, inline


def _string_contents(text: str) -> List[str]:
    contents: List[str] = []
    for m in _STRING_LITERAL.finditer(text):
        contents.append(m.group(0)[1:-1])
        if len(contents) >= 20000:
            break
    return contents


def well_known_candidates(text: str,
                          extra_paths: Optional[List[str]] = None) -> List[str]:
    """Well-known paths a bundle hints at (candidates, to be verified).

    Relative references in templates (``ftp/legal.md``) and bare
    well-known names (``security.txt``) expand to origin paths.
    """
    candidates: List[str] = []

    def _add(path: str) -> None:
        if path and path not in candidates \
                and len(candidates) < MAX_HINT_CANDIDATES:
            candidates.append(path)

    literals = _string_contents(text[:MAX_TEXT_BYTES]) if text else []
    if text:
        # Hints also live in template literals
        # (`${host}/ftp/order_${id}.pdf`): interpolations become
        # {id} so the directory hint survives, the filename does not.
        for m in _TEMPLATE_LITERAL.finditer(text[:MAX_TEXT_BYTES]):
            inner = re.sub(r"\$\{[^{}]*\}", "{id}", m.group(0)[1:-1])
            literals.append(inner)
            if len(literals) >= 30000:
                break
    for literal in literals + list(extra_paths or []):
        # Leading interpolation is the origin/base: {id}/ftp/... and
        # /{id}/ftp/... both hint at /ftp/.
        val = re.sub(r"^/?\{id\}(?=/)", "", literal.strip())
        if not val or len(val) > 200 or " " in val:
            continue
        if val.startswith("/.well-known/") or val.startswith(".well-known/"):
            _add("/" + val.lstrip("/"))
            continue
        bare = val.rsplit("/", 1)[-1] if "/" not in val else val
        if val in _BARE_WELL_KNOWN:
            for cand in _BARE_WELL_KNOWN[val]:
                _add(cand)
            continue
        if bare in _BARE_WELL_KNOWN and "/" not in val:
            for cand in _BARE_WELL_KNOWN[bare]:
                _add(cand)
            continue
        m = _HINT_DIR_FILE.match(val.lstrip("/"))
        if m and not val.startswith(("http://", "https://")):
            if "{" not in val:  # templated filename: parent dir only
                _add("/" + val.lstrip("/").split("?")[0])
            _add("/" + m.group(1) + "/")
    return candidates


# ---------------------------------------------------------------------------
# Main entry
# ---------------------------------------------------------------------------

_BUNDLE_CACHE = None


def bundle_cache_stats() -> Dict[str, int]:
    return _bundle_cache().stats()


def _bundle_cache():
    global _BUNDLE_CACHE
    if _BUNDLE_CACHE is None:
        from .perf_cache import ContentCache
        _BUNDLE_CACHE = ContentCache(max_entries=64)
    return _BUNDLE_CACHE


def analyze_bundle(text: str, *, source: str = "") -> BundleSurface:
    """Extract routes/API calls/paths/chunks/maps/hints from a bundle.

    Memoized by content hash: endpoints and client_discovery analyze
    the same chunks in one cold scan. ``source`` is only a label, so
    it is re-stamped on the cached copy instead of keying the cache.
    """
    if not text:
        return BundleSurface(source=source)
    cache = _bundle_cache()
    key = cache.key_for(text[:MAX_TEXT_BYTES])
    cached = cache.get(key)
    if cached is not None:
        cached.source = source
        for call in cached.api_calls:
            call["source"] = source
        return cached
    surface = _analyze_bundle_uncached(text, source=source)
    cache.put(key, surface)
    return surface


def _analyze_bundle_uncached(text: str, *, source: str = "") -> BundleSurface:
    surface = BundleSurface(source=source)
    if not text:
        return surface
    content = text[:MAX_TEXT_BYTES]
    assignments = _collect_assignments(content)

    surface.routes = sorted(_extract_routes(content))[:MAX_ITEMS]

    calls: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for m in _CALL.finditer(content):
        if len(calls) >= MAX_ITEMS:
            break
        open_paren = m.end() - 1
        call_end = _balanced_end(content, open_paren, 4000)
        inner = content[open_paren + 1:call_end - 1] \
            if call_end > open_paren + 1 else ""
        args = _split_top(inner, ",")
        if not args:
            continue
        url = _resolve_expr(args[0], m.start(), assignments,
                            allow_local_whole=True)
        if not url:
            continue
        verb = (m.group("verb") or m.group("plain_verb") or "").upper()
        if not verb:
            mm = _METHOD_OPT.search(inner[:2000])
            verb = mm.group(1).upper() if mm else "GET"
        path, _, query = url.partition("?")
        if not _looks_like_path(path):
            continue
        params = [k for k in re.findall(r"(?:^|&)([A-Za-z_][\w\-]*)=", query)]
        bm = _JSON_BODY.search(inner[:2000])
        if bm:
            for key in _OBJECT_KEY.findall(bm.group(1)):
                if key not in params:
                    params.append(key)
            for part in _split_top(bm.group(1), ","):
                if _IDENT.match(part.strip()) and "." not in part:
                    key = part.strip()
                    if key not in params:
                        params.append(key)
        # Concrete query strings are distinct call keys; placeholder
        # queries merge into the bare path with named params.
        key = (verb, path, query if query and "{" not in query else "")
        entry = calls.setdefault(key, {
            "method": verb, "path": path, "url": url,
            "params": [], "source": source,
        })
        for p in params:
            if p not in entry["params"]:
                entry["params"].append(p)
    surface.api_calls = sorted(
        calls.values(), key=lambda c: (c["path"], c["method"]))

    paths: Set[str] = set()
    # Constant API bases are surface even when no call uses them bare.
    for _pos, _key, value, _kind in assignments:
        if value and _looks_like_path(value) \
                and not (value.endswith("/") and value.count("/") == 2):
            paths.add(value)
    for m in _STRING_LITERAL.finditer(content):
        # A literal that is an operand of "+" is a fragment of a larger
        # expression ("/search?q=" in host+"/search?q="+term); the
        # joined form is recovered by call/concat resolution, and the
        # fragment alone would be a phantom endpoint.
        before = content[max(0, m.start() - 8):m.start()].rstrip()
        after = content[m.end():m.end() + 8].lstrip()
        if before.endswith("+") or after.startswith("+"):
            continue
        val = m.group(0)[1:-1].strip()
        only = val.split("?")[0]
        if only.endswith("/") and only.count("/") == 2:
            continue  # single-segment dir prefix (public path etc.)
        if _looks_like_path(only):
            paths.add(only)
        elif "/" in val and val.split("/", 1)[0].lower() in _RELATIVE_API_HEADS:
            candidate = "/" + only
            if _looks_like_path(candidate):
                paths.add(candidate)
        else:
            hm = _HINT_DIR_FILE.match(val)
            if hm:
                paths.add("/" + only)
        if len(paths) >= MAX_ITEMS:
            break
    concat_matches = _CONCAT_LITERALS.finditer(content) \
        if ('"/' in content or "'/" in content) else []
    for m in concat_matches:
        joined = "".join(
            lit[1:-1] for lit in re.findall(
                r"'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"", m.group(0)))
        if _looks_like_path(joined.split("?")[0]):
            paths.add(joined.split("?")[0])
    for m in _LITERAL_PLUS_IDENT.finditer(content):
        base, ident, suffix = m.group(1), m.group(2), m.group(3) or ""
        if ident in ("encodeURIComponent", "String"):
            continue  # query-value wrapper, base is a fragment here
        if base.split("?")[0].count("/") < 2 and not suffix:
            continue  # single-segment fragment of a host+path concat
        key = ident.split(".")[-1]
        value = _ident_value(ident, m.start(), assignments)
        if value is not None and not value:
            continue  # base var: literal already counted on its own
        if value is None and not suffix and not base.endswith("/"):
            continue  # "/whoami"+queryVar: glued var is not a segment
        candidate = base + (value if value
                            else _placeholder(key)) + suffix
        if _looks_like_path(candidate.split("?")[0]):
            paths.add(candidate.split("?")[0])
    template_paths: List[str] = []
    for m in _TEMPLATE_LITERAL.finditer(content):
        resolved = _resolve_expr(m.group(0), m.start(), assignments)
        if not resolved:
            continue
        path = resolved.split("?")[0]
        template_paths.append(path)
        # Same fragment rule as string literals: host+`/version`
        # is an operand, not an endpoint on its own.
        before = content[max(0, m.start() - 8):m.start()].rstrip()
        after = content[m.end():m.end() + 8].lstrip()
        if before.endswith("+") or after.startswith("+"):
            continue
        if _looks_like_path(path):
            paths.add(path)
        if len(paths) >= MAX_ITEMS:
            break
    surface.paths = sorted(paths)[:MAX_ITEMS]

    surface.chunk_refs = extract_chunk_refs(content)
    refs, inline = extract_source_map_refs(content)
    surface.source_map_refs = refs
    surface.inline_source_maps = inline
    surface.well_known_candidates = well_known_candidates(
        content, extra_paths=template_paths)
    return surface
