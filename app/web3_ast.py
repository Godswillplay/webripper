"""Bounded Solidity AST-ish parser for the Web3 lane (clean-room).

This is deliberately *not* a compiler: it parses provided source text
into contracts, state variables, modifiers, functions, a call graph
and ordered read/write/external-call events, enough for structural
checks (checks-effects-interactions order, guard recognition by
modifier *body*, delegatecall provenance, storage layout) without
resolving imports or inheritance beyond names present in the source.

Everything is offline and bounded: input is truncated, contract /
function / variable counts are capped, and malformed source degrades
to a partial unit instead of raising.  Comments and string contents
are blanked with offsets preserved so evidence lines stay accurate.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

MAX_SRC_CHARS = 2_000_000
MAX_CONTRACTS = 100
MAX_FUNCTIONS = 2000
MAX_STATE_VARS = 2000
MAX_MODIFIERS = 500

_VISIBILITY = ("external", "public", "internal", "private")
_MUTABILITY = ("view", "pure", "payable")
_HEADER_SKIP = {
    "external", "public", "internal", "private", "view", "pure",
    "payable", "virtual", "override", "memory", "calldata", "storage",
    "immutable", "constant", "indexed", "returns", "return",
}
_TYPE_WORDS = {
    "uint", "int", "address", "bool", "bytes", "string", "var",
    "memory", "calldata", "storage", "payable", "indexed",
    "public", "private", "internal", "immutable", "constant",
    "override", "transient", "unchecked",
}
_EXTERNAL_METHODS = ("call", "send", "transfer", "delegatecall",
                     "staticcall")


def strip_comments_strings(src: str) -> str:
    """Blank comments and string contents, preserving offsets/lines."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        two = src[i:i + 2]
        if two == "//":
            j = src.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif two == "/*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif src[i] in ("\"", "'"):
            quote = src[i]
            j = i + 1
            while j < n and src[j] != quote and src[j] != "\n":
                if src[j] == "\\":
                    j += 1
                j += 1
            for k in range(i + 1, min(j, n)):
                out[k] = " "
            i = j + 1
        else:
            i += 1
    return "".join(out)


def _match_maps(src: str) -> Tuple[Dict[int, int], Dict[int, int],
                                    Dict[int, int]]:
    paren: Dict[int, int] = {}
    brace: Dict[int, int] = {}
    bracket: Dict[int, int] = {}
    stacks: Dict[str, List[int]] = {"(": [], "{": [], "[": []}
    targets = {")": ("(", paren), "}": ("{", brace), "]": ("[", bracket)}
    for i, ch in enumerate(src):
        if ch in stacks:
            stacks[ch].append(i)
        elif ch in targets:
            opener, table = targets[ch]
            if stacks[opener]:
                table[stacks[opener].pop()] = i
    return paren, brace, bracket


def split_top_level(text: str, sep: str = ",") -> List[str]:
    """Split on ``sep`` ignoring nested (), [] and {} (bounded)."""
    parts: List[str] = []
    depth = 0
    start = 0
    for i, ch in enumerate(text[:65536]):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == sep and depth == 0:
            parts.append(text[start:i])
            start = i + 1
            if len(parts) >= 200:
                break
    parts.append(text[start:])
    return [p.strip() for p in parts]


@dataclass
class StateVar:
    name: str
    type: str = ""
    visibility: str = ""
    immutable: bool = False
    constant: bool = False
    initializer: str = ""
    offset: int = 0
    contract: str = ""


@dataclass
class ModifierDef:
    name: str
    params: List[str] = field(default_factory=list)
    body: str = ""
    offset: int = 0
    body_offset: int = 0
    contract: str = ""


@dataclass
class ExternalCall:
    receiver: str
    method: str
    offset: int          # offset within the function body
    args: str = ""
    stmt_start: int = 0  # statement start within the body


@dataclass
class FunctionDef:
    name: str
    contract: str = ""
    header: str = ""
    params: List[str] = field(default_factory=list)
    param_types: Dict[str, str] = field(default_factory=dict)
    modifiers: List[str] = field(default_factory=list)
    modifier_args: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    offset: int = 0
    body_offset: int = 0
    has_body: bool = True
    locals: Set[str] = field(default_factory=set)
    assignments: Dict[str, str] = field(default_factory=dict)
    internal_calls: List[str] = field(default_factory=list)
    external_calls: List[ExternalCall] = field(default_factory=list)
    state_reads: List[Tuple[int, str]] = field(default_factory=list)
    state_writes: List[Tuple[int, str]] = field(default_factory=list)

    @property
    def visibility(self) -> str:
        for vis in _VISIBILITY:
            if re.search(r"\b" + vis + r"\b", self.header):
                return vis
        return "public"  # legacy default

    @property
    def mutability(self) -> str:
        for mut in _MUTABILITY:
            if re.search(r"\b" + mut + r"\b", self.header):
                return mut
        return ""

    @property
    def is_public(self) -> bool:
        return self.visibility in ("external", "public")

    @property
    def is_state_changing(self) -> bool:
        return self.mutability not in ("view", "pure") and bool(
            self.state_writes or self.external_calls)


@dataclass
class ContractDef:
    name: str
    kind: str = "contract"
    bases: List[str] = field(default_factory=list)
    state_vars: List[StateVar] = field(default_factory=list)
    functions: List[FunctionDef] = field(default_factory=list)
    modifiers: List[ModifierDef] = field(default_factory=list)
    offset: int = 0
    body_offset: int = 0
    body_end: int = 0

    def function(self, name: str) -> Optional[FunctionDef]:
        for fn in self.functions:
            if fn.name == name:
                return fn
        return None

    def modifier(self, name: str) -> Optional[ModifierDef]:
        for mod in self.modifiers:
            if mod.name == name:
                return mod
        return None

    def state_var(self, name: str) -> Optional[StateVar]:
        for var in self.state_vars:
            if var.name == name:
                return var
        return None


@dataclass
class AstUnit:
    contracts: List[ContractDef] = field(default_factory=list)
    pragma: str = ""
    src: str = ""        # comment/string-stripped source
    errors: List[str] = field(default_factory=list)

    def all_functions(self) -> List[FunctionDef]:
        out: List[FunctionDef] = []
        for contract in self.contracts:
            out.extend(contract.functions)
        return out


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

_CONTRACT_RE = re.compile(
    r"\b(abstract\s+contract|contract|interface|library)\s+"
    r"([A-Za-z_]\w*)\s*(?:is\s+([^{;]+?))?\s*\{")
_MEMBER_RE = re.compile(
    r"\b(function\s+([A-Za-z_]\w*)|constructor|fallback|receive|"
    r"modifier\s+([A-Za-z_]\w*))\s*\(")
_LOCAL_DECL_RE = re.compile(
    r"\b(?:uint\d*|int\d*|address|bool|bytes\d*|string|var|"
    r"[A-Z][A-Za-z0-9_]*)\s+(?:payable\s+|memory\s+|calldata\s+|"
    r"storage\s+)?([A-Za-z_]\w*)\s*(?:=[^=]|;|,|\))")
_ASSIGN_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*[-+*/]?=(?!=)\s*"
    r"([^;]+);")
_TUPLE_ASSIGN_RE = re.compile(r"\(([^()]*)\)\s*=[^=]")


def _parse_params(raw: str) -> Tuple[List[str], Dict[str, str]]:
    names: List[str] = []
    types: Dict[str, str] = {}
    for part in split_top_level(raw)[:100]:
        idents = [w for w in re.findall(r"[A-Za-z_]\w*", part)
                  if w not in ("calldata", "memory", "storage",
                               "indexed")]
        if not idents:
            continue
        if len(idents) >= 2:
            name = idents[-1]
            names.append(name)
            types[name] = " ".join(idents[:-1])
        elif part.strip().endswith("]"):
            continue
    return names, types


def _parse_header(header: str) -> Tuple[List[str], Dict[str, str]]:
    """Modifier names (+args) from a function header."""
    text = re.sub(r"returns\s*\([^)]*\)", " ", header)
    modifiers: List[str] = []
    args: Dict[str, str] = {}
    for m in re.finditer(r"([A-Za-z_]\w*)\s*(\([^()]*\))?", text):
        word = m.group(1)
        if word in _HEADER_SKIP or word in modifiers:
            continue
        modifiers.append(word)
        if m.group(2):
            args[word] = m.group(2)[1:-1].strip()
    return modifiers, args


def _parse_state_var(stmt: str, offset: int,
                     contract: str) -> Optional[StateVar]:
    text = stmt.strip().rstrip(";").strip()
    if not text or re.match(
            r"(using|event|error|type|struct|enum)\b", text):
        return None
    initializer = ""
    eq = re.search(r"(?<![=<>!])=(?![=>])", text)
    if eq:
        lhs = text[:eq.start()]
        initializer = text[eq.end():].strip()[:512]
    else:
        lhs = text
    idents = re.findall(r"[A-Za-z_]\w*", lhs)
    candidates = [w for w in idents if w not in _TYPE_WORDS
                  and not re.fullmatch(r"(u?int|bytes)\d*", w)]
    if not candidates:
        return None
    name = candidates[-1]
    # A bare type with no name (e.g. an event argument list) is not a var.
    if len(idents) < 2:
        return None
    type_text = lhs[:lhs.rfind(name)].strip()
    type_text = re.sub(
        r"\b(public|private|internal|immutable|constant|override|"
        r"transient)\b", " ", type_text)
    type_text = " ".join(type_text.split())
    if not type_text:
        return None
    visibility = ""
    for vis in ("public", "private", "internal"):
        if re.search(r"\b" + vis + r"\b", lhs):
            visibility = vis
            break
    return StateVar(
        name=name, type=type_text, visibility=visibility,
        immutable=bool(re.search(r"\bimmutable\b", lhs)),
        constant=bool(re.search(r"\bconstant\b", lhs)),
        initializer=initializer, offset=offset, contract=contract)


def _enrich_function(fn: FunctionDef, contract: ContractDef) -> None:
    body = fn.body
    locals_: Set[str] = set(fn.params)
    for m in _LOCAL_DECL_RE.finditer(body):
        locals_.add(m.group(1))
    for m in _TUPLE_ASSIGN_RE.finditer(body):
        for part in m.group(1).split(","):
            idents = [w for w in re.findall(r"[A-Za-z_]\w*", part)
                      if w not in _TYPE_WORDS
                      and not re.fullmatch(r"(u?int|bytes)\d*", w)]
            if idents:
                locals_.add(idents[-1])
    fn.locals = locals_

    assignments: Dict[str, str] = {}
    for m in _ASSIGN_RE.finditer(body):
        if m.group(1) in locals_ and m.group(1) not in assignments:
            assignments[m.group(1)] = m.group(2).strip()[:512]
        if len(assignments) >= 500:
            break
    fn.assignments = assignments

    fn_names = {f.name for f in contract.functions}
    internal: List[str] = []
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*\(", body):
        name = m.group(1)
        if name in fn_names and name not in internal:
            internal.append(name)
    fn.internal_calls = internal[:200]

    calls: List[ExternalCall] = []
    call_re = re.compile(
        r"([A-Za-z_]\w*(?:\s*\[[^\]]*\])?(?:\s*\.\s*[A-Za-z_]\w*)?|"
        r"payable\s*\([^()]*\)|address\s*\([^()]*\))"
        r"\s*\.\s*(call|send|transfer|delegatecall|staticcall)\b")
    paren_map, _, _ = _match_maps(body)
    for m in call_re.finditer(body):
        receiver = " ".join(m.group(1).split())
        # payable(to).call -> receiver expression is `to` for provenance.
        inner = re.match(r"(?:payable|address)\s*\(([^()]*)\)", receiver)
        if inner:
            receiver = inner.group(1).strip()
        args = ""
        brace = body.find("{", m.end(), m.end() + 64)
        paren = body.find("(", m.end(), m.end() + 256)
        if paren != -1:
            close = paren_map.get(paren, min(len(body), paren + 1024))
            args = body[paren + 1:close][:1024]
            _ = brace
        stmt_start = max(body.rfind(";", 0, m.start()),
                         body.rfind("{", 0, m.start()),
                         body.rfind("}", 0, m.start())) + 1
        calls.append(ExternalCall(receiver=receiver, method=m.group(2),
                                  offset=m.start(), args=args,
                                  stmt_start=stmt_start))
        if len(calls) >= 500:
            break
    fn.external_calls = calls

    state_names = {v.name for v in contract.state_vars}
    reads: List[Tuple[int, str]] = []
    writes: List[Tuple[int, str]] = []
    if state_names:
        pattern = re.compile(
            r"(?<![\w.])(" + "|".join(
                re.escape(n) for n in sorted(state_names)) + r")\b")
        for m in pattern.finditer(body):
            name = m.group(1)
            if name in fn.locals and name not in fn.params:
                # A local declaration shadows the state variable only
                # from its declaration point; be conservative and skip
                # shadowed occurrences entirely (FP control).
                decl = re.search(
                    r"\b\w+\s+(?:payable\s+)?" + re.escape(name) + r"\b",
                    body)
                if decl and decl.start() <= m.start():
                    continue
            tail = body[m.end():m.end() + 160]
            is_write = bool(re.match(
                r"\s*(?:\[[^\]]*\]\s*)*(?:\.\w+\s*)?"
                r"(?:[-+*/]?=(?!=)|\+\+|--)", tail)) or bool(re.match(
                r"\s*(?:\[[^\]]*\]\s*)*\.\s*(?:push|pop)\s*\(", tail))
            if not is_write:
                head = body[max(0, m.start() - 16):m.start()]
                is_write = bool(re.search(r"\bdelete\s*$", head))
            (writes if is_write else reads).append((m.start(), name))
            if len(reads) + len(writes) >= 5000:
                break
    fn.state_reads = reads
    fn.state_writes = writes


def parse_solidity(src: Any) -> AstUnit:
    """Parse provided Solidity-like source into an :class:`AstUnit`."""
    text = str(src or "")[:MAX_SRC_CHARS]
    stripped = strip_comments_strings(text)
    unit = AstUnit(src=stripped)
    pragma = re.search(r"pragma\s+solidity\s+([^;]+);", stripped)
    if pragma:
        unit.pragma = pragma.group(1).strip()
    paren_map, brace_map, _ = _match_maps(stripped)
    total_functions = 0
    for cm in _CONTRACT_RE.finditer(stripped):
        if len(unit.contracts) >= MAX_CONTRACTS:
            break
        kind = "contract" if "contract" in cm.group(1) else cm.group(1)
        bases = []
        if cm.group(3):
            bases = [b.strip().split("(")[0].strip()
                     for b in split_top_level(cm.group(3)) if b.strip()]
            bases = [re.findall(r"[A-Za-z_]\w*", b)[-1]
                     for b in bases if re.findall(r"[A-Za-z_]\w*", b)]
        open_brace = stripped.find("{", cm.start(), cm.end() + 1)
        if open_brace == -1:
            continue
        close_brace = brace_map.get(open_brace, len(stripped) - 1)
        contract = ContractDef(
            name=cm.group(2), kind=kind, bases=bases[:50],
            offset=cm.start(), body_offset=open_brace + 1,
            body_end=close_brace)
        body = stripped[open_brace + 1:close_brace]
        base_off = open_brace + 1
        # Member scan at brace depth 0 within the contract body.
        i, depth, stmt_start = 0, 0, 0
        n = len(body)
        while i < n:
            ch = body[i]
            if depth == 0:
                member = _MEMBER_RE.match(body, i)
                if member and (i == 0 or not (body[i - 1].isalnum()
                                              or body[i - 1] == "_")):
                    paren = body.find("(", i)
                    close_paren = paren_map.get(
                        base_off + paren, base_off + n - 1) - base_off
                    params_raw = body[paren + 1:close_paren]
                    # Header runs to '{' or ';'.
                    j = close_paren + 1
                    while j < n and body[j] not in "{;":
                        j += 1
                    header = body[close_paren + 1:j]
                    params, param_types = _parse_params(params_raw)
                    if member.group(3):  # modifier definition
                        if j < n and body[j] == "{":
                            end = brace_map.get(base_off + j,
                                                base_off + n - 1) - base_off
                            if len(contract.modifiers) < MAX_MODIFIERS:
                                contract.modifiers.append(ModifierDef(
                                    name=member.group(3), params=params,
                                    body=body[j + 1:end],
                                    offset=base_off + i,
                                    body_offset=base_off + j + 1,
                                    contract=contract.name))
                            i = end + 1
                        else:
                            i = j + 1
                    else:
                        name = member.group(2) or member.group(1)
                        modifiers, mod_args = _parse_header(header)
                        if j < n and body[j] == "{":
                            end = brace_map.get(base_off + j,
                                                base_off + n - 1) - base_off
                            fn_body = body[j + 1:end]
                            has_body = True
                            next_i = end + 1
                        else:
                            fn_body, has_body, next_i = "", False, j + 1
                        if total_functions < MAX_FUNCTIONS:
                            contract.functions.append(FunctionDef(
                                name=name, contract=contract.name,
                                header=header, params=params,
                                param_types=param_types,
                                modifiers=modifiers,
                                modifier_args=mod_args, body=fn_body,
                                offset=base_off + i,
                                body_offset=base_off + j + 1,
                                has_body=has_body))
                            total_functions += 1
                        i = next_i
                    stmt_start = i
                    continue
                if ch == ";":
                    stmt = body[stmt_start:i + 1]
                    var = _parse_state_var(
                        stmt, base_off + stmt_start, contract.name)
                    if var and len(contract.state_vars) < MAX_STATE_VARS:
                        contract.state_vars.append(var)
                    stmt_start = i + 1
                elif ch == "{":
                    depth += 1
            else:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        stmt_start = i + 1
            i += 1
        for fn in contract.functions:
            _enrich_function(fn, contract)
        unit.contracts.append(contract)
    return unit


# --------------------------------------------------------------------------
# Guard recognition (by body when defined, by convention when imported)
# --------------------------------------------------------------------------

_ACCESS_BODY_RE = re.compile(
    r"(require\s*\(\s*(?:msg\.sender|_msgSender\(\)|sender)\s*(?:==|!=)"
    r"|if\s*\(\s*(?:msg\.sender|_msgSender\(\))\s*!="
    r"|require\s*\(\s*hasRole|_checkRole|checkRole|_checkOwner"
    r"|require\s*\(\s*isOwner|require\s*\(\s*owner\s*==\s*msg\.sender"
    r"|require\s*\(\s*is[A-Z]\w*\s*\[\s*msg\.sender\s*\]"
    r"|require\s*\(\s*\w*(?:owner|admin|governance|timelock)\w*\s*"
    r"==\s*msg\.sender"
    r"|require\s*\(\s*msg\.sender\s*==\s*\w+"
    r"|_checkProxyAdmin|require\s*\(\s*msg\.sender\s*!=\s*\w*admin)",
    re.I)
_ACCESS_NAME_RE = re.compile(
    r"(?i)^(only\w+|.*auth.*|admin|governance|whenNotPaused|"
    r"onlyProxy|onlyTimelock)$")
_REENTRANCY_NAME_RE = re.compile(
    r"(?i)^(nonReentrant|noReentrancy|reentrancyGuard|nonreentrant)$")


def modifier_is_access_guard(mod: ModifierDef) -> bool:
    return bool(_ACCESS_BODY_RE.search(mod.body))


def modifier_is_reentrancy_guard(mod: ModifierDef) -> bool:
    body = mod.body
    placeholder = body.find("_;")
    if placeholder == -1:
        return False
    before, after = body[:placeholder], body[placeholder:]
    if re.search(r"_nonReentrantBefore|tstore", before) and \
            re.search(r"_nonReentrantAfter|tstore", after):
        return True
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*=(?!=)", before):
        var = m.group(1)
        checked = re.search(
            r"(require|if)\s*\([^)]*\b" + re.escape(var) + r"\b", before)
        cleared = re.search(
            r"(?<![\w.])" + re.escape(var) + r"\s*=(?!=)", after)
        if checked and cleared:
            return True
    return False


def _modifier_verdict(contract: ContractDef, name: str,
                      kind: str) -> Optional[bool]:
    """True/False when decidable, None when the modifier is unknown."""
    mod = contract.modifier(name)
    if mod is not None:
        if kind == "access":
            return modifier_is_access_guard(mod)
        return modifier_is_reentrancy_guard(mod)
    if kind == "access":
        return True if _ACCESS_NAME_RE.match(name) else None
    return True if _REENTRANCY_NAME_RE.match(name) else None


def access_guard_offset(fn: FunctionDef, contract: ContractDef,
                        before: Optional[int] = None) -> Optional[int]:
    """Offset of the access guard protecting ``fn`` (0 = modifier).

    ``before`` bounds inline/helper guards: a sender check that only
    runs after the sensitive effect does not protect it.
    """
    for name in fn.modifiers:
        if _modifier_verdict(contract, name, "access"):
            return 0
    limit = len(fn.body) if before is None else before
    m = _ACCESS_BODY_RE.search(fn.body[:limit])
    if m:
        return m.start()
    for call in re.finditer(
            r"(?<![\w.])(_?check\w*|_?require\w*|only\w+)\s*\(", fn.body):
        if call.start() >= limit:
            continue
        helper = contract.function(call.group(1))
        if helper is not None:
            if _ACCESS_BODY_RE.search(helper.body):
                return call.start()
        elif re.match(r"(?i)_?check(owner|role|admin|auth)",
                      call.group(1)):
            return call.start()
    return None


def has_access_guard(fn: FunctionDef, contract: ContractDef,
                     before: Optional[int] = None) -> bool:
    return access_guard_offset(fn, contract, before) is not None


def has_reentrancy_guard(fn: FunctionDef, contract: ContractDef,
                         call_offset: Optional[int] = None) -> bool:
    for name in fn.modifiers:
        if _modifier_verdict(contract, name, "reentrancy"):
            return True
    # Inline lock: check + set before the external call.
    limit = len(fn.body) if call_offset is None else call_offset
    head = fn.body[:limit]
    for m in re.finditer(
            r"(?:require\s*\(\s*!\s*|if\s*\(\s*)([A-Za-z_]\w*)", head):
        var = m.group(1)
        if re.search(r"(?<![\w.])" + re.escape(var) +
                     r"\s*=\s*true\b", head) and \
                any(v.name == var for v in contract.state_vars):
            return True
    for m in re.finditer(
            r"(?:require|if)\s*\([^)]*\b(_status|_locked|_entered|"
            r"locked)\b", head):
        var = m.group(1)
        if re.search(r"(?<![\w.])" + re.escape(var) + r"\s*=(?!=)",
                     head):
            return True
    return False


def reachable_entries(contract: ContractDef) -> Dict[str, List[str]]:
    """function name -> public/external entry points that reach it."""
    entries: Dict[str, List[str]] = {}
    by_name: Dict[str, List[FunctionDef]] = {}
    for fn in contract.functions:
        by_name.setdefault(fn.name, []).append(fn)
    for fn in contract.functions:
        if not (fn.is_public and fn.has_body):
            continue
        seen: Set[str] = set()
        stack = [fn.name]
        while stack:
            current = stack.pop()
            if current in seen or len(seen) > 500:
                continue
            seen.add(current)
            entries.setdefault(current, [])
            if fn.name not in entries[current]:
                entries[current].append(fn.name)
            for target in by_name.get(current, []):
                stack.extend(target.internal_calls)
    return entries


# --------------------------------------------------------------------------
# Provenance
# --------------------------------------------------------------------------

def provenance(fn: FunctionDef, contract: ContractDef, expr: str,
               _depth: int = 0) -> Set[str]:
    """Origin tags for an expression: param/state/immutable/constant/
    literal/msg.sender/local-unknown.  Bounded alias chasing."""
    tags: Set[str] = set()
    text = str(expr or "").strip()[:512]
    if not text:
        return tags
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", text) or \
            re.fullmatch(r"\d+", text):
        return {"literal"}
    if "msg.sender" in text:
        tags.add("msg.sender")
    for ident in re.findall(r"[A-Za-z_]\w*", text):
        if ident in ("address", "payable", "uint160", "uint256"):
            continue
        if ident in fn.params:
            tags.add("param:" + ident)
        elif contract.state_var(ident) is not None:
            var = contract.state_var(ident)
            assert var is not None
            if var.immutable:
                tags.add("immutable:" + ident)
            elif var.constant:
                tags.add("constant:" + ident)
            else:
                tags.add("state:" + ident)
        elif ident in fn.assignments and _depth < 4:
            tags |= provenance(fn, contract, fn.assignments[ident],
                               _depth + 1)
        elif ident in fn.locals:
            tags.add("local:" + ident)
    return tags


# --------------------------------------------------------------------------
# Storage layout
# --------------------------------------------------------------------------

@dataclass
class LayoutEntry:
    name: str
    type: str
    slot: int
    offset: int
    size: int  # bytes


def _type_size(type_text: str) -> Tuple[int, bool]:
    """(size_bytes, starts_new_slot) for a state-variable type."""
    text = " ".join(str(type_text or "").split())
    fixed = re.search(r"\[(\d+)\]\s*$", text)
    if fixed:
        elem = text[:fixed.start()].strip()
        elem_size, _ = _type_size(elem)
        count = min(int(fixed.group(1)), 10000)
        return max(32, ((elem_size * count + 31) // 32) * 32), True
    if "[" in text or text.startswith("mapping"):
        return 32, True
    if text in ("string", "bytes"):
        return 32, True
    if text == "bool":
        return 1, False
    if text.startswith("address"):
        return 20, False
    m = re.fullmatch(r"(u?int)(\d*)", text)
    if m:
        bits = int(m.group(2)) if m.group(2) else 256
        return max(1, bits // 8), False
    m = re.fullmatch(r"bytes(\d+)", text)
    if m:
        return min(32, int(m.group(1))), False
    if text.startswith("enum"):
        return 1, False
    return 32, True  # structs / contracts / unknown: full slot head


def storage_layout(vars_: Sequence[Any]) -> List[LayoutEntry]:
    """Slot/offset layout for StateVar-like items (dicts or StateVar).

    Constants and immutables occupy no storage slot and are skipped.
    Packing follows Solidity's rule for value types under 32 bytes.
    """
    entries: List[LayoutEntry] = []
    slot = 0
    used = 0  # bytes used in current slot
    for var in list(vars_)[:MAX_STATE_VARS]:
        if isinstance(var, dict):
            name = str(var.get("name") or "")
            type_text = str(var.get("type") or "")
            if var.get("constant") or var.get("immutable"):
                continue
        else:
            name = var.name
            type_text = var.type
            if var.constant or var.immutable:
                continue
        if not name:
            continue
        size, new_slot = _type_size(type_text)
        if new_slot or size >= 32:
            if used:
                slot += 1
                used = 0
            entries.append(LayoutEntry(name, type_text, slot, 0, size))
            slot += max(1, (size + 31) // 32)
        else:
            if used + size > 32:
                slot += 1
                used = 0
            entries.append(LayoutEntry(name, type_text, slot, used, size))
            used += size
            if used == 32:
                slot += 1
                used = 0
    return entries
