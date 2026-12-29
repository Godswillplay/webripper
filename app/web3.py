"""Blockchain / Web3 lane over operator-provided data only.

Everything here analyses artifacts the operator already has -- Solidity
(or Solidity-like) contract source, wallet/key handling in code and
config (JS/TS/Python/env/keystore text) and node RPC configuration
(geth/besu/erigon/nethermind flags or config, provided scan data).
Nothing is contacted: no chain, node, RPC endpoint or wallet is ever
reached, no transaction is built or sent, and no key is used.

Findings are tiered ``observed`` and static heuristics are capped at
confidence ``POSSIBLE`` -- a pattern in provided source is a lead for
manual review, never dressed up as verified exploitability.  Private
keys and mnemonics are redacted to a SHA-256 fingerprint before they
can reach evidence, descriptions, metadata or summaries, and all
inputs are size/count bounded.

Known limits: this is a lexical/structural heuristic pass, not a
compiler or symbolic executor.  It does not resolve imports,
inheritance, internal call graphs or cross-function reentrancy, does
not validate BIP-39 checksums, and cannot tell a testnet fixture from
production config -- hence the POSSIBLE ceiling.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .forensics import redact_text as _forensics_redact
from .models import Finding, ScanResult, Severity

MAX_FILES = 200
MAX_FILE_BYTES = 2_000_000
MAX_TEXT_CHARS = 2_000_000
MAX_LINES = 100_000
MAX_FINDINGS = 1000
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "web3"
AREAS = ("contract", "wallet", "rpc")

_REMEDIATION = {
    "contract": "Review the flagged pattern in context, apply "
                "checks-effects-interactions / access control / "
                "checked-call discipline as applicable, and confirm "
                "with a compiler-based analyzer and tests before "
                "deployment; this is a static heuristic observation.",
    "wallet": "Rotate any exposed key/mnemonic (assume compromise), "
              "move signing to a hardware wallet, KMS/HSM or encrypted "
              "keystore, keep secrets out of source, env files in "
              "repos and browser storage, and purge them from history.",
    "rpc": "Bind RPC to localhost or a private interface behind an "
           "authenticated proxy, expose only eth/net/web3, disable "
           "personal/debug/admin, never unlock accounts on a "
           "reachable node, and pin CORS/vhosts to known origins.",
}

# SHA-256 fingerprints of well-known public test material (Hardhat /
# Anvil default accounts and the default test mnemonic).  Fingerprints
# only -- the values themselves are never stored or echoed.
_KNOWN_TEST_KEY_FPS = {
    "bc1a50966c9e6486bc4ebf880b51611a2a97fcb8e7a6976e9b81a9e3e8ca0e3c",
    "8335c55334821eefd4334369ff9c04a8594f161013cf9d87f58802d87297837e",
    "b26ab6529d20ebebb4192256f202984754f785481c64b1a1aed58cac93b3617e",
}
_KNOWN_TEST_MNEMONIC_FPS = {
    "f79cd64f9cea237897b8133e4b905b361c6f166faa5a1c64c32280938f5b707e",
}

_HEX64_RE = re.compile(r"(?i)\b0x[0-9a-f]{64}\b|\b[0-9a-f]{64}\b")
_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w.-]{0,32}?(?:private[_-]?key|mnemonic|seed[_-]?phrase|"
    r"recovery[_-]?phrase|secret|password|passwd|api[_-]?key|token)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")


def _fingerprint(value: str) -> str:
    digest = hashlib.sha256(
        str(value).encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"[redacted sha256:{digest} len={len(str(value))}]"


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Redact key material from a snippet and bound its length."""
    text = str(value or "")[:65536]
    text = re.sub(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*",
                  "[redacted-private-key]", text, flags=re.S)
    text = _SECRET_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _HEX64_RE.sub("[redacted-64hex]", text)
    return _forensics_redact(text, max_chars)


def _finding(sev: Severity, area: str, kind: str, title: str,
             description: str, *, evidence: str = "", source: str = "",
             line_no: int = 0, **meta: Any) -> Finding:
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind, "area": area,
                                "source": source, "line": line_no}
    metadata.update(meta)
    # Static heuristics: POSSIBLE is the ceiling, never VERIFIED.
    return Finding(severity=sev, category=CATEGORY, title=title,
                   description=description,
                   evidence=redact_text(evidence),
                   file_path=source, line_number=line_no,
                   confidence="POSSIBLE", metadata=metadata, tier=TIER,
                   remediation=_REMEDIATION.get(area, ""))


def _line_no(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _line_text(text: str, offset: int) -> str:
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    return text[start:end if end != -1 else len(text)].strip()


# --------------------------------------------------------------------------
# Input normalisation -> documents (source, hint, text)
# --------------------------------------------------------------------------

@dataclass
class _Doc:
    source: str
    text: str
    hint: str = ""


_HINTS = {
    "contract": "contract", "contracts": "contract",
    "solidity": "contract", "source": "contract",
    "sources": "contract", "smart_contract": "contract",
    "smart_contracts": "contract",
    "wallet": "wallet", "wallets": "wallet", "keys": "wallet",
    "key": "wallet", "env": "wallet", "config": "wallet",
    "rpc": "rpc", "node": "rpc", "geth": "rpc", "besu": "rpc",
    "erigon": "rpc", "nethermind": "rpc", "jsonrpc": "rpc",
    "json_rpc": "rpc",
}


def _flatten_lines(data: Any, prefix: str, out: List[str],
                   budget: List[int], _depth: int = 0) -> None:
    if budget[0] <= 0 or _depth > 64 or len(out) > MAX_LINES:
        return
    budget[0] -= 1
    if isinstance(data, dict):
        for key, val in list(data.items())[:2000]:
            name = f"{prefix}.{key}" if prefix else str(key)
            _flatten_lines(val, name[:512], out, budget, _depth + 1)
    elif isinstance(data, (list, tuple)):
        if all(not isinstance(v, (dict, list)) for v in list(data)[:2000]):
            out.append(f"{prefix} = {list(data)[:2000]!r}"[:8192])
        else:
            for idx, val in enumerate(list(data)[:2000]):
                _flatten_lines(val, f"{prefix}[{idx}]"[:512], out, budget, _depth + 1)
    elif isinstance(data, str) and "\n" in data:
        out.extend(data[:MAX_TEXT_CHARS].splitlines()[:MAX_LINES])
    elif prefix:
        out.append(f"{prefix} = {data}")


def _is_scalarish(value: Any) -> bool:
    if isinstance(value, (dict,)):
        return False
    if isinstance(value, (list, tuple)):
        return all(not isinstance(v, (dict, list)) for v in value)
    return True


def _collect(data: Any, source: str, hint: str, docs: List[_Doc],
             errors: List[str], depth: int = 0) -> None:
    if depth > 8 or len(docs) > MAX_FILES:
        return
    if isinstance(data, str):
        text = data[:MAX_TEXT_CHARS]
        stripped = text.strip()
        if stripped[:1] in ("{", "["):
            try:
                parsed = json.loads(stripped)
            except (ValueError, RecursionError):
                parsed = None
            if isinstance(parsed, (dict, list)):
                _collect(parsed, source, hint, docs, errors, depth + 1)
                return
        if text.strip():
            docs.append(_Doc(source or "provided", text, hint))
        return
    if isinstance(data, (list, tuple)):
        for item in list(data)[:MAX_FILES]:
            _collect(item, source, hint, docs, errors, depth + 1)
        return
    if isinstance(data, dict):
        # File-like record: {"path"/"name": ..., "content"/"source": ...}
        content = None
        for key in ("content", "text", "code", "body"):
            if isinstance(data.get(key), str):
                content = data[key]
                break
        if content is None and isinstance(data.get("source"), str) and \
                any(isinstance(data.get(k), str)
                    for k in ("path", "name", "file", "filename")):
            content = data["source"]
        if content is not None:
            name = str(data.get("path") or data.get("name") or
                       data.get("file") or data.get("filename") or source)
            _collect(content, name, hint, docs, errors, depth + 1)
            return
        if data and all(_is_scalarish(v) or isinstance(v, dict)
                        for v in data.values()) and \
                not any(isinstance(v, str) and "\n" in v
                        for v in data.values()) and \
                not any(_HINTS.get(str(k).lower()) for k in data) and \
                not any("." in str(k) for k in data):
            # Plain config dict (e.g. an RPC scan record): flatten.
            lines: List[str] = []
            _flatten_lines(data, "", lines, [50_000])
            if lines:
                docs.append(_Doc(source or "provided",
                                 "\n".join(lines), hint))
            return
        for key, value in list(data.items())[:MAX_FILES]:
            child_hint = _HINTS.get(str(key).lower(), hint)
            child_source = str(key)
            _collect(value, child_source, child_hint, docs, errors,
                     depth + 1)
        return
    errors.append(f"unsupported web3 input: {type(data).__name__}")


def _to_docs(data: Any, source: str = "provided",
             hint: str = "") -> Tuple[List[_Doc], List[str]]:
    docs: List[_Doc] = []
    errors: List[str] = []
    _collect(data, source, hint, docs, errors)
    return docs[:MAX_FILES], errors


# --------------------------------------------------------------------------
# Smart-contract source analysis (Solidity-like, lexical/structural)
# --------------------------------------------------------------------------

def _strip_comments_strings(src: str) -> str:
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


def _match_brace(src: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(src) - 1


def _match_paren(src: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(src)):
        if src[i] == "(":
            depth += 1
        elif src[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(src) - 1


@dataclass
class _Fn:
    name: str
    header: str
    params: List[str]
    body: str
    body_offset: int
    offset: int

    @property
    def visibility(self) -> str:
        for vis in ("external", "public", "internal", "private"):
            if re.search(r"\b" + vis + r"\b", self.header):
                return vis
        return "public"  # legacy default

    @property
    def mutability(self) -> str:
        for mut in ("view", "pure", "payable"):
            if re.search(r"\b" + mut + r"\b", self.header):
                return mut
        return ""

    @property
    def modifiers(self) -> List[str]:
        header = re.sub(r"returns\s*\([^)]*\)", " ", self.header)
        words = re.findall(r"[A-Za-z_]\w*", header)
        skip = {"external", "public", "internal", "private", "view",
                "pure", "payable", "virtual", "override", "memory",
                "calldata", "storage"}
        return [w for w in words if w not in skip]


_FN_RE = re.compile(
    r"\b(function\s+([A-Za-z_]\w*)|constructor|fallback|receive)\s*\(")


def _match_maps(src: str):
    """Matching-close index for every '(' and '{', plus sorted positions
    of '{'/';' — all in one linear pass."""
    paren: Dict[int, int] = {}
    brace: Dict[int, int] = {}
    p_stack: List[int] = []
    b_stack: List[int] = []
    stops: List[int] = []
    for i, ch in enumerate(src):
        if ch == "(":
            p_stack.append(i)
        elif ch == ")":
            if p_stack:
                paren[p_stack.pop()] = i
        elif ch == "{":
            b_stack.append(i)
            stops.append(i)
        elif ch == "}":
            if b_stack:
                brace[b_stack.pop()] = i
        elif ch == ";":
            stops.append(i)
    return paren, brace, stops


def _parse_functions(src: str) -> List[_Fn]:
    import bisect
    paren_map, brace_map, stops = _match_maps(src)
    fns: List[_Fn] = []
    body_budget = 8_000_000
    examined = 0
    for m in _FN_RE.finditer(src):
        examined += 1
        if examined > 4000:
            break
        name = m.group(2) or m.group(1)
        paren = src.find("(", m.start())
        close = paren_map.get(paren, len(src) - 1)
        params_raw = src[paren + 1:min(close, paren + 2049)]
        params = []
        for part in params_raw.split(",")[:200]:
            idents = [w for w in re.findall(r"[A-Za-z_]\w*", part)
                      if w not in ("calldata", "memory", "storage",
                                   "payable", "indexed")]
            if len(idents) >= 2:
                params.append(idents[-1])
        # Header runs to '{' (body) or ';' (interface declaration).
        pos = bisect.bisect_right(stops, close)
        j = stops[pos] if pos < len(stops) else len(src)
        if j >= len(src) or src[j] == ";":
            continue
        header = src[close + 1:min(j, close + 8193)]
        end = brace_map.get(j, len(src) - 1)
        body = src[j + 1:end]
        fns.append(_Fn(name=name, header=header, params=params,
                       body=body, body_offset=j + 1,
                       offset=m.start()))
        # Overlapping/unclosed bodies each rescan to EOF in later passes;
        # cap cumulative body size so total work stays linear-ish.
        body_budget -= len(body)
        if len(fns) >= 2000 or body_budget <= 0:
            break
    return fns


_GUARD_MOD_RE = re.compile(
    r"(?i)^(only\w+|.*auth.*|admin|governance|whenNotPaused)$")
_GUARD_BODY_RE = re.compile(
    r"(require\s*\(\s*msg\.sender\s*==|if\s*\(\s*msg\.sender\s*!="
    r"|require\s*\(\s*hasRole|_checkRole|checkRole|_checkOwner"
    r"|require\s*\(\s*isOwner|require\s*\(\s*owner\s*==\s*msg\.sender"
    r"|require\s*\(\s*_msgSender\(\)\s*==)")


def _is_guarded(fn: _Fn) -> bool:
    if any(_GUARD_MOD_RE.match(m) for m in fn.modifiers):
        return True
    return bool(_GUARD_BODY_RE.search(fn.body))


_SENSITIVE_RE = re.compile(
    r"(?i)^(mint|burn|pause|unpause|sweep|rescue\w*|drain\w*|"
    r"withdrawAll|withdrawFunds|emergency\w*|transferOwnership|"
    r"renounceOwnership|grantRole|revokeRole|addMinter|removeMinter|"
    r"set(Fee|Fees|Price|Rate|Owner|Admin|Treasury|Oracle|Wallet|"
    r"Recipient|Limit|Cap|Paused|Implementation|Minter|Pauser|"
    r"Controller|Operator|Vault|Token|Signer)|"
    r"update(Fee|Price|Rate|Treasury|Owner|Admin|Oracle|Limit|Cap)|"
    r"changeOwner|setImplementation)$")
_SENSITIVE_CRITICAL = re.compile(
    r"(?i)^(mint|burn|sweep|drain\w*|withdrawAll|withdrawFunds|"
    r"transferOwnership|grantRole|emergency\w*)$")
_INIT_RE = re.compile(r"(?i)^(initialize|reinitialize|init)\w*$")
_UPGRADE_RE = re.compile(
    r"(?i)^(upgradeTo|upgradeToAndCall|upgrade|setImplementation|"
    r"proxiableUUID)$")
_EXT_CALL_RE = re.compile(r"\.(call|send|transfer|delegatecall)\b")
_STATE_WRITE_RE = re.compile(
    r"(?<![\w.])(\w+)\s*(?:\[[^\]]*\])?\s*(?:\.\w+\s*)?"
    r"(?:[-+*/]?=(?!=)|\+\+|--)"
    r"|\bdelete\s+(\w+)"
    r"|(?<![\w.])(\w+)\s*(?:\[[^\]]*\])?\s*\.\s*(?:push|pop)\s*\(")
_LOCAL_DECL_RE = re.compile(
    r"\b(?:uint\d*|int\d*|address|bool|bytes\d*|string|var)\s+"
    r"(?:payable\s+)?([A-Za-z_]\w*)"
    r"|\(([^()]*)\)\s*=[^=]")


def _locals(fn: _Fn) -> set:
    names = set(fn.params)
    for m in _LOCAL_DECL_RE.finditer(fn.body):
        if m.group(1):
            names.add(m.group(1))
        elif m.group(2):
            for part in m.group(2).split(","):
                idents = re.findall(r"[A-Za-z_]\w*", part)
                idents = [w for w in idents if w not in
                           ("uint256", "uint", "address", "bool",
                            "bytes", "memory", "calldata")]
                if idents:
                    names.add(idents[-1])
    return names


def _pragma_pre08(src: str) -> bool:
    m = re.search(r"pragma\s+solidity\s+([^;]+);", src)
    if not m:
        return False
    constraint = m.group(1)
    versions = [(int(a), int(b)) for a, b in
                re.findall(r"(\d+)\.(\d+)(?:\.\d+)?", constraint)]
    if not versions:
        return False
    if re.search(r">=\s*0\.8", constraint) or \
            re.search(r"\^\s*0\.8", constraint):
        return False
    return any(v < (0, 8) for v in versions)


_ARITH_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*(?:\[[^\]]*\])?)\s*[-+*/]=\s*\S"
    r"|(?<![\w.])([A-Za-z_]\w*(?:\[[^\]]*\])?)\s*[-+*]\s*"
    r"[A-Za-z_0-9(]")


def _contract_findings(doc: _Doc) -> List[Finding]:
    raw = doc.text[:MAX_TEXT_CHARS]
    if doc.hint != "contract" and not re.search(
            r"pragma\s+solidity|\bcontract\s+\w+|\blibrary\s+\w+|"
            r"\binterface\s+\w+\s*\{", raw):
        return []
    src = _strip_comments_strings(raw)
    source = doc.source
    findings: List[Finding] = []

    def add(sev, kind, title, desc, offset, **meta):
        findings.append(_finding(
            sev, "contract", kind, title, desc,
            evidence=_line_text(raw, offset), source=source,
            line_no=_line_no(raw, offset), **meta))

    pre08 = _pragma_pre08(src)
    if pre08:
        m = re.search(r"pragma\s+solidity[^;]*;", src)
        add(Severity.MEDIUM, "web3-old-solidity-pragma",
            "Solidity pragma allows pre-0.8 compiler (no built-in overflow checks)",
            "The pragma permits a pre-0.8 compiler, where integer "
            "arithmetic wraps silently instead of reverting; use "
            "SafeMath or upgrade the pragma to ^0.8.0 or later.",
            m.start() if m else 0)
    for fn in _parse_functions(src):
        body, base = fn.body, fn.body_offset
        guarded = _is_guarded(fn)
        public = fn.visibility in ("external", "public")
        locals_ = _locals(fn)
        fn_line = fn.offset

        # --- reentrancy: external call before a state write ----------
        non_reentrant = any("nonreentrant" in m.lower() or
                            "reentrancy" in m.lower()
                            for m in fn.modifiers)
        if not non_reentrant:
            for call in _EXT_CALL_RE.finditer(body):
                if call.group(1) == "transfer":
                    continue  # 2300-gas stipend; CEI still preferred
                for write in _STATE_WRITE_RE.finditer(body):
                    if write.start() <= call.start():
                        continue
                    name = write.group(1) or write.group(2) or \
                        write.group(3)
                    if name in locals_ or name in ("ok", "success",
                                                   "sent"):
                        continue
                    add(Severity.CRITICAL, "web3-reentrancy",
                        f"External call before state update in "
                        f"{fn.name}() (reentrancy pattern)",
                        f"{fn.name}() makes an external "
                        f".{call.group(1)} call and only afterwards "
                        f"writes '{name}'. If the callee re-enters, it "
                        "sees stale state (classic checks-effects-"
                        "interactions violation). No nonReentrant "
                        "guard was recognised.",
                        base + call.start(), function=fn.name)
                    break
                else:
                    continue
                break

        # --- unchecked low-level call return --------------------------
        for call in _EXT_CALL_RE.finditer(body):
            if call.group(1) == "transfer":
                continue  # reverts on failure
            if call.group(1) == "delegatecall" and \
                    fn.name in ("fallback", "receive"):
                continue  # proxy fallback: success handled in assembly
            stmt_start = max(body.rfind(";", 0, call.start()),
                             body.rfind("{", 0, call.start()),
                             body.rfind("}", 0, call.start())) + 1
            prefix = body[stmt_start:call.start()]
            if re.search(r"\b(require|if|assert|return)\s*\(", prefix):
                continue
            assign = re.search(r"\(?\s*([\w\s,]+?)\)?\s*=[^=]", prefix)
            if assign:
                lhs = [w for w in re.findall(r"[A-Za-z_]\w*",
                                             assign.group(1))
                       if w not in ("bool", "bytes", "memory")]
                rest = body[call.end():]
                checked = any(
                    re.search(r"\b(require|if|assert)\s*\(\s*!?\s*"
                              + re.escape(v) + r"\b", rest) or
                    re.search(r"\breturn\b[^;]*\b" + re.escape(v) +
                              r"\b", rest)
                    for v in lhs)
                if checked or not lhs:
                    continue
            add(Severity.HIGH, "web3-unchecked-call-return",
                f"Unchecked .{call.group(1)} return value in "
                f"{fn.name}()",
                f"The result of the low-level .{call.group(1)} call "
                f"in {fn.name}() is not checked (no require/if on the "
                "success flag), so a failed transfer can be silently "
                "treated as success.",
                base + call.start(), function=fn.name)

        # --- tx.origin authentication ---------------------------------
        for m in re.finditer(r"\btx\.origin\b", body):
            stmt = _line_text(body, m.start())
            auth = bool(re.search(r"==|!=|require|if\s*\(", stmt))
            add(Severity.HIGH if auth else Severity.MEDIUM,
                "web3-tx-origin-auth",
                f"tx.origin used in {fn.name}()",
                "tx.origin is the externally-owned account that "
                "started the transaction, not the immediate caller; "
                "using it for authorization is phishable via an "
                "intermediary contract. Use msg.sender with explicit "
                "access control.",
                base + m.start(), function=fn.name)
            break

        # --- delegatecall to user input -------------------------------
        for m in re.finditer(
                r"([A-Za-z_]\w*(?:\[[^\]]*\])?)\s*\.\s*delegatecall\b",
                body):
            receiver = re.split(r"[\[.]", m.group(1))[0]
            if receiver in fn.params or receiver in ("msg",):
                add(Severity.CRITICAL, "web3-delegatecall-user-input",
                    f"delegatecall to caller-supplied target in "
                    f"{fn.name}()",
                    f"{fn.name}() delegatecalls '{receiver}', which "
                    "comes from caller input; delegatecall runs the "
                    "target's code in this contract's storage context, "
                    "so a supplied target can rewrite ownership/state.",
                    base + m.start(), function=fn.name)

        # --- selfdestruct ---------------------------------------------
        for m in re.finditer(r"\b(selfdestruct|suicide)\s*\(", body):
            add(Severity.MEDIUM if guarded else Severity.CRITICAL,
                "web3-selfdestruct",
                f"selfdestruct in {fn.name}()"
                + (" (access-controlled)" if guarded
                   else " without recognised access control"),
                "selfdestruct destroys the contract and force-sends "
                "its balance; reachable without access control it is "
                "a permanent kill switch for anyone. It also breaks "
                "proxies/invariants that assume the code exists.",
                base + m.start(), function=fn.name)
            break

        # --- unprotected initialize / upgrade -------------------------
        if public and _INIT_RE.match(fn.name) and \
                fn.name not in ("init",):
            has_initializer = any(
                m.lower() in ("initializer", "reinitializer")
                for m in fn.modifiers)
            if not has_initializer:
                add(Severity.MEDIUM if guarded else Severity.CRITICAL,
                    "web3-unprotected-initialize",
                    f"initialize-style function {fn.name}() without "
                    "initializer guard",
                    f"{fn.name}() is {fn.visibility} with no "
                    "initializer/reinitializer modifier"
                    + (" (access control present, but re-initialisation "
                       "by a privileged caller remains possible)."
                       if guarded else
                       " and no recognised access control; anyone may "
                       "be able to (re-)initialise the contract and "
                       "seize ownership."),
                    fn_line, function=fn.name)
        elif public and _UPGRADE_RE.match(fn.name) and not guarded:
            add(Severity.CRITICAL, "web3-unprotected-upgrade",
                f"Upgrade function {fn.name}() without access control",
                f"{fn.name}() can change the implementation/logic "
                "contract and has no recognised onlyOwner/onlyProxy/"
                "role guard; an unprotected upgrade path is full "
                "contract takeover.",
                fn_line, function=fn.name)
        # --- access-control gaps on sensitive functions ---------------
        elif public and fn.mutability not in ("view", "pure") and \
                not guarded and _SENSITIVE_RE.match(fn.name) and \
                fn.name != "setApprovalForAll":
            sev = Severity.CRITICAL if _SENSITIVE_CRITICAL.match(
                fn.name) else Severity.HIGH
            add(sev, "web3-access-control-gap",
                f"Sensitive function {fn.name}() has no recognised "
                "access control",
                f"{fn.name}() is {fn.visibility} and state-changing "
                "with a sensitive name, but no onlyOwner/onlyRole/"
                "auth modifier or msg.sender check was recognised. "
                "If it is meant to be privileged, anyone can call it.",
                fn_line, function=fn.name)
        elif public and fn.name == "withdraw" and not guarded and \
                "address(this).balance" in body:
            add(Severity.HIGH, "web3-access-control-gap",
                "withdraw() sends the full contract balance without "
                "access control",
                "withdraw() transfers address(this).balance with no "
                "recognised access control or per-user balance "
                "accounting, suggesting anyone can drain the "
                "contract.",
                fn_line, function=fn.name)

        # --- weak randomness ------------------------------------------
        weak = None
        for pat in (r"\bblockhash\s*\(", r"\bblock\.prevrandao\b",
                    r"\bblock\.difficulty\b",
                    r"\b(?:keccak256|sha256|sha3)\s*\([^;]*"
                    r"\b(?:block\.timestamp|block\.number|msg\.sender|"
                    r"blockhash)\b"):
            weak = re.search(pat, body)
            if weak:
                break
        if weak:
            add(Severity.HIGH, "web3-weak-randomness",
                f"Weak on-chain randomness in {fn.name}()",
                f"{fn.name}() derives a value from blockhash/"
                "prevrandao/timestamp/block number/msg.sender. "
                "Validators and callers can predict or influence "
                "these; use a verifiable randomness source (e.g. "
                "VRF) or commit-reveal for anything of value.",
                base + weak.start(), function=fn.name)

        # --- block.timestamp dependence -------------------------------
        if not weak:
            for m in re.finditer(r"\bblock\.timestamp\b|\bnow\b", body):
                stmt_start = max(body.rfind(";", 0, m.start()),
                                 body.rfind("{", 0, m.start())) + 1
                stmt_end = body.find(";", m.start())
                stmt = body[stmt_start:stmt_end if stmt_end != -1
                            else len(body)]
                if re.search(r"%|==|!=|keccak256|sha256", stmt):
                    add(Severity.MEDIUM, "web3-timestamp-dependence",
                        f"block.timestamp dependence in {fn.name}()",
                        "block.timestamp is validator-influenceable "
                        "within a window; using it in equality/modulo/"
                        "hash decisions (lotteries, winner or payout "
                        "selection) lets a validator bias outcomes. "
                        "Plain deadline comparisons are not flagged.",
                        base + m.start(), function=fn.name)
                    break

        # --- integer overflow: pre-0.8 / unchecked --------------------
        if pre08:
            arith = _ARITH_RE.search(body)
            if arith and ".add(" not in body and ".sub(" not in body:
                add(Severity.MEDIUM, "web3-integer-overflow",
                    f"Unchecked arithmetic under pre-0.8 pragma in "
                    f"{fn.name}()",
                    "The pragma allows Solidity <0.8, where integer "
                    "arithmetic wraps silently, and no SafeMath-style "
                    ".add/.sub was recognised in this function. "
                    "Upgrade the pragma or use SafeMath.",
                    base + arith.start(), function=fn.name)
        for m in re.finditer(r"\bunchecked\s*\{", body):
            end = _match_brace(body, body.find("{", m.start()))
            block = body[m.start():end]
            arith = _ARITH_RE.search(block)
            if arith:
                add(Severity.MEDIUM, "web3-integer-overflow",
                    f"Arithmetic inside unchecked block in {fn.name}()",
                    "Arithmetic inside an unchecked { } block wraps "
                    "silently even on Solidity >=0.8; confirm the "
                    "operands are provably bounded before relying on "
                    "it.",
                    base + m.start() + arith.start(),
                    function=fn.name)
            break
    return findings


def analyze_contract_source(data: Any, *, source: str = "provided"
                            ) -> List[Finding]:
    """Smart-contract source analysis over provided Solidity-like text."""
    docs, _ = _to_docs(data, source, hint="contract")
    findings: List[Finding] = []
    for doc in docs:
        doc.hint = "contract"
        findings += _contract_findings(doc)
    return _dedupe(findings)


# --------------------------------------------------------------------------
# Wallet / key handling in provided code & config
# --------------------------------------------------------------------------

_KEY64_RE = re.compile(r"(?i)(0x)?([0-9a-f]{64})\b")
_HASH_CONTEXT_RE = re.compile(
    r"(?i)(tx[_ ]?hash|transaction[_ ]?hash|block[_ ]?hash|"
    r"state[_ ]?root|merkle|signature|digest|checksum|"
    r"\bhash\s*[:=])")
_KEY_CONTEXT_RE = re.compile(
    r"(?i)(private[_-]?key|privkey|secret[_-]?key|signing[_-]?key|"
    r"deployer|wallet|account|mnemonic|seed)")
_ENV_KEY_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]*"
    r"(?:PRIVATE[_]?KEY|MNEMONIC|SEED[_]?PHRASE|SECRET[_]?KEY)"
    r"[A-Z0-9_]*\s*=")
_MNEMONIC_ASSIGN_RE = re.compile(
    r"(?i)(mnemonic|seed[_ ]?phrase|recovery[_ ]?phrase|"
    r"fromMnemonic|mnemonicToSeed|fromPhrase)"
    r"[^\n]{0,60}?[\"']([a-z]+(?: [a-z]+){11,23})[\"']")
_ENV_MNEMONIC_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?[A-Z0-9_]*(?:MNEMONIC|SEED[_]?PHRASE)"
    r"[A-Z0-9_]*\s*=\s*[\"']?([a-z]+(?: [a-z]+){11,23})[\"']?\s*$")
_WORD_COUNTS = {12, 15, 18, 21, 24}


def _is_env_source(source: str) -> bool:
    base = os.path.basename(str(source or "")).lower()
    return base == "env" or base == ".env" or base.startswith(".env.") \
        or base.endswith(".env")


def _placeholder_key(hexpart: str) -> bool:
    return len(set(hexpart.lower())) <= 1 or \
        hexpart.lower() in ("deadbeef" * 8, "0123456789abcdef" * 4)


def _wallet_findings(doc: _Doc) -> List[Finding]:
    text = doc.text[:MAX_TEXT_CHARS]
    source = doc.source
    env_source = _is_env_source(source)
    findings: List[Finding] = []

    def add(sev, kind, title, desc, offset, evidence=None, **meta):
        findings.append(_finding(
            sev, "wallet", kind, title, desc,
            evidence=evidence if evidence is not None
            else _line_text(text, offset),
            source=source, line_no=_line_no(text, offset), **meta))

    # PEM private-key blocks.
    for m in re.finditer(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", text):
        add(Severity.CRITICAL, "web3-hardcoded-private-key",
            "PEM private key embedded in provided artifact",
            "A PEM private-key block is present in the provided "
            "data; any key that shipped in code/config must be "
            "treated as compromised and rotated.",
            m.start(), evidence="-----BEGIN ... PRIVATE KEY----- "
                               "[redacted]")

    # 64-hex private keys (0x-prefixed anywhere key-like, bare only
    # with explicit key context to avoid flagging hashes).
    for m in _KEY64_RE.finditer(text):
        hexpart = m.group(2).lower()
        if _placeholder_key(hexpart):
            continue
        line = _line_text(text, m.start())
        if _HASH_CONTEXT_RE.search(line) and \
                not _KEY_CONTEXT_RE.search(line):
            continue
        if not m.group(1) and not _KEY_CONTEXT_RE.search(line):
            continue  # bare 64-hex without key context: likely a hash
        fp = hashlib.sha256(hexpart.encode()).hexdigest()
        shown = _fingerprint("0x" + hexpart)
        if fp in _KNOWN_TEST_KEY_FPS:
            add(Severity.CRITICAL, "web3-known-test-key",
                "Well-known test private key (Hardhat/Anvil default)",
                f"A publicly known default test-account private key "
                f"({shown}) appears in the provided data. These keys "
                "are known to everyone; funds sent to the matching "
                "address on any live network are immediately taken.",
                m.start(), evidence=f"private key {shown}")
            continue
        in_env = env_source or bool(_ENV_KEY_LINE_RE.match(line))
        if in_env:
            add(Severity.CRITICAL, "web3-private-key-in-env",
                "Private key in env-style config",
                f"A private key ({shown}) is stored in env-style "
                "configuration. Env files leak via repos, backups, "
                "CI logs and container images; prefer a KMS/HSM, "
                "hardware signer or encrypted keystore, and rotate "
                "this key if the file was ever shared.",
                m.start(), evidence=f"private key {shown}")
        else:
            add(Severity.CRITICAL, "web3-hardcoded-private-key",
                "Hardcoded private key in code/config",
                f"A literal private key ({shown}) is embedded in "
                "the provided code/config. Anyone with the artifact "
                "controls the account; rotate the key and move "
                "signing to a hardware wallet, KMS/HSM or encrypted "
                "keystore.",
                m.start(), evidence=f"private key {shown}")

    # Mnemonics in assignment / env / fromMnemonic context.
    seen_mnemonic_offsets = set()
    for pattern in (_MNEMONIC_ASSIGN_RE, _ENV_MNEMONIC_RE):
        for m in pattern.finditer(text):
            phrase = " ".join(m.group(m.lastindex).lower().split())
            if len(phrase.split()) not in _WORD_COUNTS:
                continue
            if m.start() in seen_mnemonic_offsets:
                continue
            seen_mnemonic_offsets.add(m.start())
            shown = _fingerprint(phrase)
            fp = hashlib.sha256(phrase.encode()).hexdigest()
            line = _line_text(text, m.start())
            if fp in _KNOWN_TEST_MNEMONIC_FPS:
                add(Severity.CRITICAL, "web3-known-test-mnemonic",
                    "Well-known test mnemonic (Hardhat/Anvil default)",
                    f"The publicly known default test mnemonic "
                    f"({shown}) appears in the provided data; every "
                    "derived account is known to everyone.",
                    m.start(), evidence=f"mnemonic {shown}")
            elif env_source or _ENV_KEY_LINE_RE.match(line) or \
                    pattern is _ENV_MNEMONIC_RE:
                add(Severity.CRITICAL, "web3-mnemonic-in-env",
                    "Mnemonic/seed phrase in env-style config",
                    f"A mnemonic/seed phrase ({shown}) is stored in "
                    "env-style configuration; it controls every "
                    "derived account and must be rotated if the file "
                    "was ever shared.",
                    m.start(), evidence=f"mnemonic {shown}")
            else:
                add(Severity.CRITICAL, "web3-hardcoded-mnemonic",
                    "Hardcoded mnemonic/seed phrase in code/config",
                    f"A literal mnemonic/seed phrase ({shown}) is "
                    "embedded in the provided code/config; it "
                    "controls every derived account. Rotate it and "
                    "keep seed material only in a hardware wallet / "
                    "offline backup.",
                    m.start(), evidence=f"mnemonic {shown}")

    # Insecure key storage patterns.
    for m in re.finditer(
            r"(?i)(localStorage|sessionStorage)\s*\.\s*setItem\s*\("
            r"[^)]*(private|mnemonic|seed|key)", text):
        add(Severity.HIGH, "web3-insecure-key-storage",
            "Key material stored in browser storage",
            "Private-key/mnemonic material is written to "
            "localStorage/sessionStorage, where any XSS or browser "
            "extension can read it. Keep signing in a wallet/"
            "hardware signer instead.",
            m.start())
    for m in re.finditer(
            r"(?i)(writeFileSync|writeFile|createWriteStream|"
            r"open\s*\([^)]*['\"][wa])[^;\n]*"
            r"(private[_-]?key|mnemonic|seed[_-]?phrase)", text):
        add(Severity.HIGH, "web3-insecure-key-storage",
            "Key material written to a plaintext file",
            "Code writes private-key/mnemonic material to a file "
            "with no encryption in sight; use an encrypted keystore "
            "(scrypt/aes) with tight permissions, or a KMS/HSM.",
            m.start())
    if re.search(r"(?i)[\"']?private[_-]?key[\"']?\s*[:=]", text) and \
            re.search(r"(?i)[\"']?address[\"']?\s*[:=]", text) and \
            not re.search(r"(?i)[\"']?(crypto|cipher|kdf)[\"']?\s*[:=]",
                          text):
        m = re.search(r"(?i)[\"']?private[_-]?key[\"']?\s*[:=]", text)
        add(Severity.HIGH, "web3-insecure-key-storage",
            "Unencrypted keystore-style record (address + private key)",
            "The provided record pairs an address with a plaintext "
            "private key and no crypto/cipher/kdf section, i.e. an "
            "unencrypted keystore. Re-encrypt with a strong "
            "passphrase (scrypt/aes-128-ctr) and rotate the key if "
            "the file was shared.",
            m.start() if m else 0,
            evidence="address + privateKey record, no crypto section "
                     "[redacted]")
    for m in re.finditer(
            r"(?i)chmod\s+(?:-R\s+)?0?(777|666|644)\s+[^\n]*"
            r"(\.env|key|wallet|keystore|mnemonic)", text):
        add(Severity.MEDIUM, "web3-insecure-key-storage",
            "Permissive permissions on key/env file",
            "A key/wallet/env file is chmodded world- or "
            "group-readable; key material should be owner-only "
            "(0600) at most, preferably not on disk at all.",
            m.start())
    for m in re.finditer(
            r"(?i)(unencrypted|plaintext|plain-text)\s+"
            r"(private[_-]?key|keystore|wallet|mnemonic|seed)", text):
        add(Severity.HIGH, "web3-insecure-key-storage",
            "Unencrypted key material referenced in config",
            "The provided data references unencrypted/plaintext "
            "key material; move to an encrypted keystore, KMS/HSM "
            "or hardware signer.",
            m.start())
    return findings


def analyze_wallet_config(data: Any, *, source: str = "provided"
                          ) -> List[Finding]:
    """Wallet/key-handling analysis over provided code/config text."""
    docs, _ = _to_docs(data, source, hint="wallet")
    findings: List[Finding] = []
    for doc in docs:
        findings += _wallet_findings(doc)
        findings += _known_test_mnemonic_findings(doc)
    return _dedupe(findings)


# --------------------------------------------------------------------------
# RPC exposure from provided node config / scan data
# --------------------------------------------------------------------------

_RPC_MODULES = {"eth", "net", "web3", "personal", "debug", "admin",
                "miner", "txpool", "engine", "clique", "les", "shh",
                "db", "parity", "trace"}
_RPC_MARKER_RE = re.compile(
    r"(?i)(geth|besu|erigon|nethermind|json-?rpc|--http\.api|"
    r"--ws\.api|--rpc|rpc-http|8545|8546|8551|personal_|debug_|"
    r"admin_|unlocked_accounts|allow-insecure-unlock|authrpc|"
    r"\bapis?\s*[:=])")


def _is_local_bind(host: str) -> bool:
    host = str(host or "").strip().strip("\"'[],").lower()
    if host in ("127.0.0.1", "localhost", "::1", "[::1]"):
        return True
    if re.match(r"(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", host):
        return True  # private LAN bind: not internet-open by itself
    return False


def _is_open_bind(host: str) -> bool:
    host = str(host or "").strip().strip("\"'[],").lower()
    if host in ("0.0.0.0", "::", "[::]", "*", ""):
        return host != ""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return not _is_local_bind(host)
    return False


def _rpc_findings(doc: _Doc) -> List[Finding]:
    text = doc.text[:MAX_TEXT_CHARS]
    source = doc.source
    if doc.hint != "rpc" and not _RPC_MARKER_RE.search(text):
        return []
    low = text.lower()
    findings: List[Finding] = []

    def add(sev, kind, title, desc, needle=None, **meta):
        offset = 0
        if needle:
            m = re.search(needle, text, re.I)
            offset = m.start() if m else 0
        findings.append(_finding(
            sev, "rpc", kind, title, desc,
            evidence=_line_text(text, offset), source=source,
            line_no=_line_no(text, offset), **meta))

    # Enabled transports and bind hosts.
    http_on = bool(re.search(
        r"--http(?![\w.-])|--rpc(?![\w.-])|rpc-http-enabled|"
        r"json-?rpc[^\n]{0,40}(enabled|true|8545)|"
        r"\bport\s*[:=]\s*854[56]\b|service\s*[:=][^\n]*json-?rpc",
        low))
    binds: List[str] = []
    for m in re.finditer(
            r"(?i)(?:--http\.addr|--ws\.addr|--rpcaddr|"
            r"--rpc-http-host|--authrpc\.addr|"
            r"[\w.-]*(?:host|bind|addr|listen)[\w.-]*)\s*[:= ]\s*"
            r"[\"']?([\w.*:\[\]-]+)", text):
        binds.append(m.group(1))
    for m in re.finditer(r"\b(0\.0\.0\.0|::|\*)\s*:\s*854[56]\b", text):
        binds.append(m.group(1))
    open_bind = any(_is_open_bind(b) for b in binds)
    rpc_present = http_on or bool(binds) or doc.hint == "rpc"

    # Exposed API modules.
    modules = set()
    for m in re.finditer(
            r"(?i)(?:--http\.api|--ws\.api|--rpcapi|"
            r"--rpc-http-api|enabledmodules|[\w.-]*apis?[\w.-]*)\s*"
            r"[:= ]\s*\[?([^\n\]]+)", text):
        for token in re.split(r"[^A-Za-z]+", m.group(1).lower()):
            if token in _RPC_MODULES:
                modules.add(token)
    for mod in ("personal", "debug", "admin"):
        if re.search(r"\b" + mod + r"_\w+", low):
            modules.add(mod)

    has_auth = bool(re.search(
        r"(?i)(jwtsecret|jwt[_-]?secret|api[_-]?key|authorization|"
        r"basic[_-]?auth|auth\s*[:=]\s*(true|enabled|required)|"
        r"--http\.auth)", text))
    auth_off = bool(re.search(
        r"(?i)\bauth\w*\s*[:=]\s*(false|disabled|none|off)\b", text))

    if rpc_present and open_bind:
        add(Severity.HIGH, "web3-rpc-open",
            "JSON-RPC bound to a non-local interface",
            "Provided config binds the node JSON-RPC (8545/8546) "
            "to 0.0.0.0/a public interface. Open RPC is routinely "
            "scanned and abused (unlocked-account theft, mining/"
            "DoS, debug/admin abuse where enabled). Bind to "
            "localhost or put it behind an authenticated proxy.",
            needle=r"0\.0\.0\.0|::|\*\s*:\s*854[56]")
        if not has_auth or auth_off:
            add(Severity.HIGH, "web3-rpc-no-auth",
                "Open JSON-RPC with no authentication configured",
                "The RPC interface is reachable beyond localhost "
                "and no JWT/API-key/basic-auth setting is present "
                "in the provided config, so anyone who can reach "
                "the port can call the exposed modules.",
                needle=r"0\.0\.0\.0|auth\s*[:=]\s*false")
    module_sev = {
        "personal": Severity.CRITICAL if open_bind else Severity.HIGH,
        "debug": Severity.HIGH if open_bind else Severity.MEDIUM,
        "admin": Severity.HIGH if open_bind else Severity.MEDIUM,
    }
    module_desc = {
        "personal": "The personal API manages accounts and can "
                    "unlock/sign with node-held keys; exposed on a "
                    "reachable RPC it is the classic unlocked-"
                    "account theft path.",
        "debug": "The debug API exposes tracing, profiling and "
                 "node internals (debug_trace*, debug_setHead...); "
                 "it should never be on a reachable RPC.",
        "admin": "The admin API controls peers and node operation "
                 "(admin_addPeer, admin_startRPC...); it should "
                 "never be on a reachable RPC.",
    }
    for mod in ("personal", "debug", "admin"):
        if mod in modules:
            add(module_sev[mod], f"web3-rpc-{mod}-api",
                f"RPC '{mod}' API module enabled",
                module_desc[mod],
                needle=mod + r"[_,\s\]]", module=mod)
    if "miner" in modules and open_bind:
        add(Severity.MEDIUM, "web3-rpc-miner-api",
            "RPC 'miner' API module enabled on open RPC",
            "The miner API on a reachable RPC lets callers start/"
            "stop mining and set the etherbase.",
            needle=r"miner", module="miner")

    # Unlocked accounts.
    unlocked = re.search(
        r"(?i)(--allow-insecure-unlock|--unlock\b|"
        r"personal\.unlockaccount|personal_unlockaccount|"
        r"unlocked_accounts\s*[:=]\s*\[\s*[\"']|"
        r"unlocked\s*[:=]\s*(true|yes))", text)
    if unlocked:
        add(Severity.CRITICAL if open_bind or "personal" in modules
            else Severity.HIGH,
            "web3-rpc-unlocked-accounts",
            "Node accounts unlocked / insecure unlock enabled",
            "Provided config unlocks node-held accounts (or "
            "enables insecure unlock over HTTP). Combined with a "
            "reachable RPC/personal API, anyone can send "
            "transactions from those accounts. Keep keys in an "
            "external signer; never unlock on a reachable node.",
            needle=r"allow-insecure-unlock|--unlock|unlockaccount|"
                   r"unlocked_accounts")

    # CORS / vhosts wildcards.
    if re.search(r"(?i)(corsdomain|cors[_-]?origins?|"
                 r"access-control-allow-origin|ws\.origins)"
                 r"[^\n]{0,30}[\"']?\*[\"']?", text):
        add(Severity.MEDIUM if not open_bind else Severity.HIGH,
            "web3-rpc-cors-wildcard",
            "RPC CORS wildcard origin",
            "RPC CORS allows any origin ('*'), so any website a "
            "victim visits can call this node's RPC from their "
            "browser. Pin CORS to known origins.",
            needle=r"cors|origins")
    if re.search(r"(?i)vhosts[^\n]{0,30}[\"']?\*[\"']?", text):
        add(Severity.MEDIUM, "web3-rpc-vhosts-wildcard",
            "RPC vhosts wildcard",
            "RPC --http.vhosts '*' disables Host-header checking, "
            "enabling DNS-rebinding attacks against the node. Pin "
            "vhosts to known hostnames.",
            needle=r"vhosts")

    # Engine/auth RPC without JWT on a non-local bind.
    authrpc_binds = [m.group(1) for m in re.finditer(
        r"(?i)--authrpc\.addr\s*[:= ]\s*[\"']?([\w.*:\[\]-]+)", text)]
    if any(_is_open_bind(b) for b in authrpc_binds) and \
            "jwtsecret" not in low and "jwt" not in low:
        add(Severity.HIGH, "web3-rpc-engine-no-jwt",
            "Engine/auth RPC bound non-locally without JWT secret",
            "The authenticated engine API (8551) is bound beyond "
            "localhost with no JWT secret in the provided config; "
            "it must stay local and JWT-authenticated.",
            needle=r"authrpc")
    return findings


def analyze_rpc_config(data: Any, *, source: str = "provided"
                       ) -> List[Finding]:
    """RPC-exposure analysis over provided node config/scan data."""
    docs, _ = _to_docs(data, source, hint="rpc")
    findings: List[Finding] = []
    for doc in docs:
        doc.hint = "rpc"
        findings += _rpc_findings(doc)
    return _dedupe(findings)


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("kind"), f.file_path, f.line_number,
               f.evidence, f.metadata.get("function"))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out[:MAX_FINDINGS]


@dataclass
class Web3Result:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "line_number": f.line_number,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata}
                for f in self.findings],
        }

    def to_scan_result(self) -> ScanResult:
        return ScanResult(
            scanner_name="web3",
            description="Blockchain/Web3 analysis of provided "
                        "smart-contract source, wallet/key handling "
                        "and node RPC config (observed tier, offline, "
                        "no chain interaction)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors)})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _known_test_mnemonic_findings(doc: _Doc) -> List[Finding]:
    """Known test mnemonic anywhere quoted (fingerprint match only)."""
    findings = []
    for m in re.finditer(r"[\"']([a-z]+(?: [a-z]+){11,23})[\"']",
                         doc.text[:MAX_TEXT_CHARS]):
        phrase = " ".join(m.group(1).lower().split())
        if len(phrase.split()) not in _WORD_COUNTS:
            continue
        fp = hashlib.sha256(phrase.encode()).hexdigest()
        if fp in _KNOWN_TEST_MNEMONIC_FPS:
            shown = _fingerprint(phrase)
            findings.append(_finding(
                Severity.CRITICAL, "wallet", "web3-known-test-mnemonic",
                "Well-known test mnemonic (Hardhat/Anvil default)",
                f"The publicly known default test mnemonic ({shown}) "
                "appears in the provided data; every derived account "
                "is known to everyone.",
                evidence=f"mnemonic {shown}", source=doc.source,
                line_no=_line_no(doc.text, m.start())))
    return findings


def _gitignore_findings(docs: List[_Doc]) -> List[Finding]:
    """Secret-bearing .env provided alongside a .gitignore w/o .env."""
    gitignores = [d for d in docs
                  if os.path.basename(d.source).lower() == ".gitignore"]
    if not gitignores:
        return []
    ignored = any(re.search(r"(?m)^\s*\.env\b", d.text)
                  for d in gitignores)
    if ignored:
        return []
    findings = []
    for doc in docs:
        if not _is_env_source(doc.source):
            continue
        if re.search(r"(?i)(private[_-]?key|mnemonic|seed[_-]?phrase)"
                     r"\s*=\s*\S+", doc.text):
            findings.append(_finding(
                Severity.HIGH, "wallet", "web3-env-not-gitignored",
                "Secret-bearing .env not covered by provided "
                ".gitignore",
                "A provided .env contains key/mnemonic material and "
                "the provided .gitignore has no .env entry, so the "
                "file is one `git add .` away from being committed. "
                "Add .env to .gitignore, purge any committed copy "
                "from history, and rotate exposed keys.",
                evidence=".env with key material; no .env entry in "
                         ".gitignore [redacted]",
                source=doc.source, line_no=1))
    return findings


def _analyze_docs(docs: List[_Doc], errors: List[str]) -> Web3Result:
    findings: List[Finding] = []
    for doc in docs:
        doc.text = doc.text[:MAX_TEXT_CHARS]
        findings += _contract_findings(doc)
        findings += _wallet_findings(doc)
        findings += _known_test_mnemonic_findings(doc)
        findings += _rpc_findings(doc)
    findings += _gitignore_findings(docs)
    unique = _dedupe(findings)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("area")),
                               str(f.metadata.get("kind")),
                               f.line_number))
    unique = unique[:MAX_FINDINGS]
    sources = [d.source for d in docs]
    summary = {
        "lines": sum(min(len(d.text.splitlines()), MAX_LINES)
                     for d in docs),
        "documents": len(docs),
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_kind": dict(Counter(str(f.metadata.get("kind"))
                                for f in unique)),
        "by_area": dict(Counter(str(f.metadata.get("area"))
                                for f in unique)),
        "areas_present": sorted({str(f.metadata.get("area"))
                                 for f in unique}),
        "sources": list(sources),
        "tier": TIER,
    }
    return Web3Result(findings=unique, summary=summary,
                      errors=errors, sources=sources)


def analyze_web3(data: Any) -> Web3Result:
    """Analyse a provided Web3 bundle.

    Accepted shapes: raw contract/config text, a JSON string, or a
    dict/list bundle.  Recognised section keys include ``contracts``
    (name -> Solidity source), ``wallet``/``env``/``config`` (code or
    env text) and ``rpc``/``node`` (node flags, config text or a scan
    record dict); file-like records ``{"path": ..., "content": ...}``
    and filename-keyed dicts (``{"Vault.sol": ..., ".env": ...}``)
    are also understood.  Detectors key off content as well as hints.
    """
    docs, errors = _to_docs(data, "provided")
    if not docs and not errors:
        errors.append("no web3 documents in provided data")
    return _analyze_docs(docs, errors)


_SKIP_DIRS = {".git", "node_modules", "dist", "build", ".next",
              "vendor", "target", "__pycache__", ".venv", "venv",
              "artifacts", "cache", "out"}


def analyze_web3_paths(paths: Sequence[str]) -> Web3Result:
    """Analyse provided contract/config files or directories.

    Bounded: at most MAX_FILES files, MAX_FILE_BYTES each; vendored/
    build directories are skipped.  Unreadable paths are recorded in
    ``errors`` rather than raising.  Nothing is executed and no node
    or chain is contacted.
    """
    files: List[Tuple[str, str]] = []  # (path, display source)
    errors: List[str] = []
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in _SKIP_DIRS)
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    full = os.path.join(root, name)
                    files.append((full, os.path.relpath(full, path)))
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append((path, os.path.basename(path)))
        else:
            errors.append(f"{path}: not found")
    docs: List[_Doc] = []
    for path, display in files[:MAX_FILES]:
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                errors.append(f"{display}: skipped, exceeds size cap")
                continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append(f"{display}: {exc.strerror or exc}")
            continue
        if "\x00" in text[:4096]:
            continue  # binary artifact, not source/config text
        hint = ""
        if display.lower().endswith(".sol"):
            hint = "contract"
        docs.append(_Doc(display, text, hint))
    result = _analyze_docs(docs, errors)
    result.summary["files"] = len(files[:MAX_FILES])
    return result


class Web3Scanner:
    """Scanner wrapper (same shape as the physical/iot_ot lanes)."""

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "web3"

    @property
    def description(self) -> str:
        return ("Blockchain/Web3 analysis of provided smart-contract "
                "source, wallet/key handling and node RPC config "
                "(observed tier, offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "web3_paths", []) or [])
        if not paths:
            result = ScanResult(scanner_name="web3",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_web3_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
