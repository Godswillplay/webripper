"""Blockchain / Web3 lane over operator-provided data only.

Everything here analyses artifacts the operator already has -- Solidity
(or Solidity-like) contract source, wallet/key handling in code and
config (JS/TS/Python/env/keystore text) and node RPC configuration
(geth/besu/erigon/nethermind flags or config, provided scan data).
Nothing is contacted: no chain, node, RPC endpoint or wallet is ever
reached, no transaction is built or sent, and no key is used.

Static findings are tiered ``observed`` and capped at confidence
``POSSIBLE`` -- a pattern in provided source is a lead for manual
review, never dressed up as verified exploitability.  When (and only
when) the operator provides an explicit local simulation model or
fixture, the deterministic EVM-lite simulator in ``app.web3_sim`` may
add tier ``simulated`` findings (confidence at most ``LIKELY``, with a
step trace) confirming a reentrancy/access-control flaw inside that
model; simulation alone is never VERIFIED/proof-gated.  Private keys
and mnemonics are redacted to a SHA-256 fingerprint before they can
reach evidence, descriptions, metadata or summaries, and all inputs
are size/count bounded.

Known limits: the Solidity pass (``app.web3_ast``) is an AST-ish
structural parser, not a compiler or symbolic executor.  It models
contracts/functions/modifiers/state variables/call graphs in the
provided source, but does not resolve imports or inherited bodies
beyond conventional guard names, does not validate BIP-39 checksums,
and cannot tell a testnet fixture from production config -- hence
the static POSSIBLE ceiling.

Wave 34 D4 adds offline corpus discovery over contract/
deployment snapshots plus contract-activity aggregates and a
snapshot differential (``app.web3_diff``); aggregates are
provided data, never VERIFIED, discovery contacts no chain,
node or wallet, and admin keys match only as fingerprints
that are never echoed.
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
from .web3_ast import (
    ContractDef,
    FunctionDef,
    has_access_guard,
    has_reentrancy_guard,
    parse_solidity,
    provenance,
    reachable_entries,
    split_top_level,
    storage_layout,
)
from .web3_sim import SimResult, simulate_contract_model

MAX_FILES = 200
MAX_FILE_BYTES = 2_000_000
MAX_TEXT_CHARS = 2_000_000
MAX_LINES = 100_000
MAX_FINDINGS = 1000
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "web3"
AREAS = ("contract", "wallet", "rpc")

# --------------------------------------------------------------------------
# Check catalog (lane='web3').  Static checks are tier ``observed`` with
# a POSSIBLE confidence ceiling; the two simulation checks are tier
# ``simulated`` and only fire on an explicit local model/fixture.
# --------------------------------------------------------------------------

def _def(check_id: str, severity: str, title: str,
         tier: str = "observed") -> Dict[str, Any]:
    return {"id": check_id, "lane": CATEGORY, "severity": severity,
            "title": title, "tier": tier,
            "confidence_ceiling": "LIKELY" if tier == "simulated"
            else "POSSIBLE"}


CHECK_DEFS: Tuple[Dict[str, Any], ...] = (
    _def("web3-reentrancy", "CRITICAL",
         "External call before state update (reentrancy / CEI)"),
    _def("web3-unchecked-call-return", "HIGH",
         "Unchecked low-level call/send/delegatecall return value"),
    _def("web3-delegatecall-user-input", "CRITICAL",
         "delegatecall to caller-supplied target"),
    _def("web3-delegatecall-settable-target", "HIGH",
         "delegatecall target settable without access control"),
    _def("web3-access-control-gap", "HIGH",
         "Privileged state-changing function without access control"),
    _def("web3-unprotected-initialize", "CRITICAL",
         "initialize without initializer/version guard"),
    _def("web3-initializer-not-disabled", "MEDIUM",
         "Upgradeable implementation does not disable initializers"),
    _def("web3-unprotected-upgrade", "CRITICAL",
         "Upgrade function without access control"),
    _def("web3-uups-authorize-unguarded", "CRITICAL",
         "UUPS _authorizeUpgrade without access control"),
    _def("web3-proxy-admin-separation", "HIGH",
         "Transparent proxy admin/logic separation missing"),
    _def("web3-storage-layout-collision", "HIGH",
         "Storage layout collision between provided versions"),
    _def("web3-oracle-spot-price", "HIGH",
         "Spot AMM reserve price used as oracle"),
    _def("web3-oracle-stale-answer", "HIGH",
         "Chainlink answer used without staleness checks"),
    _def("web3-flashloan-single-block", "HIGH",
         "Single-block balance dependence (flash-loan manipulable)"),
    _def("web3-slippage-unprotected", "HIGH",
         "Swap/liquidity call with zero/absent slippage bound"),
    _def("web3-deadline-unprotected", "MEDIUM",
         "Swap/liquidity call with ineffective deadline"),
    _def("web3-erc20-unchecked-return", "HIGH",
         "ERC20 transfer/transferFrom/approve return ignored"),
    _def("web3-erc20-fee-on-transfer", "MEDIUM",
         "Deposit credits requested amount (fee-on-transfer assumption)"),
    _def("web3-erc20-transferfrom-no-allowance", "CRITICAL",
         "transferFrom moves balances without allowance check"),
    _def("web3-erc20-approve-race", "MEDIUM",
         "approve allowance change race (nonzero to nonzero)"),
    _def("web3-eip712-domain-separator", "HIGH",
         "EIP-712 domain separator missing chainId/verifyingContract"),
    _def("web3-signature-replay", "HIGH",
         "Signature accepted without nonce/used-digest replay guard"),
    _def("web3-signature-malleability", "MEDIUM",
         "ecrecover without s-range/v malleability checks"),
    _def("web3-governance-no-timelock", "HIGH",
         "Governance execution without timelock delay"),
    _def("web3-governance-quorum", "HIGH",
         "Governance quorum zero/absent threshold"),
    _def("web3-multisig-threshold", "HIGH",
         "Multisig threshold 0/1-of-n or unreachable"),
    _def("web3-multisig-owner-overlap", "HIGH",
         "Multisig duplicate/overlapping owners"),
    _def("web3-tx-origin-auth", "HIGH", "tx.origin authentication"),
    _def("web3-selfdestruct", "CRITICAL", "selfdestruct reachable"),
    _def("web3-weak-randomness", "HIGH", "Weak on-chain randomness"),
    _def("web3-timestamp-dependence", "MEDIUM",
         "block.timestamp dependence in outcome selection"),
    _def("web3-integer-overflow", "MEDIUM",
         "Unchecked arithmetic (pre-0.8 pragma / unchecked block)"),
    _def("web3-old-solidity-pragma", "MEDIUM",
         "Solidity pragma allows pre-0.8 compiler"),
    _def("web3-hardcoded-private-key", "CRITICAL",
         "Hardcoded private key in code/config"),
    _def("web3-private-key-in-env", "CRITICAL",
         "Private key in env-style config"),
    _def("web3-hardcoded-mnemonic", "CRITICAL",
         "Hardcoded mnemonic/seed phrase"),
    _def("web3-mnemonic-in-env", "CRITICAL",
         "Mnemonic/seed phrase in env-style config"),
    _def("web3-known-test-key", "CRITICAL",
         "Well-known test private key"),
    _def("web3-known-test-mnemonic", "CRITICAL",
         "Well-known test mnemonic"),
    _def("web3-insecure-key-storage", "HIGH",
         "Insecure key storage (browser/plaintext/permissions)"),
    _def("web3-env-not-gitignored", "HIGH",
         "Secret-bearing .env not covered by .gitignore"),
    _def("web3-rpc-open", "HIGH", "JSON-RPC bound non-locally"),
    _def("web3-rpc-no-auth", "HIGH",
         "Open JSON-RPC without authentication"),
    _def("web3-rpc-personal-api", "CRITICAL",
         "RPC personal API module enabled"),
    _def("web3-rpc-debug-api", "HIGH", "RPC debug API module enabled"),
    _def("web3-rpc-admin-api", "HIGH", "RPC admin API module enabled"),
    _def("web3-rpc-miner-api", "MEDIUM", "RPC miner API on open RPC"),
    _def("web3-rpc-unlocked-accounts", "CRITICAL",
         "Node accounts unlocked / insecure unlock"),
    _def("web3-rpc-cors-wildcard", "HIGH", "RPC CORS wildcard origin"),
    _def("web3-rpc-vhosts-wildcard", "MEDIUM", "RPC vhosts wildcard"),
    _def("web3-rpc-engine-no-jwt", "HIGH",
         "Engine/auth RPC non-local without JWT"),
    _def("web3-sim-reentrancy-confirmed", "CRITICAL",
         "Reentrancy confirmed in local simulation model",
         tier="simulated"),
    _def("web3-sim-access-control-confirmed", "CRITICAL",
         "Access-control flaw confirmed in local simulation model",
         tier="simulated"),
)
CHECK_IDS: Tuple[str, ...] = tuple(d["id"] for d in CHECK_DEFS)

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
                                "kind": kind, "check_id": kind,
                                "area": area,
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




_GUARD_MOD_RE = re.compile(
    r"(?i)^(only\w+|.*auth.*|admin|governance|whenNotPaused)$")
_GUARD_BODY_RE = re.compile(
    r"(require\s*\(\s*msg\.sender\s*==|if\s*\(\s*msg\.sender\s*!="
    r"|require\s*\(\s*hasRole|_checkRole|checkRole|_checkOwner"
    r"|require\s*\(\s*isOwner|require\s*\(\s*owner\s*==\s*msg\.sender"
    r"|require\s*\(\s*_msgSender\(\)\s*==)")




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


# --------------------------------------------------------------------------
# AST-based contract checks (Wave 3).  Guard recognition is by modifier
# body when the modifier is defined in the provided source (a fake
# onlyOwner/nonReentrant with an empty body does not count) and by
# conventional name only when it is imported/not provided.
# --------------------------------------------------------------------------

_PRIV_STATE_RE = re.compile(
    r"(owner|admin|treasury|oracle|fee|price|rate|paused|"
    r"implementation|impl|controller|operator|vault|signer|minter|"
    r"pauser|governance|timelock|quorum|threshold|recipient|keeper|"
    r"guardian|manager|proxy|token|limit|cap)$|"
    r"^(owner|admin|treasury|oracle|fee|paused|implementation|"
    r"controller|operator|signer|minter|pauser|governance|timelock|"
    r"quorum|threshold|guardian|manager)", re.I)
_VALUE_STATE_RE = re.compile(
    r"(?i)balance|credit|share|debt|collateral|deposit|stake|total|"
    r"reserve|allowance|claimed|paid|reward")
_SELF_SERVICE_FNS = {
    "approve", "setApprovalForAll", "transfer", "transferFrom",
    "deposit", "withdraw", "claim", "stake", "unstake", "redeem",
    "borrow", "repay", "mintShares",
}
_SELF_SERVICE_VARS = {"balances", "allowances", "allowance", "credits",
                      "shares", "debt", "deposits", "stakes"}


def _method_calls(body: str, methods: Sequence[str]
                  ) -> List[Tuple[str, int, List[str], str]]:
    """(method, offset, args, receiver) for .method(...) calls."""
    out: List[Tuple[str, int, List[str], str]] = []
    pattern = re.compile(
        r"([A-Za-z_][\w]*(?:\s*\([^()]*\))?)\s*\.\s*(" +
        "|".join(methods) + r")\s*\(")
    for m in pattern.finditer(body):
        paren = body.find("(", m.end() - 1)
        depth = 0
        end = len(body)
        for i in range(paren, min(len(body), paren + 4096)):
            if body[i] == "(":
                depth += 1
            elif body[i] == ")":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        args = split_top_level(body[paren + 1:end]) if end > paren \
            else []
        out.append((m.group(2), m.start(), args, m.group(1)))
        if len(out) >= 200:
            break
    return out


def _stmt_prefix(body: str, offset: int) -> str:
    start = max(body.rfind(";", 0, offset), body.rfind("{", 0, offset),
                body.rfind("}", 0, offset)) + 1
    return body[start:offset]


def _assigned_vars(prefix: str) -> List[str]:
    m = re.search(r"\(?\s*([\w\s,]+?)\)?\s*=[^=]", prefix)
    if not m:
        return []
    return [w for w in re.findall(r"[A-Za-z_]\w*", m.group(1))
            if w not in ("bool", "bytes", "memory", "uint256", "uint",
                         "address")]


def _return_is_checked(fn: FunctionDef, call_offset: int,
                       prefix: str) -> bool:
    if re.search(r"\b(require|if|assert|return)\s*\(", prefix):
        return True
    lhs = _assigned_vars(prefix)
    if not lhs:
        return False
    rest = fn.body[call_offset:]
    for var in lhs:
        v = re.escape(var)
        if re.search(r"\b(require|assert)\s*\(\s*!?\s*" + v + r"\b",
                     rest):
            return True
        if re.search(r"\bif\s*\(\s*!?\s*" + v + r"\b", rest):
            return True
        if re.search(r"\breturn\b[^;]*\b" + v + r"\b", rest):
            return True
        if re.search(r"\b(_?check\w*|_?require\w*|verify\w*)\s*\("
                     r"[^)]*\b" + v + r"\b", rest):
            return True
        if re.search(r"\b" + v + r"\s*\?", rest):
            return True
    return False


def _expanded_events(contract: ContractDef, entry: FunctionDef,
                     depth: int = 0, path: Tuple[str, ...] = ()
                     ) -> List[Tuple[str, str, FunctionDef, int]]:
    """Ordered (kind, name, origin_fn, offset) events, inlining
    internal calls (bounded depth, cycle-safe).  Kinds: read, write,
    external."""
    items: List[Tuple[int, str, str]] = []
    for off, name in entry.state_reads:
        items.append((off, "read", name))
    for off, name in entry.state_writes:
        items.append((off, "write", name))
    for call in entry.external_calls:
        if call.method in ("call", "send", "delegatecall"):
            items.append((call.offset, "external", call.method))
    internal_at: List[Tuple[int, str]] = []
    for name in entry.internal_calls:
        for m in re.finditer(r"(?<![\w.])" + re.escape(name) + r"\s*\(",
                             entry.body):
            internal_at.append((m.start(), name))
    items.sort()
    internal_at.sort()
    events: List[Tuple[str, str, FunctionDef, int]] = []
    merged = sorted([(off, 0, kind, name) for off, kind, name in items]
                    + [(off, 1, "internal", name)
                       for off, name in internal_at])
    for off, _order, kind, name in merged:
        if len(events) >= 2000:
            break
        if kind == "internal":
            if depth < 4 and name not in path:
                target = contract.function(name)
                if target is not None and target.has_body:
                    events.extend(_expanded_events(
                        contract, target, depth + 1,
                        path + (entry.name,)))
            continue
        events.append((kind, name, entry, off))
    return events


def _check_reentrancy(contract: ContractDef, add) -> None:
    for entry in contract.functions:
        if not entry.has_body or not entry.is_public:
            continue
        if entry.name in ("constructor", "fallback", "receive"):
            continue
        if entry.mutability in ("view", "pure"):
            continue
        events = _expanded_events(contract, entry)
        reads_before: set = set()
        writes_before: set = set()
        flagged = False
        for idx, (kind, name, origin, off) in enumerate(events):
            if flagged:
                break
            if kind == "read":
                reads_before.add(name)
            elif kind == "write":
                writes_before.add(name)
            elif kind == "external":
                if has_reentrancy_guard(entry, contract) or \
                        has_reentrancy_guard(origin, contract, off):
                    continue
                for kind2, var, _origin2, _off2 in events[idx + 1:]:
                    if kind2 != "write":
                        continue
                    if var in reads_before or (
                            var not in writes_before
                            and _VALUE_STATE_RE.search(var)):
                        add(Severity.CRITICAL, "web3-reentrancy",
                            f"External call before state update in "
                            f"{entry.name}() (reentrancy pattern)",
                            f"{entry.name}() makes an external "
                            f".{name} call"
                            + (f" via {origin.name}()"
                               if origin.name != entry.name else "")
                            + f" and only afterwards writes '{var}'. "
                            "If the callee re-enters, it sees stale "
                            "state (checks-effects-interactions "
                            "violation). No reentrancy guard (by "
                            "modifier body or conventional name) or "
                            "inline lock was recognised.",
                            origin.body_offset + off,
                            function=entry.name,
                            via=origin.name)
                        flagged = True
                        break


def _check_unchecked_calls(contract: ContractDef, add) -> None:
    for fn in contract.functions:
        if not fn.has_body:
            continue
        for call in fn.external_calls:
            if call.method not in ("call", "send", "delegatecall"):
                continue
            if call.method == "delegatecall" and \
                    fn.name in ("fallback", "receive"):
                continue  # proxy fallback: success handled in assembly
            prefix = _stmt_prefix(fn.body, call.offset)
            if _return_is_checked(fn, call.offset, prefix):
                continue
            add(Severity.HIGH, "web3-unchecked-call-return",
                f"Unchecked .{call.method} return value in {fn.name}()",
                f"The result of the low-level .{call.method} call in "
                f"{fn.name}() is not used in a require/if/assert/"
                "return check on its success flag (assignment or "
                "logging alone does not count), so a failed call can "
                "be silently treated as success.",
                fn.body_offset + call.offset, function=fn.name)


def _state_writers(contract: ContractDef) -> Dict[str, List[FunctionDef]]:
    writers: Dict[str, List[FunctionDef]] = {}
    for fn in contract.functions:
        if not fn.has_body:
            continue
        for _off, var in fn.state_writes:
            writers.setdefault(var, [])
            if fn not in writers[var]:
                writers[var].append(fn)
    return writers


def _check_delegatecall(contract: ContractDef, add) -> None:
    writers = _state_writers(contract)
    entries = reachable_entries(contract)
    for fn in contract.functions:
        if not fn.has_body or fn.name not in entries:
            continue
        for call in fn.external_calls:
            if call.method != "delegatecall":
                continue
            tags = provenance(fn, contract, call.receiver)
            guarded = has_access_guard(fn, contract, call.offset)
            param_tags = [t for t in tags
                          if t.startswith("param:")]
            if (param_tags or "msg.sender" in tags) and not guarded:
                target = param_tags[0].split(":", 1)[1] \
                    if param_tags else "msg.sender"
                add(Severity.CRITICAL, "web3-delegatecall-user-input",
                    f"delegatecall to caller-supplied target in "
                    f"{fn.name}()",
                    f"{fn.name}() delegatecalls '{target}', which "
                    "provenance analysis traces to caller input "
                    "(directly or through a local alias), with no "
                    "access guard. delegatecall runs the target's "
                    "code in this contract's storage context, so a "
                    "supplied target can rewrite ownership/state.",
                    fn.body_offset + call.offset, function=fn.name)
                continue
            for tag in tags:
                if not tag.startswith("state:"):
                    continue
                var = tag.split(":", 1)[1]
                unguarded_setters = [
                    w.name for w in writers.get(var, [])
                    if w.is_public and w.name != "constructor"
                    and not has_access_guard(w, contract)]
                if unguarded_setters:
                    add(Severity.HIGH,
                        "web3-delegatecall-settable-target",
                        f"delegatecall target '{var}' settable "
                        f"without access control (used in {fn.name}())",
                        f"{fn.name}() delegatecalls the state "
                        f"variable '{var}', but {unguarded_setters} "
                        "can rewrite it without recognised access "
                        "control. Whoever sets the target controls "
                        "code executing in this contract's storage "
                        "context. Make the target immutable or guard "
                        "every setter.",
                        fn.body_offset + call.offset,
                        function=fn.name, state_var=var)


def _privileged_vars(contract: ContractDef) -> Dict[str, str]:
    """state var -> why privileged (name / inferred from guarded writers)."""
    privileged: Dict[str, str] = {}
    for var in contract.state_vars:
        if _PRIV_STATE_RE.search(var.name):
            privileged[var.name] = "privileged name"
    for fn in contract.functions:
        if not (fn.has_body and fn.is_public):
            continue
        if fn.name in ("constructor",) or _INIT_RE.match(fn.name):
            continue
        for off, var in fn.state_writes:
            if has_access_guard(fn, contract, off):
                privileged.setdefault(
                    var, f"only written under access control "
                         f"({fn.name}) elsewhere")
    return privileged


def _write_is_self_scoped(fn: FunctionDef, off: int, var: str) -> bool:
    tail = fn.body[off:off + 200]
    return bool(re.match(
        r"" + re.escape(var) +
        r"\s*\[\s*(msg\.sender|_msgSender\(\)|sender)\s*\]", tail))


def _check_access_control(contract: ContractDef, add) -> None:
    privileged = _privileged_vars(contract)
    for fn in contract.functions:
        if not fn.has_body or not fn.is_public:
            continue
        if fn.name in ("constructor", "fallback", "receive"):
            continue
        if fn.mutability in ("view", "pure"):
            continue
        if _INIT_RE.match(fn.name) and fn.name != "init":
            continue  # initializer check owns this
        if _UPGRADE_RE.match(fn.name):
            continue  # upgrade check owns this
        sensitive = bool(_SENSITIVE_RE.match(fn.name)) and \
            fn.name != "setApprovalForAll"
        priv_writes = [(off, var) for off, var in fn.state_writes
                       if var in privileged
                       and not _write_is_self_scoped(fn, off, var)]
        if fn.name in _SELF_SERVICE_FNS and priv_writes and all(
                var in _SELF_SERVICE_VARS for _off, var in priv_writes):
            priv_writes = []
        full_balance = fn.name == "withdraw" and \
            "address(this).balance" in fn.body
        if not (sensitive or priv_writes or full_balance):
            continue
        first_effect = min([off for off, _v in priv_writes]
                           + [c.offset for c in fn.external_calls]
                           + [len(fn.body)])
        if has_access_guard(fn, contract, first_effect):
            continue
        if full_balance and not sensitive and not priv_writes:
            add(Severity.HIGH, "web3-access-control-gap",
                "withdraw() sends the full contract balance without "
                "access control",
                "withdraw() transfers address(this).balance with no "
                "recognised access control or per-user balance "
                "accounting, suggesting anyone can drain the "
                "contract.",
                fn.offset, function=fn.name)
            continue
        critical = bool(_SENSITIVE_CRITICAL.match(fn.name)) or any(
            re.search(r"(?i)owner|admin|implementation", var)
            for _off, var in priv_writes)
        reasons = []
        if sensitive:
            reasons.append("a sensitive name")
        for _off, var in priv_writes[:3]:
            reasons.append(f"writes privileged state '{var}' "
                           f"({privileged[var]})")
        add(Severity.CRITICAL if critical else Severity.HIGH,
            "web3-access-control-gap",
            f"Privileged function {fn.name}() has no recognised "
            "access control",
            f"{fn.name}() is {fn.visibility} and state-changing "
            f"with {'; '.join(reasons) or 'privileged effects'}, "
            "but no access-control modifier (judged by its body "
            "when defined here), inline msg.sender/role check, or "
            "guard helper call before the effect was recognised. "
            "If it is meant to be privileged, anyone can call it.",
            fn.offset, function=fn.name)


def _initializer_guarded(fn: FunctionDef, contract: ContractDef) -> bool:
    for name in fn.modifiers:
        if name.lower() in ("initializer", "reinitializer"):
            mod = contract.modifier(name)
            if mod is None:
                return True  # imported Initializable modifier
            if re.search(r"initiali[sz]ed|_version|version", mod.body,
                         re.I):
                return True
            return False  # defined here but does not check state
    body = fn.body
    version_check = re.search(
        r"(require|if)\s*\([^)]*(!\s*_?initiali[sz]ed|"
        r"_?initiali[sz]ed\s*==\s*false|_?version\s*<|"
        r"initiali[sz]edVersion)", body, re.I)
    sets_flag = re.search(
        r"(?<![\w.])(_?initiali[sz]ed|_?version)\w*\s*=(?!=)", body)
    return bool(version_check and sets_flag)


def _check_initializer_upgrade(contract: ContractDef, add) -> None:
    bases = " ".join(contract.bases)
    upgradeable_base = bool(re.search(
        r"Initializable|UUPSUpgradeable|ERC1967", bases))
    has_initializer_fn = False
    for fn in contract.functions:
        if not fn.has_body:
            continue
        if fn.name == "_authorizeUpgrade":
            if not has_access_guard(fn, contract):
                add(Severity.CRITICAL, "web3-uups-authorize-unguarded",
                    "UUPS _authorizeUpgrade without access control",
                    "_authorizeUpgrade() is the only gate on UUPS "
                    "upgrades and it has no recognised onlyOwner/"
                    "role/sender check, so anyone can upgrade the "
                    "implementation to arbitrary code.",
                    fn.offset, function=fn.name)
            continue
        if not fn.is_public or fn.name in ("constructor", "fallback",
                                           "receive"):
            continue
        if _INIT_RE.match(fn.name) and fn.name != "init":
            has_initializer_fn = True
            if not _initializer_guarded(fn, contract):
                guarded = has_access_guard(fn, contract)
                add(Severity.MEDIUM if guarded else Severity.CRITICAL,
                    "web3-unprotected-initialize",
                    f"initialize-style function {fn.name}() without "
                    "initializer guard",
                    f"{fn.name}() is {fn.visibility} with no "
                    "initializer/reinitializer modifier or "
                    "initialized/version flag check"
                    + (" (access control present, but "
                       "re-initialisation by a privileged caller "
                       "remains possible)." if guarded else
                       " and no recognised access control; anyone "
                       "may be able to (re-)initialise the contract "
                       "and seize ownership."),
                    fn.offset, function=fn.name)
        elif _UPGRADE_RE.match(fn.name) and \
                not has_access_guard(fn, contract):
            add(Severity.CRITICAL, "web3-unprotected-upgrade",
                f"Upgrade function {fn.name}() without access control",
                f"{fn.name}() can change the implementation/logic "
                "contract and has no recognised onlyOwner/onlyProxy/"
                "role guard; an unprotected upgrade path is full "
                "contract takeover.",
                fn.offset, function=fn.name)
    if upgradeable_base and has_initializer_fn:
        ctor = contract.function("constructor")
        disabled = ctor is not None and \
            "_disableInitializers" in ctor.body
        if not disabled:
            add(Severity.MEDIUM, "web3-initializer-not-disabled",
                "Upgradeable implementation does not call "
                "_disableInitializers()",
                "This contract inherits an upgradeable/initializable "
                "base and exposes initialize(), but its constructor "
                "does not call _disableInitializers(). The bare "
                "implementation contract itself can be initialised "
                "by anyone (and, for UUPS, potentially upgraded/"
                "destroyed). Disable initializers in the "
                "implementation constructor.",
                contract.offset, function="constructor")
    # Transparent-proxy admin/logic separation.
    transparent = "TransparentUpgradeableProxy" in bases or (
        "proxy" in contract.name.lower()
        and contract.function("fallback") is not None)
    if transparent and contract.kind == "contract":
        fallback = contract.function("fallback")
        receive = contract.function("receive")
        logic = [f for f in contract.functions
                 if f.is_public and f.has_body
                 and f.name not in ("constructor", "fallback",
                                    "receive", "upgradeTo",
                                    "upgradeToAndCall", "changeAdmin",
                                    "admin", "implementation")]
        separated = False
        for fn in (fallback, receive):
            if fn is not None and re.search(
                    r"msg\.sender\s*!=\s*\w*admin|ifAdmin|"
                    r"_checkProxyAdmin|admin\s*!=\s*msg\.sender",
                    fn.body, re.I):
                separated = True
        has_admin = any(re.search(r"(?i)admin", v.name)
                        for v in contract.state_vars) or \
            "TransparentUpgradeableProxy" in bases
        if has_admin and not separated and \
                (fallback is not None or logic):
            add(Severity.HIGH, "web3-proxy-admin-separation",
                "Transparent proxy admin can reach logic functions",
                "This transparent-proxy-like contract exposes logic/"
                "fallback entry points with no admin-separation "
                "check (admin must be restricted to upgrade/admin "
                "functions and barred from logic, e.g. ifAdmin / "
                "msg.sender != admin). Selector clashes and admin "
                "calls into logic break the transparent proxy "
                "safety model.",
                contract.offset, function="fallback")


# --- storage layout -------------------------------------------------------

def _layout_vars(data: Any) -> List[Any]:
    if isinstance(data, ContractDef):
        return list(data.state_vars)
    if isinstance(data, (list, tuple)):
        return list(data)
    if isinstance(data, dict):
        for key in ("state_vars", "layout", "variables", "storage"):
            if isinstance(data.get(key), (list, tuple)):
                return list(data[key])
        return []
    if isinstance(data, str):
        unit = parse_solidity(data)
        best: List[Any] = []
        for contract in unit.contracts:
            if len(contract.state_vars) > len(best):
                best = list(contract.state_vars)
        return best
    return []


def _norm_type(type_text: str) -> str:
    text = " ".join(str(type_text or "").split())
    text = text.replace("address payable", "address")
    text = re.sub(r"\buint\b", "uint256", text)
    text = re.sub(r"\bint\b", "int256", text)
    return text


def _layout_problems(old_vars: List[Any], new_vars: List[Any]
                     ) -> List[str]:
    old = storage_layout(old_vars)
    new = storage_layout(new_vars)
    problems: List[str] = []
    new_by_name = {e.name: e for e in new}
    old_by_name = {e.name: e for e in old}
    for entry in old:
        if entry.name == "__gap":
            replacement = new_by_name.get("__gap")
            if replacement is None:
                # Gap fully consumed is fine only if nothing after
                # the old gap moved (checked per-variable below).
                continue
            old_end = entry.slot + max(1, (entry.size + 31) // 32)
            new_end = replacement.slot + max(
                1, (replacement.size + 31) // 32)
            if new_end != old_end:
                problems.append(
                    f"__gap end moved from slot {old_end} to "
                    f"{new_end} (gap not shrunk by exactly the "
                    "added variables)")
            continue
        replacement = new_by_name.get(entry.name)
        if replacement is None:
            renamed = [e for e in new
                       if e.slot == entry.slot
                       and e.offset == entry.offset
                       and _norm_type(e.type) == _norm_type(entry.type)
                       and e.name not in old_by_name]
            if not renamed:
                problems.append(
                    f"'{entry.name}' (slot {entry.slot}) removed")
            continue
        if replacement.slot != entry.slot or \
                replacement.offset != entry.offset:
            problems.append(
                f"'{entry.name}' moved slot {entry.slot}."
                f"{entry.offset} -> {replacement.slot}."
                f"{replacement.offset}")
        elif _norm_type(replacement.type) != _norm_type(entry.type):
            problems.append(
                f"'{entry.name}' type changed {entry.type} -> "
                f"{replacement.type} at slot {entry.slot}")
    return problems


def analyze_storage_layout(old: Any, new: Any, *,
                           source: str = "provided"
                           ) -> List[Finding]:
    """Compare two provided contract versions / layout fixtures.

    Each side may be Solidity source, a list of ``{"name", "type"}``
    layout entries, or a dict carrying such a list.  Appending new
    variables (or consuming ``__gap`` exactly) is clean; reordering,
    inserting before existing variables, removing, retyping, or
    mis-shrinking ``__gap`` is a layout collision.
    """
    problems = _layout_problems(_layout_vars(old), _layout_vars(new))
    if not problems:
        return []
    return [_finding(
        Severity.HIGH, "contract", "web3-storage-layout-collision",
        "Storage layout collision between provided versions",
        "The new version's storage layout is incompatible with the "
        "old one: " + "; ".join(problems[:6]) + ". Behind a proxy "
        "this reinterprets existing storage (owner/balances can be "
        "read from the wrong slots). Append new variables only, or "
        "consume __gap by exactly the added slot count.",
        evidence="; ".join(problems[:4]), source=source, line_no=1)]


def _version_stem(name: str) -> Tuple[str, Optional[int]]:
    m = re.match(r"^(.*?)[Vv](\d+)$", name)
    if m:
        return m.group(1), int(m.group(2))
    return name, None


def _check_storage_pairs(contracts: List[ContractDef], add) -> None:
    for i, first in enumerate(contracts):
        for second in contracts[i + 1:]:
            stem_a, ver_a = _version_stem(first.name)
            stem_b, ver_b = _version_stem(second.name)
            if stem_a != stem_b or ver_a is None or ver_b is None \
                    or ver_a == ver_b:
                continue
            old, new = (first, second) if ver_a < ver_b \
                else (second, first)
            problems = _layout_problems(list(old.state_vars),
                                        list(new.state_vars))
            if problems:
                add(Severity.HIGH, "web3-storage-layout-collision",
                    f"Storage layout collision {old.name} -> "
                    f"{new.name}",
                    "The new version's storage layout is "
                    "incompatible: " + "; ".join(problems[:6]) +
                    ". Behind a proxy this reinterprets existing "
                    "storage. Append only, or consume __gap exactly.",
                    new.offset, function="")


# --- oracle / flash-loan / slippage ---------------------------------------

def _check_oracle(contract: ContractDef, add) -> None:
    contract_text = " ".join(f.body for f in contract.functions)
    has_twap = bool(re.search(
        r"\b(observe|consult|cumulative|twap|getTimeWeighted|"
        r"priceCumulative)", contract_text, re.I))
    for fn in contract.functions:
        if not fn.has_body:
            continue
        body = fn.body
        if re.search(r"\blatestAnswer\s*\(", body):
            add(Severity.HIGH, "web3-oracle-stale-answer",
                f"Deprecated latestAnswer() without staleness data "
                f"in {fn.name}()",
                "latestAnswer() returns no updatedAt/round data, so "
                "a stale or incomplete Chainlink answer cannot be "
                "detected. Use latestRoundData() and validate "
                "answer > 0, answeredInRound >= roundId and "
                "block.timestamp - updatedAt within the heartbeat.",
                fn.body_offset + body.find("latestAnswer"),
                function=fn.name)
        for m in re.finditer(r"\blatestRoundData\s*\(|\bgetRoundData\s*\(",
                             body):
            prefix = _stmt_prefix(body, m.start())
            tuple_m = re.search(r"\(([^()]*)\)\s*=[^=]*$", prefix)
            updated_var = "updatedAt"
            answered_var = ""
            if tuple_m:
                slots = [s.strip() for s in tuple_m.group(1).split(",")]
                def _slot_var(idx: int) -> str:
                    if idx >= len(slots):
                        return ""
                    idents = [w for w in re.findall(
                        r"[A-Za-z_]\w*", slots[idx])
                        if w not in ("uint80", "uint256", "int256",
                                     "uint", "int")]
                    return idents[-1] if idents else ""
                updated_var = _slot_var(3)
                answered_var = _slot_var(4)
            rest = body[m.start():]
            fresh = False
            if updated_var:
                for stmt in re.split(r";", rest):
                    if re.search(r"\b(require|if)\b", stmt) and \
                            re.search(r"\b" + re.escape(updated_var)
                                      + r"\b", stmt) and \
                            "block.timestamp" in stmt:
                        fresh = True
                        break
            if not fresh:
                add(Severity.HIGH, "web3-oracle-stale-answer",
                    f"Chainlink answer used without staleness check "
                    f"in {fn.name}()",
                    f"{fn.name}() reads latestRoundData() but no "
                    "freshness validation on updatedAt (heartbeat) "
                    "was recognised"
                    + ("" if answered_var else
                       ", and answeredInRound is discarded")
                    + ". A stale/incomplete round can price "
                    "collateral, mints or liquidations off an old "
                    "answer. Validate answer > 0, answeredInRound "
                    ">= roundId and updatedAt within the feed "
                    "heartbeat.",
                    fn.body_offset + m.start(), function=fn.name)
        # Spot AMM price.
        spot = re.search(r"\b(getReserves|slot0)\s*\(", body)
        if spot and not has_twap and not re.search(
                r"twap|consult|observe", fn.name, re.I):
            prefix = _stmt_prefix(body, spot.start())
            tuple_m = re.search(r"\(([^()]*)\)\s*=[^=]*$", prefix)
            reserve_vars: List[str] = []
            if tuple_m:
                for slot in tuple_m.group(1).split(",")[:2]:
                    idents = [w for w in re.findall(
                        r"[A-Za-z_]\w*", slot)
                        if not re.fullmatch(r"u?int\d*", w)]
                    if idents:
                        reserve_vars.append(idents[-1])
            arithmetic = any(re.search(
                r"\b" + re.escape(v) + r"\b[^;]*[*/]|[*/][^;]*\b"
                + re.escape(v) + r"\b", body) for v in reserve_vars)
            price_context = bool(re.search(
                r"(?i)price|value|collateral|liquidat|borrow|mint|"
                r"repay|quote|worth", fn.name + " " + body[:2000]))
            if arithmetic or price_context:
                add(Severity.HIGH, "web3-oracle-spot-price",
                    f"Spot AMM reserve price used as oracle in "
                    f"{fn.name}()",
                    f"{fn.name}() derives value from instantaneous "
                    "pair reserves/slot0. Spot reserves are "
                    "manipulable within one block (flash loan), so "
                    "pricing collateral/mints/liquidations off them "
                    "is exploitable. Use a TWAP or a validated "
                    "external feed.",
                    fn.body_offset + spot.start(), function=fn.name)


def _check_flashloan(contract: ContractDef, add) -> None:
    for fn in contract.functions:
        if not fn.has_body or not fn.is_public:
            continue
        body = fn.body
        if re.search(r"getPastVotes|getPastTotalSupply|checkpoint|"
                     r"snapshot", body):
            continue
        locked = bool(re.search(
            r"lockedUntil|lockUntil|vesting|stakeTime|depositBlock|"
            r"unlockTime|cooldown", body))
        sender_balance = re.search(
            r"balanceOf\s*\(\s*msg\.sender\s*\)", body)
        context = bool(re.search(
            r"(?i)vote|governance|proposal|reward|claim|airdrop|"
            r"eligib|weight|quorum", fn.name + " " + body[:1500]))
        if sender_balance and context and not locked:
            add(Severity.HIGH, "web3-flashloan-single-block",
                f"Single-block balance dependence in {fn.name}()",
                f"{fn.name}() bases voting/reward/eligibility "
                "weight on the caller's instantaneous token "
                "balanceOf. A flash loan can inflate that balance "
                "for exactly one block/transaction. Use a past-block "
                "snapshot (getPastVotes/checkpoints) or a lock/"
                "vesting period.",
                fn.body_offset + sender_balance.start(),
                function=fn.name)
            continue
        self_balance = re.search(
            r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)", body)
        value_context = bool(re.search(
            r"(?i)collateral|borrow|liquidat|totalAssets|"
            r"convertToShares|sharePrice|pricePerShare",
            fn.name + " " + body[:1500]))
        if self_balance and value_context and not re.search(
                r"decimalsOffset|virtual|\+ 1\)|\+1\)", body):
            add(Severity.HIGH, "web3-flashloan-single-block",
                f"Single-block contract-balance dependence in "
                f"{fn.name}()",
                f"{fn.name}() values collateral/shares from the "
                "contract's instantaneous token balanceOf. "
                "Donations/flash loans can move that balance "
                "within one transaction. Track internal accounting "
                "or use snapshot/TWAP pricing with virtual offsets.",
                fn.body_offset + self_balance.start(),
                function=fn.name)


_SWAP_ARG_LAYOUT = {
    # method -> (min_out_arg_index, deadline_arg_index)
    "swapExactTokensForTokens": (1, 4),
    "swapExactTokensForETH": (1, 4),
    "swapExactETHForTokens": (0, 3),
    "swapTokensForExactTokens": (1, 4),
    "swapTokensForExactETH": (1, 4),
    "swapETHForExactTokens": (0, 3),
    "addLiquidity": (4, 7),
    "addLiquidityETH": (2, 5),
    "removeLiquidity": (2, 5),
    "removeLiquidityETH": (1, 4),
}


def _check_slippage_deadline(contract: ContractDef, add) -> None:
    for fn in contract.functions:
        if not fn.has_body:
            continue
        if re.search(r"amountOutMinimum\s*:\s*0\b", fn.body) or \
                re.search(r"amountInMaximum\s*:\s*type\s*\(",
                          fn.body):
            add(Severity.HIGH, "web3-slippage-unprotected",
                f"Swap with no slippage bound in {fn.name}()",
                f"{fn.name}() builds swap params with "
                "amountOutMinimum 0 (or an unbounded "
                "amountInMaximum), accepting any execution price "
                "(sandwich/MEV exposure). Set a caller-supplied "
                "bound from a quote with explicit tolerance.",
                fn.offset, function=fn.name)
        if re.search(r"deadline\s*:\s*(block\.timestamp|now)\b",
                     fn.body):
            add(Severity.MEDIUM, "web3-deadline-unprotected",
                f"Swap with ineffective deadline in {fn.name}()",
                f"{fn.name}() sets the swap deadline to "
                "block.timestamp, which never expires, so the "
                "transaction can be held and executed later at a "
                "stale price. Pass a caller-supplied deadline.",
                fn.offset, function=fn.name)
        for method, off, args, _recv in _method_calls(
                fn.body, tuple(_SWAP_ARG_LAYOUT)):
            min_idx, deadline_idx = _SWAP_ARG_LAYOUT[method]
            if min_idx < len(args):
                min_arg = args[min_idx].strip()
                if min_arg in ("0", "0 ether") or re.fullmatch(
                        r"type\s*\(\s*u?int\d*\s*\)\s*\.\s*max",
                        min_arg):
                    add(Severity.HIGH, "web3-slippage-unprotected",
                        f"Swap with no slippage bound in {fn.name}()",
                        f"{fn.name}() calls {method} with a "
                        f"minimum-output/maximum-input argument of "
                        f"'{min_arg}', accepting any execution price "
                        "(sandwich/MEV exposure). Pass a caller-"
                        "supplied amountOutMin derived from a quote "
                        "with an explicit tolerance.",
                        fn.body_offset + off, function=fn.name)
            if deadline_idx < len(args):
                deadline = args[deadline_idx].strip()
                if deadline in ("block.timestamp", "now") or \
                        re.fullmatch(r"type\s*\(\s*u?int\d*\s*\)\s*"
                                     r"\.\s*max", deadline):
                    add(Severity.MEDIUM, "web3-deadline-unprotected",
                        f"Swap with ineffective deadline in "
                        f"{fn.name}()",
                        f"{fn.name}() calls {method} with deadline "
                        f"'{deadline}', which never expires, so the "
                        "transaction can be held and executed later "
                        "at a stale price. Pass a caller-supplied "
                        "deadline close to submission time.",
                        fn.body_offset + off, function=fn.name)


# --- ERC20 quirks ---------------------------------------------------------

def _receiver_is_ether(contract: ContractDef, receiver: str) -> bool:
    base = re.split(r"[.\[(]", receiver.strip())[0].strip()
    if base in ("msg", "payable", "address"):
        return True
    var = contract.state_var(base)
    if var is not None and var.type.startswith("address"):
        return True
    return False


def _check_erc20(contract: ContractDef, add) -> None:
    has_allowance = any(v.name == "allowance"
                        for v in contract.state_vars)
    for fn in contract.functions:
        if not fn.has_body:
            continue
        body = fn.body
        for method, off, args, receiver in _method_calls(
                body, ("transfer", "transferFrom", "approve")):
            if _receiver_is_ether(contract, receiver):
                continue
            prefix = _stmt_prefix(body, off)
            if _return_is_checked(fn, off, prefix):
                continue
            add(Severity.HIGH, "web3-erc20-unchecked-return",
                f"ERC20 {method} return value ignored in {fn.name}()",
                f"{fn.name}() ignores the boolean return of ERC20 "
                f"{method}. Some tokens return false instead of "
                "reverting (and some return nothing), so a failed "
                "transfer can be treated as success. Use SafeERC20 "
                "or check the return value.",
                fn.body_offset + off, function=fn.name)
        # Fee-on-transfer: credit the requested amount after transferFrom.
        transfer_in = re.search(
            r"\b(safeTransferFrom|transferFrom)\s*\(", body)
        if transfer_in and fn.name not in ("transferFrom",):
            delta = bool(re.search(
                r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)"
                r"[^;]*-[^;]*balanceOf|received\s*=", body))
            credit = re.search(
                r"(?<![\w.])(balances|credits|shares|deposits)"
                r"\s*\[[^\]]*\]\s*\+=\s*([A-Za-z_]\w*)", body)
            if credit and not delta and credit.group(2) in fn.params:
                add(Severity.MEDIUM, "web3-erc20-fee-on-transfer",
                    f"Deposit credits requested amount in {fn.name}() "
                    "(fee-on-transfer assumption)",
                    f"{fn.name}() pulls tokens with transferFrom and "
                    f"credits the requested '{credit.group(2)}' "
                    "without measuring the balance delta. Fee-on-"
                    "transfer/rebasing tokens deliver less, leaving "
                    "the contract under-collateralised. Credit "
                    "balanceOf-after minus balanceOf-before.",
                    fn.body_offset + credit.start(),
                    function=fn.name)
        if fn.name == "transferFrom" and has_allowance:
            moves = any(var in ("balances", "balanceOf")
                        for _off, var in fn.state_writes)
            checks = bool(re.search(
                r"allowance\s*\[[^\]]*\]\s*\[\s*msg\.sender\s*\]|"
                r"_spendAllowance|_approve\s*\(", body))
            if moves and not checks:
                add(Severity.CRITICAL,
                    "web3-erc20-transferfrom-no-allowance",
                    "transferFrom moves balances without allowance "
                    "check",
                    "transferFrom() debits the source balance with "
                    "no recognised allowance[from][msg.sender] "
                    "check/decrement, so anyone can move anyone "
                    "else's tokens.",
                    fn.offset, function=fn.name)
        if fn.name == "approve" and has_allowance:
            writes = any(var == "allowance"
                         for _off, var in fn.state_writes)
            zero_guard = bool(re.search(
                r"(require|if)\s*\([^)]*(==\s*0|!=\s*0)[^)]*"
                r"allowance|allowance[^;]*(require|if)[^;]*==\s*0",
                body))
            if writes and not zero_guard:
                add(Severity.MEDIUM, "web3-erc20-approve-race",
                    "approve() allowance change race",
                    "approve() overwrites a possibly-nonzero "
                    "allowance directly; a spender can front-run "
                    "the change and spend both the old and new "
                    "allowance. Require resetting to zero first or "
                    "provide increase/decreaseAllowance.",
                    fn.offset, function=fn.name)


# --- EIP-712 / signatures -------------------------------------------------

def _check_signatures(contract: ContractDef, add) -> None:
    text = " ".join(f.body for f in contract.functions)
    uses_ecrecover = bool(re.search(r"\becrecover\s*\(", text))
    uses_ecdsa_lib = bool(re.search(r"ECDSA\s*\.\s*(recover|tryRecover)",
                                    text))
    if not (uses_ecrecover or uses_ecdsa_lib):
        return
    bases = " ".join(contract.bases)
    oz_eip712 = bool(re.search(r"EIP712|ERC20Permit|Permit", bases)) \
        or "_hashTypedDataV4" in text \
        or bool(re.search(r"\bDOMAIN_SEPARATOR\s*\(\s*\)|"
                          r"\bdomainSeparator\s*\(\s*\)", text))
    domain_fn = contract.function("domainSeparator") or \
        contract.function("DOMAIN_SEPARATOR") or \
        contract.function("_domainSeparatorV4")
    domain_text = domain_fn.body if domain_fn else ""
    ctor = contract.function("constructor")
    if ctor is not None and re.search(r"DOMAIN_SEPARATOR|domainSeparator",
                                      ctor.body):
        domain_text += " " + ctor.body
    constant_domain = any(
        v.name == "DOMAIN_SEPARATOR" and v.constant
        for v in contract.state_vars)
    if not oz_eip712:
        missing = []
        if constant_domain and not domain_text:
            missing = ["chainId", "verifyingContract"]
        elif domain_text:
            if "block.chainid" not in domain_text and \
                    "chainid" not in domain_text.lower().replace(
                        " ", ""):
                # The typehash string names chainId but the value
                # must be encoded; stripped strings leave the field
                # list, so look for the actual value expression.
                if not re.search(r"block\.chainid|_chainId|chainId\s*[,)]",
                                 domain_text):
                    missing.append("chainId")
            if "address(this)" not in domain_text.replace(" ", "") \
                    and "verifyingContract" not in domain_text:
                missing.append("verifyingContract")
        else:
            missing = ["chainId", "verifyingContract"]
        if missing:
            add(Severity.HIGH, "web3-eip712-domain-separator",
                "EIP-712 domain separator missing "
                + "/".join(missing),
                "Signatures are verified without a domain separator "
                "binding " + " and ".join(missing) + ", so a "
                "signature can be replayed across chains and/or "
                "contracts. Build the separator from the EIP712Domain "
                "typehash with block.chainid and address(this) "
                "(or inherit a vetted EIP712 implementation).",
                contract.offset, function="")
    for fn in contract.functions:
        if not fn.has_body:
            continue
        body = fn.body
        if not re.search(r"\becrecover\s*\(|ECDSA\s*\.\s*recover",
                         body):
            continue
        nonce_guard = bool(re.search(
            r"nonces?\s*\[[^\]]*\]\s*(?:\+\+|\+=)|_useNonce|"
            r"used\w*\s*\[[^\]]*\]\s*=\s*true|"
            r"require\s*\(\s*!\s*used", body))
        if not nonce_guard:
            add(Severity.HIGH, "web3-signature-replay",
                f"Signature accepted without replay guard in "
                f"{fn.name}()",
                f"{fn.name}() verifies a signature with no nonce "
                "increment or used-digest marking recognised, so "
                "the same signature can be submitted repeatedly. "
                "Bind a per-signer nonce (incremented on use) or "
                "mark digests used, and include a deadline.",
                fn.offset, function=fn.name)
        if re.search(r"\becrecover\s*\(", body) and not uses_ecdsa_lib:
            s_check = bool(re.search(
                r"\bs\s*<=\s*0x7|SECP256K1|secp256k1|_s\s*>|"
                r"s\s*>\s*0x7", body))
            if not s_check:
                zero_check = "address(0)" in body.replace(" ", "")
                add(Severity.MEDIUM, "web3-signature-malleability",
                    f"ecrecover without malleability checks in "
                    f"{fn.name}()",
                    f"{fn.name}() uses raw ecrecover with no "
                    "recognised s lower-half-range (or v in {27,28}) "
                    "validation"
                    + ("" if zero_check else
                       " and no recovered != address(0) check")
                    + "; malleated (r, n-s) signatures recover the "
                    "same signer with a different digest, defeating "
                    "digest-based replay marks. Use a vetted ECDSA "
                    "recover that enforces low-s.",
                    fn.offset, function=fn.name)


# --- governance / multisig (source) ---------------------------------------

def _check_governance_multisig(contract: ContractDef, add) -> None:
    text = " ".join(f.body for f in contract.functions)
    bases = " ".join(contract.bases)
    governance_like = bool(re.search(
        r"(?i)governor|governance", contract.name + " " + bases)) or \
        bool(re.search(r"\b(propose|castVote|queue)\s*\(", text)) or \
        any(re.search(r"(?i)quorum|timelock", v.name)
            for v in contract.state_vars)
    if governance_like:
        for var in contract.state_vars:
            if re.search(r"(?i)quorum", var.name) and \
                    var.initializer.strip() in ("0", "0 ether"):
                add(Severity.HIGH, "web3-governance-quorum",
                    f"Governance quorum is zero ({var.name})",
                    f"{var.name} is initialised to 0, so proposals "
                    "can pass with no meaningful participation. Set "
                    "a quorum fraction of total supply and snapshot "
                    "voting power at proposal creation.",
                    var.offset, function="")
            if re.search(r"(?i)(timelock|mindelay|delay)", var.name) \
                    and var.initializer.strip() in ("0", "0 days",
                                                    "0 seconds"):
                add(Severity.HIGH, "web3-governance-no-timelock",
                    f"Governance timelock delay is zero ({var.name})",
                    f"{var.name} is initialised to 0, so executed "
                    "proposals take effect immediately with no "
                    "exit/review window. Route execution through a "
                    "timelock with a meaningful minimum delay.",
                    var.offset, function="")
        for fn in contract.functions:
            if fn.name == "quorum" and re.search(
                    r"return\s+0\s*;", fn.body):
                add(Severity.HIGH, "web3-governance-quorum",
                    "Governance quorum() returns zero",
                    "quorum() returns 0, so proposals pass without "
                    "meaningful participation.",
                    fn.offset, function=fn.name)
            if fn.name in ("execute", "executeProposal") and \
                    fn.is_public and fn.has_body:
                timelock_guard = has_access_guard(fn, contract) and \
                    bool(re.search(r"(?i)timelock",
                                   " ".join(fn.modifiers) + fn.body))
                eta_check = bool(re.search(
                    r"block\.timestamp\s*>=\s*\w*(eta|ready|delay|"
                    r"timelock)", fn.body, re.I))
                timelock_base = bool(re.search(
                    r"Timelock|GovernorTimelock", bases))
                if not (timelock_guard or eta_check or timelock_base):
                    add(Severity.HIGH, "web3-governance-no-timelock",
                        "Governance execute() without timelock",
                        "execute() runs proposal calls with no "
                        "recognised timelock gate (onlyTimelock, "
                        "eta/delay check, or timelock base), so a "
                        "passed (or flash-loan-forced) proposal "
                        "executes immediately. Queue through a "
                        "timelock with a minimum delay.",
                        fn.offset, function=fn.name)
    # Multisig.
    owners_var = next((v for v in contract.state_vars
                       if v.name in ("owners", "signers")), None)
    threshold_var = next((v for v in contract.state_vars
                          if re.search(r"(?i)threshold|required",
                                       v.name)), None)
    multisig_like = bool(re.search(r"(?i)multisig|multi_?sig",
                                   contract.name + " " + bases)) or \
        (owners_var is not None and threshold_var is not None)
    if multisig_like and threshold_var is not None:
        init = threshold_var.initializer.strip()
        if init in ("0", "1"):
            add(Severity.HIGH, "web3-multisig-threshold",
                f"Multisig threshold is {init} "
                f"({threshold_var.name})",
                f"{threshold_var.name} is {init} for a multi-owner "
                "wallet, so a single key (or none) can execute "
                "transactions -- the multisig provides no "
                "protection. Set a threshold of at least 2 and "
                "below/at the owner count.",
                threshold_var.offset, function="")
        for fn in contract.functions:
            m = re.search(
                r"(confirmations?|approvals?|signatures?)\w*\s*>=\s*1\b",
                fn.body)
            if m and init not in ("", "1"):
                add(Severity.HIGH, "web3-multisig-threshold",
                    f"Multisig execution checks >= 1 confirmation "
                    f"in {fn.name}()",
                    f"{fn.name}() accepts a single confirmation "
                    f"despite {threshold_var.name}={init}, "
                    "bypassing the configured threshold.",
                    fn.body_offset + m.start(), function=fn.name)
    if multisig_like:
        for fn in contract.functions:
            if re.match(r"(?i)add_?owner|add_?signer", fn.name) and \
                    fn.has_body:
                dup_check = bool(re.search(
                    r"require\s*\(\s*!\s*isOwner|require\s*\(\s*!"
                    r"\s*isSigner|already.*owner", fn.body, re.I))
                if not dup_check:
                    add(Severity.HIGH, "web3-multisig-owner-overlap",
                        f"addOwner without duplicate check in "
                        f"{fn.name}()",
                        f"{fn.name}() adds an owner with no "
                        "recognised duplicate (isOwner) check; the "
                        "same address counted twice can meet the "
                        "threshold alone. Reject existing owners.",
                        fn.offset, function=fn.name)
    # Literal owner/admin overlap in a proxy/multisig context.
    literals: Dict[str, str] = {}
    for var in contract.state_vars:
        m = re.fullmatch(r"0x[0-9a-fA-F]{40}",
                         var.initializer.strip())
        if m and re.search(r"(?i)owner|admin", var.name):
            literals[var.name] = var.initializer.strip().lower()
    values = list(literals.values())
    if len(values) != len(set(values)) and (
            multisig_like or "proxy" in contract.name.lower()):
        add(Severity.HIGH, "web3-multisig-owner-overlap",
            "Same address holds owner and admin roles",
            "The same literal address is assigned to multiple "
            "owner/admin roles, collapsing the separation those "
            "roles are meant to provide.",
            contract.offset, function="")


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
            "Solidity pragma allows pre-0.8 compiler (no built-in "
            "overflow checks)",
            "The pragma permits a pre-0.8 compiler, where integer "
            "arithmetic wraps silently instead of reverting; use "
            "SafeMath or upgrade the pragma to ^0.8.0 or later.",
            m.start() if m else 0)
    unit = parse_solidity(raw)
    _check_storage_pairs(unit.contracts, add)
    for contract in unit.contracts:
        if contract.kind == "interface":
            continue
        _check_reentrancy(contract, add)
        _check_unchecked_calls(contract, add)
        _check_delegatecall(contract, add)
        _check_access_control(contract, add)
        _check_initializer_upgrade(contract, add)
        _check_oracle(contract, add)
        _check_flashloan(contract, add)
        _check_slippage_deadline(contract, add)
        _check_erc20(contract, add)
        _check_signatures(contract, add)
        _check_governance_multisig(contract, add)
        for fn in contract.functions:
            if not fn.has_body:
                continue
            body, base = fn.body, fn.body_offset
            guarded = has_access_guard(fn, contract)
            # tx.origin
            for m in re.finditer(r"\btx\.origin\b", body):
                stmt = _line_text(body, m.start())
                auth = bool(re.search(r"==|!=|require|if\s*\(", stmt))
                add(Severity.HIGH if auth else Severity.MEDIUM,
                    "web3-tx-origin-auth",
                    f"tx.origin used in {fn.name}()",
                    "tx.origin is the externally-owned account that "
                    "started the transaction, not the immediate "
                    "caller; using it for authorization is phishable "
                    "via an intermediary contract. Use msg.sender "
                    "with explicit access control.",
                    base + m.start(), function=fn.name)
                break
            # selfdestruct
            for m in re.finditer(r"\b(selfdestruct|suicide)\s*\(",
                                 body):
                add(Severity.MEDIUM if guarded else Severity.CRITICAL,
                    "web3-selfdestruct",
                    f"selfdestruct in {fn.name}()"
                    + (" (access-controlled)" if guarded
                       else " without recognised access control"),
                    "selfdestruct destroys the contract and "
                    "force-sends its balance; reachable without "
                    "access control it is a permanent kill switch "
                    "for anyone. It also breaks proxies/invariants "
                    "that assume the code exists.",
                    base + m.start(), function=fn.name)
                break
            # weak randomness
            weak = None
            for pat in (r"\bblockhash\s*\(", r"\bblock\.prevrandao\b",
                        r"\bblock\.difficulty\b",
                        r"\b(?:keccak256|sha256|sha3)\s*\([^;]*"
                        r"\b(?:block\.timestamp|block\.number|"
                        r"msg\.sender|blockhash)\b"):
                weak = re.search(pat, body)
                if weak:
                    break
            if weak:
                add(Severity.HIGH, "web3-weak-randomness",
                    f"Weak on-chain randomness in {fn.name}()",
                    f"{fn.name}() derives a value from blockhash/"
                    "prevrandao/timestamp/block number/msg.sender. "
                    "Validators and callers can predict or "
                    "influence these; use a verifiable randomness "
                    "source (e.g. VRF) or commit-reveal for "
                    "anything of value.",
                    base + weak.start(), function=fn.name)
            elif True:
                for m in re.finditer(r"\bblock\.timestamp\b|\bnow\b",
                                     body):
                    stmt_start = max(body.rfind(";", 0, m.start()),
                                     body.rfind("{", 0, m.start())) + 1
                    stmt_end = body.find(";", m.start())
                    stmt = body[stmt_start:stmt_end if stmt_end != -1
                                else len(body)]
                    if re.search(r"%|==|!=|keccak256|sha256", stmt):
                        # Deadline/freshness comparisons are fine;
                        # equality/modulo/hash outcome use is not.
                        if re.search(r"<=\s*\w*[Dd]eadline|"
                                     r"deadline\s*>=|"
                                     r"updatedAt", stmt):
                            continue
                        add(Severity.MEDIUM,
                            "web3-timestamp-dependence",
                            f"block.timestamp dependence in "
                            f"{fn.name}()",
                            "block.timestamp is validator-"
                            "influenceable within a window; using it "
                            "in equality/modulo/hash decisions "
                            "(lotteries, winner or payout selection) "
                            "lets a validator bias outcomes. Plain "
                            "deadline comparisons are not flagged.",
                            base + m.start(), function=fn.name)
                        break
            # integer overflow: pre-0.8 / unchecked
            if pre08:
                arith = _ARITH_RE.search(body)
                if arith and ".add(" not in body and \
                        ".sub(" not in body:
                    add(Severity.MEDIUM, "web3-integer-overflow",
                        f"Unchecked arithmetic under pre-0.8 pragma "
                        f"in {fn.name}()",
                        "The pragma allows Solidity <0.8, where "
                        "integer arithmetic wraps silently, and no "
                        "SafeMath-style .add/.sub was recognised in "
                        "this function. Upgrade the pragma or use "
                        "SafeMath.",
                        base + arith.start(), function=fn.name)
            for m in re.finditer(r"\bunchecked\s*\{", body):
                end = _match_brace(body, body.find("{", m.start()))
                block = body[m.start():end]
                arith = _ARITH_RE.search(block)
                if arith:
                    add(Severity.MEDIUM, "web3-integer-overflow",
                        f"Arithmetic inside unchecked block in "
                        f"{fn.name}()",
                        "Arithmetic inside an unchecked { } block "
                        "wraps silently even on Solidity >=0.8; "
                        "confirm the operands are provably bounded "
                        "before relying on it.",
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
                        "and node RPC config (observed tier; local "
                        "simulation models tier simulated; offline, "
                        "no chain interaction); Wave 34 D4 corpus "
                        "discovery over contract/deployment "
                        "snapshots + contract-activity aggregates "
                        "and snapshot differential in "
                        "app.web3_diff (corpus-seeded offline, "
                        "aggregates provided data never VERIFIED, "
                        "no chain contact)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "discovery": self.summary.get(
                          "discovery", {}),
                      "differential": self.summary.get(
                          "differential", {})})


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


# --------------------------------------------------------------------------
# Structured provided models: governance / multisig / storage versions /
# explicit local simulation fixtures.  All offline, all bounded.
# --------------------------------------------------------------------------

def _structured_num(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        m = re.match(r"\s*(-?\d+(?:\.\d+)?)", value)
        if m:
            return float(m.group(1))
    return None


def _governance_model_findings(model: Dict[str, Any], source: str
                               ) -> List[Finding]:
    findings: List[Finding] = []
    timelock_keys = ("timelock_delay_seconds", "timelock_delay",
                     "timelockDelay", "min_delay", "minDelay",
                     "delay_seconds", "execution_delay")
    for key in timelock_keys:
        if key in model:
            value = _structured_num(model.get(key))
            if value is not None and value <= 0:
                findings.append(_finding(
                    Severity.HIGH, "contract",
                    "web3-governance-no-timelock",
                    "Governance timelock delay is zero",
                    f"Provided governance model sets {key}={value:g}, "
                    "so proposals execute immediately with no "
                    "review/exit window. Route execution through a "
                    "timelock with a meaningful minimum delay.",
                    evidence=f"{key} = {value:g}", source=source,
                    line_no=1, structured=True))
            break
    if model.get("timelock_enabled") is False or \
            model.get("execute_immediately") is True:
        findings.append(_finding(
            Severity.HIGH, "contract", "web3-governance-no-timelock",
            "Governance execution has no timelock",
            "Provided governance model disables the timelock / "
            "executes immediately, leaving no review/exit window "
            "between a passed proposal and execution.",
            evidence="timelock disabled / immediate execution",
            source=source, line_no=1, structured=True))
    quorum_keys = ("quorum_percent", "quorum_bps", "quorum_numerator",
                   "quorumNumerator", "quorum_threshold", "quorum")
    for key in quorum_keys:
        if key in model:
            value = _structured_num(model.get(key))
            if value is not None and value <= 0:
                findings.append(_finding(
                    Severity.HIGH, "contract",
                    "web3-governance-quorum",
                    "Governance quorum is zero",
                    f"Provided governance model sets {key}={value:g}, "
                    "so proposals can pass with no meaningful "
                    "participation. Set a quorum fraction of total "
                    "supply with snapshot voting power.",
                    evidence=f"{key} = {value:g}", source=source,
                    line_no=1, structured=True))
            break
    return findings


def _multisig_model_findings(model: Dict[str, Any], source: str
                             ) -> List[Finding]:
    findings: List[Finding] = []
    owners_raw = model.get("owners") or model.get("signers") or []
    owners = [str(o).strip() for o in owners_raw
              if isinstance(o, (str, int))][:200] \
        if isinstance(owners_raw, (list, tuple)) else []
    threshold = _structured_num(
        model.get("threshold", model.get("required",
                                       model.get("confirmations_required"))))
    lowered = [o.lower() for o in owners if o]
    duplicates = sorted({o for o in lowered if lowered.count(o) > 1})
    admin = str(model.get("proxy_admin") or model.get("admin")
                or "").strip().lower()
    overlap_admin = bool(admin and admin in lowered)
    if duplicates or overlap_admin:
        detail = ("duplicate owners: " + ", ".join(duplicates[:5])
                  if duplicates else
                  "proxy admin is also a multisig owner")
        findings.append(_finding(
            Severity.HIGH, "contract", "web3-multisig-owner-overlap",
            "Multisig owner overlap",
            "Provided multisig model has overlapping control ("
            + detail + "). The same party counted twice, or "
            "holding both admin and owner roles, can meet the "
            "threshold / bypass separation alone.",
            evidence=detail, source=source, line_no=1,
            structured=True))
    if threshold is not None and owners:
        if threshold <= 0 or (threshold <= 1 and len(set(lowered)) > 1) \
                or threshold > len(set(lowered)):
            findings.append(_finding(
                Severity.HIGH, "contract", "web3-multisig-threshold",
                "Multisig threshold is ineffective or unreachable",
                f"Provided multisig model has threshold="
                f"{threshold:g} with {len(set(lowered))} unique "
                "owner(s): a single key can execute, or the "
                "threshold can never be met. Set 2 <= threshold "
                "<= owner count.",
                evidence=f"threshold={threshold:g} owners="
                         f"{len(set(lowered))}",
                source=source, line_no=1, structured=True))
    return findings


_SIM_KEYS = ("simulation", "fork_simulation", "contract_model", "sim")


def _structured_findings(data: Any) -> Tuple[List[Finding], List[str],
                                              List[Dict[str, Any]]]:
    findings: List[Finding] = []
    errors: List[str] = []
    sim_summaries: List[Dict[str, Any]] = []
    seen_models: set = set()
    budget = [5000]

    def run_sim(model: Any, label: str) -> None:
        if id(model) in seen_models:
            return
        seen_models.add(id(model))
        result: SimResult = simulate_contract_model(model)
        findings.extend(result.findings)
        errors.extend(result.errors)
        sim_summaries.append({
            "source": label, "scenario": result.scenario,
            "verdict": result.verdict, "confirmed": result.confirmed,
            "attacker_gain": result.attacker_gain,
            "entitled": result.entitled,
            "trace_steps": len(result.trace),
        })

    def walk(node: Any, path: str, depth: int) -> None:
        if budget[0] <= 0 or depth > 8:
            return
        budget[0] -= 1
        if isinstance(node, dict):
            # A bare simulation model at the root / nested.
            if isinstance(node.get("contract"), dict) and (
                    "scenario" in node or "attacker" in node) and \
                    isinstance(node["contract"].get("functions"), dict):
                run_sim(node, path or "provided")
                return
            for key, value in list(node.items())[:200]:
                name = str(key)
                low = name.lower()
                child = f"{path}.{name}" if path else name
                if low in _SIM_KEYS and isinstance(value, dict):
                    run_sim(value, child)
                    continue
                if low in ("governance", "gov", "dao") and \
                        isinstance(value, dict):
                    findings.extend(
                        _governance_model_findings(value, child))
                    walk(value, child, depth + 1)
                    continue
                if low in ("multisig", "multi_sig", "multi-sig") and \
                        isinstance(value, dict):
                    findings.extend(
                        _multisig_model_findings(value, child))
                    continue
                if low in ("storage_layout", "storage", "versions",
                           "layout_versions") and \
                        isinstance(value, dict):
                    old = next((value[k] for k in
                                ("v1", "old", "before", "previous",
                                 "from") if k in value), None)
                    new = next((value[k] for k in
                                ("v2", "new", "after", "next", "to")
                                if k in value), None)
                    if old is not None and new is not None:
                        findings.extend(analyze_storage_layout(
                            old, new, source=child))
                    continue
                walk(value, child, depth + 1)
            # Inline governance/multisig-shaped dicts.
            if any(k in node for k in
                   ("timelock_delay_seconds", "quorum_percent",
                    "quorum_bps", "timelockDelay")) and \
                    id(node) not in seen_models:
                seen_models.add(id(node))
                findings.extend(_governance_model_findings(
                    node, path or "governance"))
            if isinstance(node.get("owners"), (list, tuple)) and \
                    "threshold" in node and \
                    id(node) not in seen_models:
                seen_models.add(id(node))
                findings.extend(_multisig_model_findings(
                    node, path or "multisig"))
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(list(node)[:200]):
                walk(item, f"{path}[{idx}]", depth + 1)

    walk(data, "", 0)
    return findings, errors, sim_summaries


def _cross_doc_storage_findings(docs: List[_Doc]) -> List[Finding]:
    """Version-pair layout comparison across provided documents."""
    candidates = []  # (doc_idx, source, contract, stem, version)
    for idx, doc in enumerate(docs):
        if doc.hint != "contract" and not re.search(
                r"pragma\s+solidity|\bcontract\s+\w+", doc.text):
            continue
        unit = parse_solidity(doc.text)
        source_version = None
        m = re.search(r"(?i)(?:^|[^a-z0-9])v(\d+)(?:[^a-z0-9]|$)",
                      doc.source)
        if m:
            source_version = int(m.group(1))
        elif re.search(r"(?i)\bold\b|\bbefore\b", doc.source):
            source_version = 1
        elif re.search(r"(?i)\bnew\b|\bafter\b", doc.source):
            source_version = 2
        for contract in unit.contracts:
            stem, version = _version_stem(contract.name)
            if version is None:
                version = source_version
            if version is not None:
                candidates.append((idx, doc.source, contract, stem,
                                   version))
    findings: List[Finding] = []
    done = set()
    for i, (idx_a, src_a, con_a, stem_a, ver_a) in enumerate(candidates):
        for idx_b, src_b, con_b, stem_b, ver_b in candidates[i + 1:]:
            if idx_a == idx_b or stem_a != stem_b or ver_a == ver_b:
                continue
            old = (src_a, con_a) if ver_a < ver_b else (src_b, con_b)
            new = (src_b, con_b) if ver_a < ver_b else (src_a, con_a)
            key = (old[0], old[1].name, new[0], new[1].name)
            if key in done:
                continue
            done.add(key)
            findings.extend(analyze_storage_layout(
                list(old[1].state_vars), list(new[1].state_vars),
                source=new[0]))
    return findings


def _analyze_docs(docs: List[_Doc], errors: List[str],
                  extra_findings: Optional[List[Finding]] = None,
                  sim_summaries: Optional[List[Dict[str, Any]]] = None
                  ) -> Web3Result:
    findings: List[Finding] = []
    for doc in docs:
        doc.text = doc.text[:MAX_TEXT_CHARS]
        findings += _contract_findings(doc)
        findings += _wallet_findings(doc)
        findings += _known_test_mnemonic_findings(doc)
        findings += _rpc_findings(doc)
    findings += _gitignore_findings(docs)
    findings += _cross_doc_storage_findings(docs)
    findings += list(extra_findings or [])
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
        "tiers": dict(Counter(f.tier for f in unique)),
        "checks_catalog": list(CHECK_IDS),
        "checks_total": len(CHECK_IDS),
        "by_check_id": dict(Counter(
            str(f.metadata.get("check_id")) for f in unique)),
    }
    if sim_summaries:
        summary["simulation"] = list(sim_summaries)
    return Web3Result(findings=unique, summary=summary,
                      errors=errors, sources=sources)



# ---------------------------------------------------------------------------
# Wave 34 D4 bundle routing (app.web3_diff)
# ---------------------------------------------------------------------------

_CORPUS_KEYS = ("web3_corpus", "contract_corpus",
                "deployment_snapshots", "contract_snapshots",
                "web3_snapshots", "corpus")
_AGGREGATE_KEYS = ("web3_activity_aggregates",
                   "contract_activity_aggregates",
                   "activity_aggregates", "events")
_BASELINE_KEYS = ("web3_baseline_snapshot",
                  "baseline_snapshot", "snapshot_baseline",
                  "baseline")
_CURRENT_KEYS = ("web3_current_snapshot",
                 "current_snapshot", "snapshot_current",
                 "current")
_BUNDLE_KEYS = _CORPUS_KEYS + _AGGREGATE_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS
_CONTRACT_HINT_KEYS = {"contract", "contract_id",
                       "contract_name", "chain", "environment",
                       "owner", "admin_type", "policy_group",
                       "admin_key_fingerprints"}


def discover_web3_corpus(corpus, *, events=()):
    """Corpus discovery over contract/deployment snapshots +
    contract-activity aggregates (app.web3_diff, corpus-seeded
    offline, provided data only, key material redacted, no
    chain contact)."""
    from .web3_diff import discover_web3_corpus as _d
    return _d(corpus, events=events)


def analyze_web3_differential(baseline, current):
    """Snapshot differential between two contract corpora
    (app.web3_diff)."""
    from .web3_diff import analyze_web3_differential as _d
    return _d(baseline, current)


# Lane-name aliases.
discover_contract_corpus = discover_web3_corpus
analyze_contract_differential = analyze_web3_differential


def _looks_like_contracts(value: Any) -> bool:
    if isinstance(value, dict):
        return any(value.get(k) for k in (
            "contracts", "deployments", "web3_corpus",
            "corpus", "contract_snapshots"))
    if isinstance(value, (list, tuple)):
        dicts = [v for v in value if isinstance(v, dict)]
        return bool(dicts) and any(
            _CONTRACT_HINT_KEYS & set(d) for d in dicts)
    return False


def _has_bundle(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if any(k in data for k in _CORPUS_KEYS[:5]
           + _AGGREGATE_KEYS[:3] + _BASELINE_KEYS[:3]
           + _CURRENT_KEYS[:3]):
        return True
    # Generic keys only route when the shape is recognisably a
    # contract corpus / snapshot pair, so an ordinary bundle
    # carrying its own "contracts"/"events"/"current" keys
    # (name -> source maps, file records) is left to the base
    # analyzers untouched.
    return (_looks_like_contracts(data.get("corpus"))
            or _looks_like_contracts(data.get("contracts"))
            or _looks_like_contracts(data.get("deployments"))
            or _looks_like_contracts(data.get("baseline"))
            or _looks_like_contracts(data.get("current")))


def _split_bundle(data):
    """Split a corpus/differential bundle dict.

    Returns (discovery, differential, extra_findings,
    remaining).  Bundle keys are consumed here only; base
    analysis of the surrounding payload is untouched, and the
    corpus itself is never flattened into base documents
    (which would re-report snapshot fields as surface
    findings).
    """
    bundle = dict(data) if isinstance(data, dict) else {}
    if not _has_bundle(bundle):
        return {}, {}, [], data
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
    if corpus is None:
        for key in ("contracts", "deployments"):
            if _looks_like_contracts(bundle.get(key)):
                corpus = bundle.pop(key)
                break
    aggregates = []
    for key in _AGGREGATE_KEYS:
        if bundle.get(key):
            aggregates = bundle.pop(key)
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
    if corpus:
        findings, discovery = discover_web3_corpus(
            corpus, events=aggregates or ())
        extra.extend(findings)
    if baseline is not None and current is not None:
        findings, differential = \
            analyze_web3_differential(baseline, current)
        extra.extend(findings)
    return discovery, differential, extra, bundle


def analyze_web3(data: Any, *,
                 web3_corpus: Any = None,
                 web3_activity_aggregates: Any = None,
                 web3_baseline_snapshot: Any = None,
                 web3_current_snapshot: Any = None
                 ) -> Web3Result:
    """Analyse a provided Web3 bundle.

    Accepted shapes: raw contract/config text, a JSON string, or a
    dict/list bundle.  Recognised section keys include ``contracts``
    (name -> Solidity source), ``wallet``/``env``/``config`` (code or
    env text) and ``rpc``/``node`` (node flags, config text or a scan
    record dict); file-like records ``{"path": ..., "content": ...}``
    and filename-keyed dicts (``{"Vault.sol": ..., ".env": ...}``)
    are also understood.  Detectors key off content as well as hints.

    Structured local models are also recognised: ``governance`` /
    ``multisig`` config dicts, ``storage_layout`` / ``versions``
    version pairs (source or layout entries), and an explicit
    ``simulation`` / ``contract_model`` fixture for the local
    EVM-lite simulator (tier ``simulated``; fork/RPC fields are
    refused, nothing is contacted).  Plain source analysis never
    produces simulated findings.  Wave 34 bundle keys
    (``web3_corpus``/``corpus``,
    ``web3_activity_aggregates``/``events``,
    ``web3_baseline_snapshot``/``baseline``,
    ``web3_current_snapshot``/``current``, or the matching
    keyword arguments) route to corpus discovery/differential
    additively.
    """
    discovery, differential, bundle_findings, remaining = \
        _split_bundle(data)
    kw_bundle: Dict[str, Any] = {}
    if web3_corpus is not None:
        kw_bundle["web3_corpus"] = web3_corpus
    if web3_activity_aggregates is not None:
        kw_bundle["web3_activity_aggregates"] = \
            web3_activity_aggregates
    if web3_baseline_snapshot is not None:
        kw_bundle["web3_baseline_snapshot"] = \
            web3_baseline_snapshot
    if web3_current_snapshot is not None:
        kw_bundle["web3_current_snapshot"] = \
            web3_current_snapshot
    if kw_bundle:
        d2, diff2, extra2, _ = _split_bundle(kw_bundle)
        discovery = d2 or discovery
        differential = diff2 or differential
        bundle_findings = bundle_findings + extra2
    extra, sim_errors, sim_summaries = \
        _structured_findings(remaining)
    docs, errors = _to_docs(remaining, "provided")
    errors = errors + sim_errors
    if not docs and not errors and not extra \
            and not bundle_findings:
        errors.append("no web3 documents in provided data")
    result = _analyze_docs(
        docs, errors, list(extra) + bundle_findings,
        sim_summaries)
    if discovery:
        result.summary["discovery"] = discovery
    if differential:
        result.summary["differential"] = differential
    return result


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
    bundle_findings: List[Finding] = []
    discovery_inv: Dict[str, Any] = {}
    differential_inv: Dict[str, Any] = []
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
        # Wave 34 bundle files: corpus/baseline/current keys
        # route to discovery/differential and are stripped
        # before base document analysis, exactly as in
        # analyze_web3.
        bundle_doc = None
        if text.lstrip()[:1] == "{":
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                parsed = None
            if isinstance(parsed, dict) and _has_bundle(parsed):
                bundle_doc = parsed
        if bundle_doc is not None:
            d_inv, diff_inv, extra, remaining = _split_bundle(
                bundle_doc)
            bundle_findings.extend(extra)
            if d_inv:
                discovery_inv = d_inv
            if diff_inv:
                differential_inv = diff_inv
            if remaining:
                rem_docs, _ = _to_docs(remaining, display)
                docs.extend(rem_docs)
            continue
        hint = ""
        if display.lower().endswith(".sol"):
            hint = "contract"
        docs.append(_Doc(display, text, hint))
    result = _analyze_docs(docs, errors, bundle_findings)
    if discovery_inv:
        result.summary["discovery"] = discovery_inv
    if differential_inv:
        result.summary["differential"] = differential_inv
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
                "(observed tier, offline); Wave 34 D4 corpus "
                "discovery over contract/deployment snapshots + "
                "contract-activity aggregates and snapshot "
                "differential in app.web3_diff (corpus-seeded "
                "offline, aggregates provided data never "
                "VERIFIED, no chain contact)")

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
