"""Clean-room Sigma-rule engine subset for the forensics lane.

Parses Sigma rules from YAML (via :func:`app.ingest.parse_yaml_bounded`,
which refuses anchors/aliases and custom tags) or Python dicts.  No
``eval()`` and no external dependencies.

Supported subset:
* Metadata: ``title``, ``id``, ``status``, ``description``, ``level``,
  ``tags`` (ATT&CK ``attack.tNNNN`` extracted), ``logsource``, ``falsepositives``;
* Modifiers: ``contains``, ``startswith``, ``endswith``, ``re`` (bounded),
  ``all``, ``base64``, ``base64offset``, ``windash``, ``cidr``, ``cased``,
  ``exists``, ``gt``, ``gte``, ``lt``, ``lte``;
* Selection shapes: mapping (AND across fields), list of mappings (OR),
  list of keyword strings (message search);
* Conditions: recursive-descent boolean parser (``and``, ``or``, ``not``,
  parentheses, ``1 of <pat>``, ``all of <pat>``, ``1 of them``, ``all of them``);
* Aggregation pipe: ``| count([field]) [by field] <op> N`` with optional
  ``timeframe`` (``s``, ``m``, ``h``, ``d``).

All emitted findings are ``tier="observed"``, ``category="forensics"``,
``check_id="sigma-rule-match"``, and never ``VERIFIED``.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .ingest import parse_yaml_bounded
from .models import Finding, Severity

TIER = "observed"
CATEGORY = "forensics"
CHECK_ID = "sigma-rule-match"

MAX_RULES = 500
MAX_REGEX_LEN = 512
MAX_MATCH_CHARS = 16_384

_LEVEL_TO_SEV = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}

_TIMEFRAME_RE = re.compile(r"^(\d+)\s*([smhd])$", re.I)
_AGG_RE = re.compile(
    r"^\s*count\s*\(\s*([A-Za-z0-9_.-]*)\s*\)"
    r"(?:\s+by\s+([A-Za-z0-9_.-]+))?"
    r"\s*(>=|<=|>|<|==|=)\s*(\d+)\s*$",
    re.I,
)
_ATTACK_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)
_WINDASH_RE = re.compile(r"[-/\u2013\u2014]")

_LOGSOURCE_KIND_COMPAT: Dict[str, set] = {
    "process_creation": {"exec", "script_block", "powershell_module", "remote_thread", "process_access"},
    "powershell": {"script_block", "powershell_module", "exec"},
    "auth": {"auth_failure", "auth_success", "explicit_creds", "privilege_use", "sudo", "kerberos", "ntlm_auth"},
    "webserver": {"web_request"},
    "network_connection": {"network_connect"},
    "file_event": {"file_create"},
    "registry_event": {"registry_event"},
    "registry_set": {"registry_event"},
    "service_creation": {"service_install"},
}


@dataclass
class SigmaRule:
    title: str
    id: str
    level: str = "medium"
    status: str = ""
    description: str = ""
    tags: List[str] = field(default_factory=list)
    attack: List[str] = field(default_factory=list)
    logsource: Dict[str, str] = field(default_factory=dict)
    selections: Dict[str, Any] = field(default_factory=dict)
    condition: str = ""
    timeframe_seconds: int = 0
    agg_expr: Optional[Tuple[str, str, str, int]] = None  # (count_field, by_field, op, threshold)
    condition_tokens: List[str] = field(default_factory=list)
    compiled_res: Dict[str, re.Pattern] = field(default_factory=dict)


def _parse_timeframe(raw: Any) -> int:
    if raw is None or raw == "":
        return 0
    if isinstance(raw, (int, float)):
        return max(0, int(raw))
    m = _TIMEFRAME_RE.match(str(raw).strip())
    if not m:
        return 0
    n = int(m.group(1))
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2).lower()]
    return n * mult


def _tokenize_condition(expr: str) -> List[str]:
    return re.findall(r"\(|\)|[A-Za-z0-9_.*-]+", expr)


def _base64_variants(needle: str) -> List[str]:
    """UTF-8 and UTF-16LE base64 substring variants (for base64offset)."""
    out: List[str] = []
    for enc in ("utf-8", "utf-16le"):
        raw = needle.encode(enc, errors="ignore")
        for pad in (0, 1, 2):
            b64 = base64.b64encode((b"\x00" * pad) + raw).decode("ascii")
            # Trim leading pad-affected chars and trailing '=' padding.
            start = (pad * 4 + 2) // 3 if pad else 0
            trimmed = b64[start:].rstrip("=")
            if len(trimmed) >= 4:
                out.append(trimmed)
    return list(dict.fromkeys(out))


def _compile_selection_regexes(
    rule_id: str,
    selections: Dict[str, Any],
) -> Tuple[Dict[str, re.Pattern], List[str]]:
    compiled: Dict[str, re.Pattern] = {}
    errors: List[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                parts = [p.strip().lower() for p in str(key).split("|")]
                if "re" in parts[1:]:
                    flags = 0 if "cased" in parts[1:] else re.IGNORECASE
                    vals = val if isinstance(val, list) else [val]
                    for v in vals:
                        pat = str(v)
                        if len(pat) > MAX_REGEX_LEN:
                            errors.append(f"{rule_id}: regex exceeds length cap")
                            continue
                        cache_key = f"{flags}:{pat}"
                        if cache_key in compiled:
                            continue
                        try:
                            compiled[cache_key] = re.compile(pat, flags)
                        except re.error as exc:
                            errors.append(f"{rule_id}: invalid regex {pat!r}: {exc}")
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    for sel in selections.values():
        _walk(sel)
    return compiled, errors


def _compile_rule(doc: Dict[str, Any]) -> Tuple[Optional[SigmaRule], List[str]]:
    errors: List[str] = []
    if not isinstance(doc, dict):
        return None, ["rule document must be a mapping"]
    title = str(doc.get("title") or "").strip()
    detection = doc.get("detection")
    if not title or not isinstance(detection, dict):
        return None, [f"{title or 'unnamed'}: missing title or detection mapping"]
    rule_id = str(doc.get("id") or title.lower().replace(" ", "-"))
    raw_cond = str(detection.get("condition") or "").strip()
    if not raw_cond:
        return None, [f"{rule_id}: missing detection.condition"]
    if "|" in raw_cond:
        cond_part, agg_part = raw_cond.split("|", 1)
        m = _AGG_RE.match(agg_part)
        if not m:
            return None, [f"{rule_id}: unsupported aggregation expression: {agg_part!r}"]
        agg_expr: Optional[Tuple[str, str, str, int]] = (
            m.group(1), m.group(2) or "", m.group(3), int(m.group(4))
        )
    else:
        cond_part = raw_cond
        agg_expr = None
    selections = {
        str(k): v for k, v in detection.items()
        if k not in ("condition", "timeframe")
    }
    compiled_res, re_errors = _compile_selection_regexes(rule_id, selections)
    if re_errors:
        return None, re_errors
    raw_tags = doc.get("tags") or []
    tags = [str(t) for t in raw_tags] if isinstance(raw_tags, list) else []
    attack = []
    for t in tags:
        m = _ATTACK_TAG_RE.match(t)
        if m:
            attack.append(m.group(1).upper())
    ls = doc.get("logsource") or {}
    logsource = {str(k).lower(): str(v).lower() for k, v in ls.items()} if isinstance(ls, dict) else {}
    return SigmaRule(
        title=title,
        id=rule_id,
        level=str(doc.get("level") or "medium").strip().lower(),
        status=str(doc.get("status") or ""),
        description=str(doc.get("description") or ""),
        tags=tags,
        attack=attack,
        logsource=logsource,
        selections=selections,
        condition=cond_part.strip(),
        timeframe_seconds=_parse_timeframe(detection.get("timeframe")),
        agg_expr=agg_expr,
        condition_tokens=_tokenize_condition(cond_part),
        compiled_res=compiled_res,
    ), errors


def load_sigma_rules(source: Union[str, Dict[str, Any], Sequence[Dict[str, Any]]]) -> Tuple[List[SigmaRule], List[str]]:
    """Load and validate Sigma rules from YAML string, dict, or list of dicts."""
    rules: List[SigmaRule] = []
    errors: List[str] = []
    docs: List[Any] = []
    if isinstance(source, str):
        parsed = parse_yaml_bounded(source)
        if parsed.errors:
            return [], list(parsed.errors)
        val = parsed.value
        if val is None:
            return [], []
        docs = val if isinstance(val, list) else [val]
    elif isinstance(source, dict):
        docs = [source]
    elif isinstance(source, (list, tuple)):
        docs = list(source)
    else:
        return [], [f"unsupported Sigma rule input: {type(source).__name__}"]

    for doc in docs[:MAX_RULES]:
        if not isinstance(doc, dict):
            errors.append("Sigma rule entry must be a mapping")
            continue
        rule, r_errs = _compile_rule(doc)
        errors.extend(r_errs)
        if rule is not None:
            rules.append(rule)
    return rules, errors


def _event_field_lookup(event: Any, field_name: str) -> Tuple[bool, Any]:
    fields = getattr(event, "fields", None) or {}
    if field_name in fields:
        return True, fields[field_name]
    low = field_name.lower()
    for k, v in fields.items():
        if str(k).lower() == low:
            return True, v
    # Standard ForensicEvent attribute aliases
    attr_map = {
        "user": "actor",
        "username": "actor",
        "actor": "actor",
        "src_ip": "src_ip",
        "ipaddress": "src_ip",
        "source_ip": "src_ip",
        "host": "host",
        "computer": "host",
        "hostname": "host",
        "message": "message",
        "msg": "message",
        "source": "source",
        "kind": "kind",
    }
    if low in attr_map:
        val = getattr(event, attr_map[low], "")
        if val != "" and val is not None:
            return True, val
    return False, None


def _match_single_value(
    actual: Any,
    expected: Any,
    modifiers: List[str],
    compiled_res: Dict[str, re.Pattern],
) -> bool:
    cased = "cased" in modifiers
    if "exists" in modifiers:
        return False  # handled at field level
    if any(m in modifiers for m in ("gt", "gte", "lt", "lte")):
        try:
            a_num = float(actual)
            e_num = float(expected)
        except (TypeError, ValueError):
            return False
        if "gt" in modifiers and not (a_num > e_num):
            return False
        if "gte" in modifiers and not (a_num >= e_num):
            return False
        if "lt" in modifiers and not (a_num < e_num):
            return False
        if "lte" in modifiers and not (a_num <= e_num):
            return False
        return True
    if "cidr" in modifiers:
        try:
            addr = ipaddress.ip_address(str(actual).strip())
            net = ipaddress.ip_network(str(expected).strip(), strict=False)
            return addr in net
        except ValueError:
            return False

    a_str = str(actual)[:MAX_MATCH_CHARS]
    e_str = str(expected)
    if "re" in modifiers:
        flags = 0 if cased else re.IGNORECASE
        pat = compiled_res.get(f"{flags}:{e_str}")
        return bool(pat and pat.search(a_str))
    if "base64" in modifiers or "base64offset" in modifiers:
        variants = (
            _base64_variants(e_str)
            if "base64offset" in modifiers
            else [
                base64.b64encode(e_str.encode("utf-8")).decode("ascii").rstrip("="),
                base64.b64encode(e_str.encode("utf-16le")).decode("ascii").rstrip("="),
            ]
        )
        return any(v in a_str for v in variants if v)

    if "windash" in modifiers:
        a_norm = _WINDASH_RE.sub("-", a_str)
        e_norm = _WINDASH_RE.sub("-", e_str)
    else:
        a_norm, e_norm = a_str, e_str
    if not cased:
        a_norm = a_norm.lower()
        e_norm = e_norm.lower()

    if "contains" in modifiers:
        return e_norm in a_norm
    if "startswith" in modifiers:
        return a_norm.startswith(e_norm)
    if "endswith" in modifiers:
        return a_norm.endswith(e_norm)
    # Wildcard support for plain exact Sigma matches (* and ?)
    if "*" in e_norm or "?" in e_norm:
        regex_str = "^" + re.escape(e_norm).replace(r"\*", ".*").replace(r"\?", ".") + "$"
        return bool(re.match(regex_str, a_norm, re.DOTALL))
    return a_norm == e_norm


def _match_field_clause(
    event: Any,
    key: str,
    expected: Any,
    compiled_res: Dict[str, re.Pattern],
) -> bool:
    parts = [p.strip() for p in str(key).split("|")]
    field_name = parts[0]
    modifiers = [p.lower() for p in parts[1:]]
    present, actual = _event_field_lookup(event, field_name)
    if "exists" in modifiers:
        want = bool(expected)
        return present == want
    if not present or actual is None:
        return False
    values = expected if isinstance(expected, list) else [expected]
    require_all = "all" in modifiers
    if require_all:
        return all(_match_single_value(actual, v, modifiers, compiled_res) for v in values)
    return any(_match_single_value(actual, v, modifiers, compiled_res) for v in values)


def _match_selection(event: Any, sel: Any, compiled_res: Dict[str, re.Pattern]) -> bool:
    if isinstance(sel, dict):
        return all(_match_field_clause(event, k, v, compiled_res) for k, v in sel.items())
    if isinstance(sel, list):
        msg = (getattr(event, "message", "") or "").lower()
        for item in sel:
            if isinstance(item, dict):
                if _match_selection(event, item, compiled_res):
                    return True
            elif str(item).lower() in msg:
                return True
        return False
    return str(sel).lower() in (getattr(event, "message", "") or "").lower()


def _eval_condition(rule: SigmaRule, event: Any) -> bool:
    tokens = rule.condition_tokens
    if not tokens:
        return False
    cache: Dict[str, bool] = {}

    def _sel_val(name: str) -> bool:
        if name not in cache:
            sel = rule.selections.get(name)
            cache[name] = False if sel is None else _match_selection(event, sel, rule.compiled_res)
        return cache[name]

    def _glob_names(pattern: str) -> List[str]:
        if pattern == "them":
            return sorted(rule.selections.keys())
        rx = "^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$"
        return [k for k in sorted(rule.selections.keys()) if re.match(rx, k)]

    idx = 0

    def _parse_or() -> bool:
        nonlocal idx
        left = _parse_and()
        while idx < len(tokens) and tokens[idx].lower() == "or":
            idx += 1
            right = _parse_and()
            left = left or right
        return left

    def _parse_and() -> bool:
        nonlocal idx
        left = _parse_not()
        while idx < len(tokens) and tokens[idx].lower() == "and":
            idx += 1
            right = _parse_not()
            left = left and right
        return left

    def _parse_not() -> bool:
        nonlocal idx
        if idx < len(tokens) and tokens[idx].lower() == "not":
            idx += 1
            return not _parse_not()
        return _parse_primary()

    def _parse_primary() -> bool:
        nonlocal idx
        if idx >= len(tokens):
            return False
        tok = tokens[idx]
        if tok == "(":
            idx += 1
            val = _parse_or()
            if idx < len(tokens) and tokens[idx] == ")":
                idx += 1
            return val
        if tok.lower() in ("1", "all") and idx + 2 < len(tokens) and tokens[idx + 1].lower() == "of":
            mode = tok.lower()
            pat = tokens[idx + 2]
            idx += 3
            names = _glob_names(pat)
            if not names:
                return False
            return any(_sel_val(n) for n in names) if mode == "1" else all(_sel_val(n) for n in names)
        idx += 1
        return _sel_val(tok)

    return _parse_or()


def _logsource_matches(rule: SigmaRule, event: Any) -> bool:
    cat = rule.logsource.get("category", "")
    if not cat:
        return True
    ev_fields = getattr(event, "fields", None) or {}
    ev_cat = str(ev_fields.get("logsource_category") or "").lower()
    if ev_cat:
        return ev_cat == cat
    allowed_kinds = _LOGSOURCE_KIND_COMPAT.get(cat)
    if allowed_kinds is None:
        return True
    return getattr(event, "kind", "generic") in allowed_kinds


def _compare_op(val: int, op: str, target: int) -> bool:
    if op == ">":
        return val > target
    if op == ">=":
        return val >= target
    if op == "<":
        return val < target
    if op == "<=":
        return val <= target
    return val == target


def _emit_finding(
    rule: SigmaRule,
    matches: List[Any],
    *,
    group: str = "",
) -> Finding:
    from .forensics import redact_text

    sev = _LEVEL_TO_SEV.get(rule.level, Severity.MEDIUM)
    sample = matches[0]
    sources = sorted({getattr(m, "source", "") for m in matches if getattr(m, "source", "")})
    hosts = sorted({getattr(m, "host", "") for m in matches if getattr(m, "host", "")})
    actors = sorted({getattr(m, "actor", "") for m in matches if getattr(m, "actor", "")})
    lines = [getattr(m, "line_no", 0) for m in matches[:10]]
    desc = rule.description or f"Sigma rule '{rule.title}' matched provided forensic events."
    if group:
        desc += f" Group '{group}' matched {len(matches)} event(s)."
    else:
        desc += f" Matched {len(matches)} event(s)."
    metadata: Dict[str, Any] = {
        "tier": TIER,
        "mode_lane": CATEGORY,
        "kind": CHECK_ID,
        "check_id": CHECK_ID,
        "sigma_id": rule.id,
        "sigma_title": rule.title,
        "sigma_level": rule.level,
        "sigma_status": rule.status,
        "sigma_tags": list(rule.tags),
        "attack": list(rule.attack),
        "match_count": len(matches),
        "matched_sources": sources[:10],
        "hosts": hosts[:10],
        "actors": actors[:10],
        "sample_event_lines": lines,
    }
    if group:
        metadata["group"] = group
    return Finding(
        severity=sev,
        category=CATEGORY,
        title=f"Sigma match: {rule.title}" + (f" ({group})" if group else ""),
        description=desc,
        evidence=redact_text(getattr(sample, "message", ""), 400),
        file_path=sources[0] if sources else "",
        confidence="LIKELY",
        metadata=metadata,
        tier=TIER,
        remediation="Correlate matched events with the full provided evidence set.",
    )


def evaluate_sigma_rules(
    events: Sequence[Any],
    rules: Sequence[SigmaRule],
) -> List[Finding]:
    """Evaluate compiled Sigma rules against normalized ForensicEvents."""
    findings: List[Finding] = []
    for rule in rules:
        matched = [
            ev for ev in events
            if _logsource_matches(rule, ev) and _eval_condition(rule, ev)
        ]
        if not matched:
            continue
        if rule.agg_expr is None:
            findings.append(_emit_finding(rule, matched))
            continue
        count_field, by_field, op, threshold = rule.agg_expr
        buckets: Dict[str, List[Any]] = defaultdict(list)
        for ev in matched:
            if by_field:
                present, val = _event_field_lookup(ev, by_field)
                key = str(val) if present and val not in (None, "") else "(empty)"
            else:
                key = "*"
            buckets[key].append(ev)
        for group_key, evs in sorted(buckets.items()):
            # Optional timeframe sliding window
            if rule.timeframe_seconds > 0:
                timed = sorted([e for e in evs if getattr(e, "ts", None)], key=lambda e: e.ts)
                if timed:
                    best_cluster: List[Any] = []
                    i = 0
                    for j in range(len(timed)):
                        while (timed[j].ts - timed[i].ts).total_seconds() > rule.timeframe_seconds:
                            i += 1
                        window = timed[i:j + 1]
                        if len(window) > len(best_cluster):
                            best_cluster = window
                    evs = best_cluster
            if count_field:
                distinct_vals = {
                    str(_event_field_lookup(e, count_field)[1])
                    for e in evs
                    if _event_field_lookup(e, count_field)[0]
                }
                metric = len(distinct_vals)
            else:
                metric = len(evs)
            if _compare_op(metric, op, threshold):
                findings.append(_emit_finding(rule, evs, group="" if group_key == "*" else group_key))
    return findings


# Clean-room built-in Sigma rule pack (public attack semantics only).
BUILTIN_SIGMA_RULE_DOCS: Tuple[Dict[str, Any], ...] = (
    {
        "title": "Encoded PowerShell Execution",
        "id": "wr-sigma-0001",
        "status": "stable",
        "level": "high",
        "description": "Detects encoded PowerShell command lines in process creation or script logs.",
        "tags": ["attack.execution", "attack.t1059.001"],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "sel_img": {"Image|endswith": ["\\powershell.exe", "\\pwsh.exe"]},
            "sel_cmd_img": {"CommandLine|contains": ["powershell", "pwsh"]},
            "sel_cmd": {"CommandLine|contains": [" -enc ", " -encodedcommand ", " /enc "]},
            "condition": "(sel_img or sel_cmd_img) and sel_cmd",
        },
    },
    {
        "title": "Audit Log Clearing",
        "id": "wr-sigma-0002",
        "status": "stable",
        "level": "high",
        "description": "Detects Windows audit log clearing (EventID 1102/104 or wevtutil cl).",
        "tags": ["attack.defense_evasion", "attack.t1070.001"],
        "detection": {
            "sel_ev": {"EventID": ["1102", "104"]},
            "sel_cmd": {"CommandLine|contains|all": ["wevtutil", " cl "]},
            "condition": "sel_ev or sel_cmd",
        },
    },
    {
        "title": "Volume Shadow Copy Deletion",
        "id": "wr-sigma-0003",
        "status": "stable",
        "level": "critical",
        "description": "Detects attempts to delete Windows volume shadow copies.",
        "tags": ["attack.impact", "attack.t1490"],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "sel_vss": {"CommandLine|contains|all": ["vssadmin", "delete", "shadows"]},
            "sel_wmic": {"CommandLine|contains|all": ["wmic", "shadowcopy", "delete"]},
            "condition": "sel_vss or sel_wmic",
        },
    },
    {
        "title": "LOLBin Download Cradle",
        "id": "wr-sigma-0004",
        "status": "stable",
        "level": "high",
        "description": "Detects certutil, bitsadmin, or mshta download-cradle patterns.",
        "tags": ["attack.command_and_control", "attack.t1105"],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "sel_certutil": {"CommandLine|contains|all": ["certutil", "urlcache"]},
            "sel_bits": {"CommandLine|contains|all": ["bitsadmin", "transfer"]},
            "sel_mshta": {"CommandLine|contains|all": ["mshta", "http"]},
            "condition": "1 of sel_*",
        },
    },
    {
        "title": "LSASS Credential Access",
        "id": "wr-sigma-0005",
        "status": "stable",
        "level": "high",
        "description": "Detects process access targeting lsass.exe with credential-read masks.",
        "tags": ["attack.credential_access", "attack.t1003.001"],
        "detection": {
            "sel": {
                "EventID": "10",
                "TargetImage|endswith": "\\lsass.exe",
                "GrantedAccess": ["0x1010", "0x1410", "0x1fffff", "0x1f3fff"],
            },
            "condition": "sel",
        },
    },
    {
        "title": "Kerberoasting RC4 Service Ticket Request",
        "id": "wr-sigma-0006",
        "status": "stable",
        "level": "medium",
        "description": "Detects EventID 4769 requesting RC4-encrypted service tickets.",
        "tags": ["attack.credential_access", "attack.t1558.003"],
        "detection": {
            "sel": {"EventID": "4769", "TicketEncryptionType": "0x17"},
            "filter_machine": {"ServiceName|endswith": "$"},
            "condition": "sel and not filter_machine",
        },
    },
    {
        "title": "Windows Run Key Persistence",
        "id": "wr-sigma-0007",
        "status": "stable",
        "level": "medium",
        "description": "Detects registry modifications under Windows Run/RunOnce keys.",
        "tags": ["attack.persistence", "attack.t1547.001"],
        "detection": {
            "sel": {
                "EventID": ["12", "13", "14"],
                "TargetObject|contains": [
                    "\\CurrentVersion\\Run\\",
                    "\\CurrentVersion\\RunOnce\\",
                ],
            },
            "condition": "sel",
        },
    },
    {
        "title": "Repeated Failed Windows Logons",
        "id": "wr-sigma-0008",
        "status": "stable",
        "level": "medium",
        "description": "Detects 5 or more EventID 4625 failures from the same IP within 10 minutes.",
        "tags": ["attack.credential_access", "attack.t1110"],
        "logsource": {"category": "auth"},
        "detection": {
            "sel": {"EventID": "4625"},
            "timeframe": "10m",
            "condition": "sel | count() by IpAddress >= 5",
        },
    },
)

BUILTIN_SIGMA_RULES: Tuple[SigmaRule, ...] = tuple(load_sigma_rules(list(BUILTIN_SIGMA_RULE_DOCS))[0])
