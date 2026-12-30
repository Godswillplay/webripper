"""Wave 7 lane 4: adversarial QA + perf regression tests (Wave 5-6 modules).

Malformed / huge / deep / wrong-type / secret-canary inputs to public entry
points must not crash, leak, hang, or blow up quadratically.  All fixtures
are local and synthetic.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from app.ai_llm_mcp import analyze_ai_llm_mcp
from app.backup_resilience import analyze_backup_resilience
from app.benchmark_mapping import attack_for, benchmark_for, cwe_for, enrich
from app.binary_malware import evaluate_yara_rules, parse_yara_rules
from app.forensics import ForensicEvent
from app.forensics_sigma import evaluate_sigma_rules, load_sigma_rules
from app.physical import analyze_physical, redact_text
from app.voip_uc import analyze_voip_uc

CANARY = "CANARYSECRET9f8e7d6c5b"


def _deep_dict(n, leaf=None):
    root = {}
    cur = root
    for _ in range(n):
        cur["a"] = {}
        cur = cur["a"]
    if leaf:
        cur.update(leaf)
    return root


def _deep_list(n):
    x = "leaf"
    for _ in range(n):
        x = [x]
    return x


def _cycle_dict():
    d = {"encryption": "none"}
    d["self"] = d
    return d


def _cycle_list():
    x = [{"transport": "udp"}]
    x.append(x)
    return x


# ---------------------------------------------------------------------------
# Deep / cyclic structures: bounded walkers must not RecursionError
# ---------------------------------------------------------------------------

def test_backup_deep_and_cycle_do_not_crash():
    analyze_backup_resilience(_deep_dict(3000))
    analyze_backup_resilience(_cycle_dict())
    analyze_backup_resilience("{" + '"a":{' * 3000 + '"encryption":"none"' + "}" * 3001)


def test_ai_llm_deep_and_cycle_do_not_crash():
    analyze_ai_llm_mcp(_deep_dict(3000))
    analyze_ai_llm_mcp(_cycle_dict())
    analyze_ai_llm_mcp("{" + '"a":{' * 3000 + '"guardrails_enabled":false' + "}" * 3001)


def test_voip_deep_and_cycle_do_not_crash():
    analyze_voip_uc(_deep_dict(3000))
    analyze_voip_uc(_deep_list(3000))
    analyze_voip_uc(_cycle_dict())
    analyze_voip_uc(_cycle_list())


# ---------------------------------------------------------------------------
# Huge ints: int->float / int->str digit-limit must not crash
# ---------------------------------------------------------------------------

def test_huge_int_values_do_not_crash():
    huge = 10 ** 5000
    analyze_backup_resilience({"retention_days": huge, "copies": huge})
    analyze_voip_uc({"retention_days": huge, "pin_length": huge})
    analyze_physical({"retention_days": huge})
    rules, _ = load_sigma_rules(
        {"title": "t", "detection": {"selection": {"f": "v"},
                                     "condition": "selection"}})
    ev = ForensicEvent(kind="auth_failure", source="x")
    ev.fields = {"f": huge}
    assert evaluate_sigma_rules([ev], rules) == []


# ---------------------------------------------------------------------------
# ReDoS: nested-quantifier regexes must be refused, not executed
# ---------------------------------------------------------------------------

def test_yara_nested_quantifier_regex_refused_not_hung():
    rules = parse_yara_rules(
        r'rule r { strings: $a = /(a+)+$/ condition: $a }')
    started = time.perf_counter()
    hits, errors = evaluate_yara_rules(b"a" * 100_000 + b"!", rules)
    assert time.perf_counter() - started < 2.0
    assert hits == []
    assert errors  # refused with an error, not silently matched


def test_yara_nested_quantifier_dict_rule_refused():
    rules = parse_yara_rules({"name": "r", "condition": "$a", "strings": {
        "a": {"kind": "regex", "value": "(a+)+$"}}})
    started = time.perf_counter()
    hits, errors = evaluate_yara_rules(b"a" * 50_000 + b"!", rules)
    assert time.perf_counter() - started < 2.0
    assert hits == [] and errors


def test_sigma_nested_quantifier_regex_refused_not_hung():
    rules, errors = load_sigma_rules(
        {"title": "t", "detection": {"selection": {"f|re": "(a+)+$"},
                                     "condition": "selection"}})
    assert rules == [] and errors


def test_sigma_deep_condition_refused_not_recursion():
    for cond in ("not " * 3000 + "selection",
                 "(" * 3000 + "selection" + ")" * 3000):
        rules, errors = load_sigma_rules(
            {"title": "t", "detection": {"selection": {"f": "v"},
                                         "condition": cond}})
        assert rules == [] and errors


def test_yara_wrong_type_inputs_do_not_crash():
    assert evaluate_yara_rules(b"x", [None, 5, "nope"])[0] == []
    assert evaluate_yara_rules(None, parse_yara_rules(
        'rule r { strings: $a = "x" condition: $a }'))[0] == []
    assert evaluate_yara_rules("x", None)[0] == []


# ---------------------------------------------------------------------------
# Secret canary: space-separated secret values must be redacted (physical)
# ---------------------------------------------------------------------------

def test_physical_space_separated_secrets_redacted():
    for line in (
        f"cctv default password {CANARY}",
        f"camera default password is {CANARY}",
        f"nvr default credentials admin/{CANARY}",
        f"bios password {CANARY}",
        f"alarm panel code {CANARY}",
        f"master code {CANARY}",
        f"badge number {CANARY}",
    ):
        assert CANARY not in redact_text(line), line
        result = analyze_physical(line)
        for f in result.findings:
            assert CANARY not in f.evidence
            assert CANARY not in str(f.metadata)


def test_physical_redaction_keeps_policy_words():
    # Over-redaction guard: ordinary policy prose stays readable.
    assert "password policy" in redact_text("password policy enabled")
    assert "password required" in redact_text("password required true")


# ---------------------------------------------------------------------------
# benchmark_mapping: wrong types + huge strings bounded
# ---------------------------------------------------------------------------

def test_benchmark_mapping_wrong_types_and_huge():
    assert benchmark_for(None, None)  # type: ignore[arg-type]
    assert cwe_for(None, None, None) == ""  # type: ignore[arg-type]
    assert attack_for(5, [], {}) == ""  # type: ignore[arg-type]
    assert enrich(None, None, None)["benchmark"]  # type: ignore[arg-type]
    started = time.perf_counter()
    cwe_for("x", "lane", "z " * 500_000)
    assert time.perf_counter() - started < 0.2


# ---------------------------------------------------------------------------
# Perf: sigma timeframe window must be linear, not quadratic slicing
# ---------------------------------------------------------------------------

def test_sigma_timeframe_window_linear():
    rules, _ = load_sigma_rules(
        {"title": "agg", "detection": {
            "selection": {"f": "v"},
            "condition": "selection | count() by user > 5",
            "timeframe": "24h"}})
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = []
    for i in range(20_000):
        ev = ForensicEvent(kind="auth_failure", source="x")
        ev.ts = base + timedelta(seconds=i)
        ev.fields = {"f": "v", "user": "u"}
        events.append(ev)
    started = time.perf_counter()
    findings = evaluate_sigma_rules(events, rules)
    elapsed = time.perf_counter() - started
    assert findings and findings[0].metadata["match_count"] == 20_000
    assert elapsed < 0.8, f"timeframe eval took {elapsed:.2f}s"


def test_sigma_many_rules_many_events_perf():
    rules, _ = load_sigma_rules([
        {"title": f"t{i}", "detection": {"selection": {"f": f"v{i}"},
                                         "condition": "selection"}}
        for i in range(200)])
    events = []
    for _ in range(2000):
        ev = ForensicEvent(kind="auth_failure", source="x")
        ev.fields = {"f": "x", "user": "bob", "host": "h"}
        events.append(ev)
    started = time.perf_counter()
    assert evaluate_sigma_rules(events, rules) == []
    elapsed = time.perf_counter() - started
    assert elapsed < 1.5, f"200 rules x 2000 events took {elapsed:.2f}s"


def test_physical_many_lines_perf():
    text = "\n".join(
        f"cctv camera {i} default password admin" for i in range(20_000))
    started = time.perf_counter()
    result = analyze_physical(text)
    elapsed = time.perf_counter() - started
    assert result.findings
    assert elapsed < 6.5, f"20k physical lines took {elapsed:.2f}s"


def test_wireless_deauth_window_linear():
    import struct

    from app.wireless_pcap import analyze_pcap

    def deauth_frame():
        return (struct.pack("<HH", 0x00C0, 0) + b"\xff" * 6
                + b"\x00\x11\x22\x33\x44\x55" * 2
                + struct.pack("<HH", 0, 7))

    def pcap(n, step):
        frame = deauth_frame()
        out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)]
        for i in range(n):
            ts = i * step
            out.append(struct.pack("<IIII", int(ts), 0,
                                   len(frame), len(frame)) + frame)
        return b"".join(out)

    # Spread out: no flood, and the sliding window must not be quadratic.
    started = time.perf_counter()
    result = analyze_pcap(pcap(20_000, 10.0))
    elapsed = time.perf_counter() - started
    assert not any("deauth" in f.title.lower() and "flood" in f.title.lower()
                   for f in result.findings)
    assert elapsed < 2.0, f"20k deauth window took {elapsed:.2f}s"
    # Dense: flood still detected.
    result = analyze_pcap(pcap(40, 0.05))
    assert any("flood" in f.title.lower() for f in result.findings)
