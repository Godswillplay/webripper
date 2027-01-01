"""Detection engineering & SOC posture lane (coverage, rule quality, alert tuning).

Clean-room, offline analysis of operator-provided detection rules, alert/log
exports, log-source inventories, suppression lists, rule unit-test results and
SIEM/SOC pipeline configs:
- Detection coverage mapping: MITRE ATT&CK tactic/technique coverage, required
  technique gaps, unmapped rules, log-source blind spots, drop rates, retention
  and ingestion lag.
- Rule quality & hygiene: Sigma/YARA/SPL/KQL/JSON/YAML rule parsing, overly
  broad matches, missing/invalid condition references, disabled critical
  coverage, experimental rules alerting in prod, missing metadata or FP
  guidance, duplicate logic/IDs, nested-quantifier ReDoS-prone regexes,
  missing correlation time windows, failing rule tests, stale rules.
- Alert tuning, noise & SOC ops: high false-positive rates, alert storms,
  un-deduplicated bursts, unactioned backlogs, missing severity/routing,
  overbroad/expired/unowned suppressions, auto-close risk on high/critical
  alerts, missing heartbeat/VCS/CI validation.

Nothing here connects to a SIEM, SOAR, EDR or external API.  Rule text is
never executed or evaluated (no eval/exec/shell-outs).  Direct facts from
provided files are tier ``observed``; coverage-gap, duplicate-logic, FP-rate,
storm and dedup analyses are tier ``simulated``.  No finding produced from
provided data is ever ``VERIFIED``.  Absence checks require explicit
completeness signals (or sufficient inventory) and cap at ``POSSIBLE``.
Secret-looking values and email local parts are redacted before reaching
evidence or metadata.

Wave 28 adds offline corpus discovery + snapshot differential over
detection rule/sensor snapshots and alert aggregates
(``app.detection_diff``); aggregates are provided data, never
VERIFIED, discovery is corpus-seeded offline and nothing is
connected to, fetched or probed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from .ingest import parse_json_bounded, parse_yaml_bounded, read_file_bounded
from .models import Finding, ScanResult, Severity

# ---------------------------------------------------------------------------
# Constants & bounds
# ---------------------------------------------------------------------------

CATEGORY = "detection_soc"
LANE_ID = "detection_soc"

MAX_FILES = 200
MAX_FILE_BYTES = 4_000_000
MAX_WALK_DIRS = 5000
MAX_LINES = 100_000
MAX_LINE_CHARS = 8192
MAX_RULES = 5000
MAX_ALERTS = 50_000
MAX_LOG_SOURCES = 2000
MAX_SUPPRESSIONS = 2000
MAX_RULE_TESTS = 5000
MAX_FINDINGS = 1000
MAX_PER_CHECK = 100
EVIDENCE_CHARS = 480

CORE_ATTCK_TACTICS: Tuple[str, ...] = (
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
)

_TACTIC_ALIASES = {
    "initial-access": "initial_access",
    "initial_access": "initial_access",
    "ta0001": "initial_access",
    "execution": "execution",
    "ta0002": "execution",
    "persistence": "persistence",
    "ta0003": "persistence",
    "privilege-escalation": "privilege_escalation",
    "privilege_escalation": "privilege_escalation",
    "ta0004": "privilege_escalation",
    "defense-evasion": "defense_evasion",
    "defense_evasion": "defense_evasion",
    "ta0005": "defense_evasion",
    "credential-access": "credential_access",
    "credential_access": "credential_access",
    "ta0006": "credential_access",
    "discovery": "discovery",
    "ta0007": "discovery",
    "lateral-movement": "lateral_movement",
    "lateral_movement": "lateral_movement",
    "ta0008": "lateral_movement",
    "collection": "collection",
    "ta0009": "collection",
    "command-and-control": "command_and_control",
    "command_and_control": "command_and_control",
    "c2": "command_and_control",
    "ta0011": "command_and_control",
    "exfiltration": "exfiltration",
    "ta0010": "exfiltration",
    "impact": "impact",
    "ta0040": "impact",
}

_CONDITION_KEYWORDS = frozenset({
    "and", "or", "not", "of", "all", "them", "by", "in", "as", "on", "true",
    "false", "count", "min", "max", "sum", "avg", "near", "where",
})

_TECHNIQUE_RE = re.compile(r"\b(?:attack\.)?(t\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
_TACTIC_TAG_RE = re.compile(r"\battack\.([a-z0-9_-]+)\b", re.IGNORECASE)
_TIME_WINDOW_RE = re.compile(
    r"(?i)(?:\bspan\s*=\s*\d+[smhd]|\bago\s*\(\s*\d+[smhd]\s*\)|"
    r"\bearliest\s*=|\blatest\s*=|\btimeframe\s*[:=]|\bwindow\s*[:=]|"
    r"\bwithin\s+\d+\s*(?:s|sec|m|min|h|hr|d|day))")
_CORRELATION_QUERY_RE = re.compile(
    r"(?i)(?:\|\s*(?:stats|eventstats|streamstats|transaction|timechart)\b|"
    r"\bcount\s*\([^)]*\)\s*(?:by|>=|>|<=|<|==)|"
    r"\bsummarize\s+count\s*\()")
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_.*-]*\b")
_QUANT_IN_GROUP_RE = re.compile(r"\((?:\\.|[^()]){1,120}\)[+*?{]")

# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:password|passwd|pwd|passphrase|token|secret|"
    r"api[_-]?key|apikey|access[_-]?key|authorization|webhook[_-]?url|"
    r"private[_-]?key)[\"']?)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
_AWS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GH_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b")
_URL_USERINFO_RE = re.compile(r"(://[^:/@\s]+):([^@/\s]+)@")
_URL_SECRET_QS_RE = re.compile(
    r"(?i)([?&](?:token|api[_-]?key|secret|password|auth|sig|signature|key)=)"
    r"[^&\s\"']+")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b")


def _redact(text: Any, limit: int = EVIDENCE_CHARS) -> str:
    s = str(text or "")
    s = _JWT_RE.sub("[REDACTED_JWT]", s)
    s = _BEARER_RE.sub(r"\1 [REDACTED]", s)
    s = _AWS_RE.sub("[REDACTED_AWS_KEY]", s)
    s = _GH_RE.sub("[REDACTED_GH_TOKEN]", s)
    s = _URL_USERINFO_RE.sub(r"\1:[REDACTED]@", s)
    s = _URL_SECRET_QS_RE.sub(r"\1[REDACTED]", s)
    s = _SECRET_KV_RE.sub(r"\1\2[REDACTED]", s)
    s = _EMAIL_RE.sub(lambda m: f"[EMAIL_MASKED]@{m.group(2)}", s)
    if len(s) > limit:
        return s[: limit - 3] + "..."
    return s


# ---------------------------------------------------------------------------
# Check catalog (28 stable IDs)
# ---------------------------------------------------------------------------

# name -> (severity, title, description, remediation, tier, cwe, confidence)
_CATALOG: Dict[str, Tuple[Severity, str, str, str, str, str, str]] = {}


def _reg(name: str, sev: Severity, title: str, desc: str, remediation: str,
         *, tier: str = "observed", cwe: str = "CWE-778",
         confidence: str = "LIKELY") -> None:
    _CATALOG[name] = (sev, title, desc, remediation, tier, cwe, confidence)


# Group A — Detection Coverage Mapping (7)
_reg("attck_tactic_gap", Severity.HIGH,
     "MITRE ATT&CK tactic has no enabled detection coverage",
     "In the provided complete detection catalog, one or more core MITRE "
     "ATT&CK tactics have zero enabled rules mapped to them.",
     "Prioritize authoring or enabling detections for uncovered ATT&CK "
     "tactics aligned with your threat model and log-source availability.",
     tier="simulated", cwe="CWE-778", confidence="POSSIBLE")
_reg("attck_required_technique_uncovered", Severity.HIGH,
     "Required MITRE ATT&CK technique lacks enabled detection coverage",
     "A technique listed in required_techniques has no enabled rule mapped "
     "to it in the provided detection rule set.",
     "Author, enable, or validate a detection rule covering the required "
     "ATT&CK technique and verify its backing log source.",
     tier="simulated", cwe="CWE-778", confidence="POSSIBLE")
_reg("attck_unmapped_rules", Severity.LOW,
     "Enabled detection rule lacks MITRE ATT&CK mapping tags",
     "An enabled detection rule has no attack.tXXXX or attack.<tactic> tag, "
     "preventing accurate coverage measurement.",
     "Tag every production rule with relevant MITRE ATT&CK tactic and "
     "technique identifiers (e.g. attack.execution, attack.t1059.001).",
     tier="observed", cwe="CWE-778", confidence="LIKELY")
_reg("logsource_blind_spot", Severity.HIGH,
     "Detection rule depends on a disabled, missing, or stale log source",
     "An enabled rule references a logsource category/product/service that "
     "is disabled, not ingesting, or stale (>24h since last event) in the "
     "provided log-source inventory.",
     "Restore telemetry collection for the affected log source and alert on "
     "silent ingestion gaps before relying on dependent rules.",
     tier="simulated", cwe="CWE-778", confidence="LIKELY")
_reg("logsource_high_drop_rate", Severity.HIGH,
     "Telemetry pipeline or log source reports a high event drop rate",
     "Event drop rate is 5% or higher in the provided telemetry/log-source "
     "export, creating blind spots where attacker activity may be lost.",
     "Increase collector/indexer capacity, fix parsing errors, and configure "
     "alerting on sustained drop rates above 1%.",
     tier="observed", cwe="CWE-778", confidence="LIKELY")
_reg("logsource_short_retention", Severity.MEDIUM,
     "Log retention is below 90 days",
     "Provided log-source or SIEM retention is configured below 90 days, "
     "limiting retrospective hunting and incident investigation windows.",
     "Extend searchable or archived log retention to at least 90 days "
     "(365 days recommended for security-critical telemetry).",
     tier="observed", cwe="CWE-778", confidence="LIKELY")
_reg("logsource_ingest_lag", Severity.MEDIUM,
     "Telemetry ingestion lag degrades detection timeliness",
     "Log ingestion latency is 60 minutes or higher in the provided data, "
     "delaying real-time alerting and incident response.",
     "Investigate pipeline backpressure, queue sizing, and clock sync to "
     "keep critical telemetry ingestion latency under 5-15 minutes.",
     tier="observed", cwe="CWE-778", confidence="LIKELY")

# Group B — Rule Quality & Hygiene (11)
_reg("rule_overly_broad_match", Severity.HIGH,
     "Detection rule uses an overly broad or match-all pattern",
     "A rule relies on standalone wildcards, match-all queries (e.g. "
     "index=* | search *, where true), or literal 'true' conditions that "
     "generate excessive noise or bypass meaningful filtering.",
     "Constrain rules with specific event types, fields, process paths, "
     "command-line indicators, and scoped exclusions.",
     tier="observed", cwe="CWE-185", confidence="LIKELY")
_reg("rule_missing_condition", Severity.HIGH,
     "Detection rule lacks a condition or query logic",
     "A structured/Sigma rule defines detection selections without a "
     "condition expression or has an empty detection block.",
     "Add an explicit boolean condition expression linking all intended "
     "detection selections and filters.",
     tier="observed", cwe="CWE-20", confidence="LIKELY")
_reg("rule_invalid_condition_ref", Severity.HIGH,
     "Detection rule condition references an undefined selection",
     "A rule's condition references one or more selection/filter identifiers "
     "that are not defined in the rule's detection block.",
     "Correct the identifier name or define the missing selection/filter "
     "block and validate rules in CI before deployment.",
     tier="observed", cwe="CWE-20", confidence="LIKELY")
_reg("rule_disabled_critical_coverage", Severity.MEDIUM,
     "High/critical detection rule is disabled or deprecated",
     "A HIGH or CRITICAL severity detection rule is disabled, deprecated, or "
     "unsupported in the provided rule inventory.",
     "Replace deprecated rules with maintained equivalents or re-enable "
     "after tuning so high-risk coverage is not silently lost.",
     tier="observed", cwe="CWE-778", confidence="LIKELY")
_reg("rule_experimental_in_prod", Severity.LOW,
     "Experimental or test-status rule is alerting at high/critical severity",
     "A rule marked experimental or test is enabled with active alerting at "
     "HIGH or CRITICAL severity instead of staging/audit-only mode.",
     "Run experimental rules in detection-only/audit mode until validated "
     "against production telemetry and promoted to stable.",
     tier="observed", cwe="CWE-710", confidence="LIKELY")
_reg("rule_missing_metadata", Severity.LOW,
     "Detection rule lacks essential triage or ownership metadata",
     "An enabled rule is missing one or more core fields (id, description, "
     "author, level/severity, or logsource).",
     "Populate stable rule ID, description, author/owner, severity level, "
     "and logsource metadata to support lifecycle management and triage.",
     tier="observed", cwe="CWE-710", confidence="LIKELY")
_reg("rule_missing_fp_guidance", Severity.LOW,
     "High/critical rule lacks false-positive or playbook guidance",
     "An enabled HIGH or CRITICAL rule omits falsepositives notes and "
     "playbook/triage references.",
     "Document known benign causes, triage steps, and response playbook "
     "links directly in the rule definition.",
     tier="observed", cwe="CWE-710", confidence="POSSIBLE")
_reg("rule_duplicate_logic", Severity.MEDIUM,
     "Duplicate detection rules share identical logic or rule ID",
     "Two or more enabled rules share the same normalized detection logic, "
     "query text, or rule identifier, creating redundant alerts and drift.",
     "Consolidate duplicate rules into a single canonical rule ID and track "
     "variants explicitly via tags or rule versions.",
     tier="simulated", cwe="CWE-710", confidence="LIKELY")
_reg("rule_unbounded_regex", Severity.MEDIUM,
     "Detection rule contains nested-quantifier regex prone to backtracking",
     "A regex pattern inside a rule exhibits nested quantifiers (such as "
     "(a+)+ or (.*)*), risking catastrophic backtracking or skipped scans.",
     "Rewrite the regex to remove nested quantifiers, anchor prefixes, or "
     "replace with substring/token matching where feasible.",
     tier="observed", cwe="CWE-1333", confidence="LIKELY")
_reg("rule_missing_time_window", Severity.LOW,
     "Correlation or aggregation rule lacks a bounded time window",
     "A correlation, threshold, or aggregation rule omits an explicit time "
     "window (timeframe, bin span, or ago()), causing unstable alert volume.",
     "Specify an explicit bounded lookback/aggregation window matched to "
     "ingestion lag and attack dwell characteristics.",
     tier="observed", cwe="CWE-710", confidence="POSSIBLE")
_reg("rule_untested_or_failing", Severity.MEDIUM,
     "Detection rule failed unit test or triggered false-positive test hit",
     "Provided rule-test/simulation results indicate a rule failed to match "
     "a true-positive fixture or matched a benign false-positive fixture.",
     "Update rule logic and re-run automated positive/negative detection "
     "tests before promoting the rule.",
     tier="observed", cwe="CWE-754", confidence="LIKELY")

# Group C — Alert Tuning, Noise & SOC Operations (10)
_reg("alert_high_fp_rate", Severity.HIGH,
     "Detection rule exhibits a high false-positive rate",
     "Triaged alert dispositions show 50% or higher false positives (across "
     "at least 5 closed/triaged alerts, or explicit fp_rate >= 0.5), driving "
     "alert fatigue and missed true positives.",
     "Inspect recurring benign entities/parameters, narrow rule conditions, "
     "and add scoped, expiring exclusions with owner review.",
     tier="simulated", cwe="CWE-754", confidence="LIKELY")
_reg("alert_storm_noise", Severity.MEDIUM,
     "Rule or entity generated an alert storm / volume spike",
     "A single rule or entity produced 50+ alerts (or >=50% of >=20 total "
     "alerts) in the provided window, degrading SOC signal-to-noise ratio.",
     "Enable alert grouping/aggregation, tune threshold windows, and isolate "
     "misconfigured or noisy sources.",
     tier="simulated", cwe="CWE-770", confidence="LIKELY")
_reg("alert_no_dedup_burst", Severity.MEDIUM,
     "Repeated identical alerts indicate missing deduplication or throttling",
     "Five or more identical alerts (same rule and entity) fired within a "
     "5-minute window in the provided export.",
     "Configure entity-based deduplication, suppression cooldown windows, "
     "or alert aggregation on the SIEM/SOAR pipeline.",
     tier="simulated", cwe="CWE-770", confidence="LIKELY")
_reg("alert_unactioned_backlog", Severity.MEDIUM,
     "Significant backlog of open or overdue unacknowledged alerts",
     "A high share of provided alerts remain open/untriaged or HIGH/CRITICAL "
     "alerts have exceeded a 60-minute acknowledgement SLA.",
     "Triage stale backlog items, rebalance queue ownership, automate "
     "enrichment, and reduce low-value noise rules.",
     tier="observed", cwe="CWE-778", confidence="LIKELY")
_reg("alert_missing_severity_or_routing", Severity.LOW,
     "Rule or alert lacks severity classification or queue routing",
     "An enabled rule or open alert is missing severity level or target "
     "team/queue/playbook routing metadata.",
     "Assign deterministic severity levels and route alerts to owned queues "
     "with escalation rules and playbook links.",
     tier="observed", cwe="CWE-710", confidence="POSSIBLE")
_reg("suppression_overbroad", Severity.HIGH,
     "Alert suppression or allowlist entry is overly broad",
     "A suppression/exclusion rule uses wildcard/global scope (e.g. rule_id "
     "'*', host '*', user '*', 0.0.0.0/0, or empty match filter) capable of "
     "silencing real attacker activity.",
     "Restrict exclusions to exact rule IDs, specific entities/hashes/paths, "
     "and require peer review with expiration dates.",
     tier="observed", cwe="CWE-276", confidence="LIKELY")
_reg("suppression_expired_or_unowned", Severity.MEDIUM,
     "Alert suppression is expired, unowned, or missing justification/expiry",
     "A suppression/tuning exception is past expires_at or lacks an owner, "
     "expiration date, or documented business reason.",
     "Remove expired exceptions, assign accountable owners, document ticket "
     "justifications, and enforce automated expiry reviews.",
     tier="observed", cwe="CWE-710", confidence="LIKELY")
_reg("alert_auto_close_risk", Severity.HIGH,
     "High/critical alerts configured to auto-close without analyst review",
     "A rule or SOC workflow automatically closes HIGH or CRITICAL alerts "
     "without triage or documented approval.",
     "Disable automatic closure on HIGH/CRITICAL detections; require analyst "
     "or validated SOAR containment confirmation before closing.",
     tier="observed", cwe="CWE-754", confidence="LIKELY")
_reg("pipeline_missing_heartbeat", Severity.MEDIUM,
     "SOC pipeline lacks telemetry heartbeat, VCS, or CI rule validation",
     "A complete SOC/SIEM configuration disables heartbeat/dead-man alerts, "
     "rule version control, or CI validation checks.",
     "Enable dead-man telemetry heartbeat monitoring, manage detection rules "
     "in version control, and gate merges with syntax/test CI checks.",
     tier="observed", cwe="CWE-778", confidence="POSSIBLE")
_reg("rule_stale_unreviewed", Severity.LOW,
     "Enabled detection rule has not been updated or reviewed in over 365 days",
     "An enabled rule's creation/modification/review date is more than 365 "
     "days old relative to the reference date, risking detection drift.",
     "Schedule annual detection reviews to verify log schemas, ATT&CK "
     "mappings, false-positive rates, and unit-test coverage.",
     tier="observed", cwe="CWE-710", confidence="POSSIBLE")

CHECK_IDS: Tuple[str, ...] = tuple(f"{CATEGORY}.{name}" for name in _CATALOG)


def _make_finding(
    name: str,
    evidence: str,
    *,
    source: str = "",
    detail: str = "",
    severity: Optional[Severity] = None,
    confidence: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Finding:
    sev, title, desc, rem, tier, cwe, default_conf = _CATALOG[name]
    cid = f"{CATEGORY}.{name}"
    conf = str(confidence or default_conf).upper()
    if conf == "VERIFIED":
        conf = "LIKELY"
    meta: Dict[str, Any] = {
        "check_id": cid,
        "kind": cid,
        "lane": LANE_ID,
        "tier": tier,
        "cwe": cwe,
    }
    if extra:
        for k, v in extra.items():
            if isinstance(v, str):
                meta[k] = _redact(v, limit=240)
            elif isinstance(v, (list, tuple)):
                meta[k] = [
                    _redact(x, limit=160) if isinstance(x, str) else x
                    for x in v[:20]
                ]
            else:
                meta[k] = v
    full_desc = desc if not detail else f"{desc} {_redact(detail, 320)}"
    return Finding(
        severity=severity or sev,
        category=CATEGORY,
        title=title,
        description=full_desc,
        evidence=_redact(evidence),
        file_path=_redact(source, limit=260),
        remediation=rem,
        confidence=conf,
        metadata=meta,
        tier=tier,
    )


# ---------------------------------------------------------------------------
# Analysis result dataclass
# ---------------------------------------------------------------------------

@dataclass
class DetectionSocAnalysis:
    findings: List[Finding] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    coverage: Dict[str, Any] = field(default_factory=dict)
    rule_quality: Dict[str, Any] = field(default_factory=dict)
    alert_tuning: Dict[str, Any] = field(default_factory=dict)
    log_sources: Dict[str, Any] = field(default_factory=dict)
    suppressions: Dict[str, Any] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    truncated: bool = False
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "sources": list(self.sources),
            "errors": list(self.errors),
            "coverage": dict(self.coverage),
            "rule_quality": dict(self.rule_quality),
            "alert_tuning": dict(self.alert_tuning),
            "log_sources": dict(self.log_sources),
            "suppressions": dict(self.suppressions),
            "summary": dict(self.summary),
            "truncated": self.truncated,
            "discovery": dict(self.discovery),
            "differential": dict(self.differential),
        }

    def to_scan_result(self) -> ScanResult:
        return ScanResult(
            scanner_name=LANE_ID,
            description=(
                "Detection engineering & SOC posture: ATT&CK coverage "
                "mapping, rule quality, and alert tuning over provided "
                "rules/logs (offline)"
            ),
            findings=list(self.findings),
            metadata={
                "sources": list(self.sources),
                "errors": list(self.errors),
                "coverage": dict(self.coverage),
                "rule_quality": dict(self.rule_quality),
                "alert_tuning": dict(self.alert_tuning),
                "log_sources": dict(self.log_sources),
                "suppressions": dict(self.suppressions),
                "summary": dict(self.summary),
                "truncated": self.truncated,
                "discovery": dict(self.discovery),
                "differential": dict(self.differential),
            },
        )


# ---------------------------------------------------------------------------
# Helpers: parsing & normalization
# ---------------------------------------------------------------------------

def _as_bool(value: Any, default: Optional[bool] = None) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "yes", "1", "enabled", "on", "active"):
            return True
        if low in ("false", "no", "0", "disabled", "off", "inactive"):
            return False
    return default


def _as_float(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if num != num:  # NaN
        return None
    return num


def _parse_date(value: Any) -> Optional[date]:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    s = str(value or "").strip()
    if not s:
        return None
    m = re.match(r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})", s)
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def _parse_ts(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    s = str(value or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _normalize_severity(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if s in ("critical", "crit", "sev1", "p1"):
        return "critical"
    if s in ("high", "sev2", "p2"):
        return "high"
    if s in ("medium", "med", "moderate", "sev3", "p3"):
        return "medium"
    if s in ("low", "sev4", "p4"):
        return "low"
    if s in ("informational", "info", "sev5", "p5"):
        return "informational"
    return ""


def _has_nested_quantifier(pattern: str) -> bool:
    """Detect common catastrophic-backtracking regex constructs safely.

    Linear scan over parenthesized groups without invoking ``re.compile`` on
    untrusted user patterns.  Simple alternations like ``(foo|bar)+`` are not
    flagged unless a quantifier also occurs inside the group.
    """
    if not pattern or len(pattern) > 2000:
        return False
    # Strip escaped characters so \( and \+ do not trigger false positives.
    cleaned = re.sub(r"\\.", "x", pattern)
    # Remove character classes [...] so quantifiers inside [] are ignored.
    cleaned = re.sub(r"\[[^\]]*\]", "c", cleaned)
    # Direct nested group quantifier: e.g. (a+)+, (.*)*, (\w+){2,}
    for m in _QUANT_IN_GROUP_RE.finditer(cleaned):
        inner = m.group(0)[1 : m.group(0).rfind(")")]
        if re.search(r"[+*}]", inner):
            # Ignore literal bounded repetition like {2} without +/* inside
            if re.search(r"[+*]|\{\d*,\d*\}", inner):
                return True
    # Adjacent unbounded .*.* or overlapping wildcard groups
    if re.search(r"(?:\.\*){3,}", cleaned):
        return True
    return False


def _extract_condition_refs(condition: str) -> List[str]:
    """Extract selection/filter identifiers from a Sigma-like condition."""
    if not condition:
        return []
    # Strip pipe aggregation tail (Sigma correlation / count() by ...).
    head = condition.split("|", 1)[0]
    refs: List[str] = []
    for tok in _IDENT_RE.findall(head):
        low = tok.lower()
        if low in _CONDITION_KEYWORDS:
            continue
        if tok.isdigit() or re.fullmatch(r"\d+[smhd]", low):
            continue
        if tok.endswith("*"):
            continue
        refs.append(tok)
    return refs


def _flatten_strings(obj: Any, _depth: int = 0) -> List[str]:
    if _depth > 12:
        return []
    out: List[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_flatten_strings(v, _depth + 1))
    elif isinstance(obj, (list, tuple)):
        for item in obj[:200]:
            out.extend(_flatten_strings(item, _depth + 1))
    return out


def _collect_regex_values(detection: Any) -> List[str]:
    """Collect explicit regex patterns (|re modifier or regex keys)."""
    patterns: List[str] = []

    def _walk(node: Any, key_name: str = "", depth: int = 0) -> None:
        if depth > 10:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                ks = str(k)
                if "|re" in ks.lower() or ks.lower() in ("regex", "pattern_re", "regexp"):
                    if isinstance(v, str):
                        patterns.append(v)
                    elif isinstance(v, list):
                        patterns.extend(str(x) for x in v if isinstance(x, str))
                else:
                    _walk(v, ks, depth + 1)
        elif isinstance(node, list):
            for item in node[:200]:
                _walk(item, key_name, depth + 1)

    _walk(detection)
    return patterns


def _is_standalone_wildcard_value(val: str) -> bool:
    s = val.strip()
    if s in ("*", "**", ".*", ".+", "%", "^.*$", "^.+$"):
        return True
    if re.fullmatch(r"\*+", s):
        return True
    return False


def _is_broad_query(query: str) -> bool:
    q = " ".join(str(query or "").strip().lower().split())
    if not q:
        return False
    if q in ("*", "true", "1=1", "select *", "search *"):
        return True
    if re.fullmatch(r"index\s*=\s*\*(?:\s*\|\s*search\s*\*)?(?:\s*\|\s*where\s+true)?", q):
        return True
    if re.search(r"\|\s*where\s+(?:true|1\s*=\s*1)\b", q):
        return True
    if re.search(r"\bsearch\s+\*(?:\s*$|\s*\|)", q):
        return True
    return False


def _is_broad_detection(rule: Dict[str, Any]) -> Tuple[bool, str]:
    query = str(
        rule.get("query") or rule.get("spl") or rule.get("kql")
        or rule.get("sql") or ""
    ).strip()
    if _is_broad_query(query):
        return True, query

    det = rule.get("detection")
    if isinstance(det, dict):
        cond = str(det.get("condition") or "").strip().lower()
        if cond in ("true", "1=1", "*"):
            return True, f"condition: {cond}"
        # Check selection entries whose value is solely a wildcard.
        sel_keys = [k for k in det if str(k).lower() not in ("condition", "timeframe")]
        for sk in sel_keys:
            sv = det[sk]
            if isinstance(sv, str) and _is_standalone_wildcard_value(sv):
                return True, f"{sk}={sv}"
            if isinstance(sv, dict) and sv:
                vals = _flatten_strings(sv)
                if vals and all(_is_standalone_wildcard_value(v) for v in vals):
                    return True, f"{sk}: wildcard-only"
    elif isinstance(rule.get("condition"), str):
        cond = rule["condition"].strip().lower()
        if cond in ("true", "1=1", "*"):
            return True, f"condition: {cond}"
    return False, ""


def _normalized_rule_signature(rule: Dict[str, Any]) -> str:
    query = str(
        rule.get("query") or rule.get("spl") or rule.get("kql")
        or rule.get("sql") or ""
    ).strip()
    if query:
        payload = "q:" + " ".join(query.lower().split())
    elif isinstance(rule.get("detection"), dict):
        try:
            payload = "d:" + json.dumps(
                rule["detection"], sort_keys=True, separators=(",", ":")
            ).lower()
        except (TypeError, ValueError):
            return ""
    else:
        return ""
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _parse_yara_rules(text: str) -> List[Dict[str, Any]]:
    """Lightweight, safe static parser for YARA rule blocks."""
    rules: List[Dict[str, Any]] = []
    # Match `rule Name { ... }` blocks with bounded size.
    pattern = re.compile(
        r"(?ms)^\s*(?:private\s+|global\s+)?rule\s+([A-Za-z_][A-Za-z0-9_]{0,120})"
        r"[^{]{0,200}\{(.{0,20000}?)\n\}"
    )
    for m in pattern.finditer(text):
        name, body = m.group(1), m.group(2)
        author = ""
        desc = ""
        cond = ""
        regexes: List[str] = []
        am = re.search(r'(?i)\bauthor\s*=\s*"([^"]{0,200})"', body)
        if am:
            author = am.group(1)
        dm = re.search(r'(?i)\bdescription\s*=\s*"([^"]{0,400})"', body)
        if dm:
            desc = dm.group(1)
        cm = re.search(r"(?is)\bcondition\s*:\s*(.{1,2000})", body)
        if cm:
            cond = cm.group(1).strip()
        for rm in re.finditer(r"^\s*\$[A-Za-z0-9_]+\s*=\s*/([^/\n]{1,500})/", body, re.MULTILINE):
            regexes.append(rm.group(1))
        rules.append({
            "id": name,
            "title": name,
            "format": "yara",
            "status": "stable",
            "level": "medium",
            "enabled": True,
            "author": author,
            "description": desc,
            "condition": cond,
            "regexes": regexes,
            "logsource": {"category": "file_scan"},
        })
        if len(rules) >= MAX_RULES:
            break
    return rules


def _is_sigma_rule(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    return "title" in obj and ("detection" in obj or "query" in obj or "spl" in obj or "kql" in obj)


def _is_alert_obj(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    return any(k in obj for k in ("rule_id", "alert_id", "disposition", "verdict")) and "detection" not in obj


def _parse_input(
    data: Union[str, bytes, Dict[str, Any], List[Any]],
    source: str,
) -> Tuple[Dict[str, Any], List[str], bool]:
    """Normalize any supported input into a single structured dict."""
    errors: List[str] = []
    truncated = False
    empty: Dict[str, Any] = {
        "rules": [], "alerts": [], "log_sources": [],
        "suppressions": [], "rule_tests": [], "soc_config": {},
        "required_techniques": [], "complete": None, "reference_date": None,
    }

    if isinstance(data, dict):
        return _ingest_dict(data, empty), errors, truncated
    if isinstance(data, list):
        return _ingest_list(data, empty), errors, truncated

    if isinstance(data, bytes):
        if len(data) > MAX_FILE_BYTES:
            return empty, [f"{source}: exceeds cap {MAX_FILE_BYTES}"], True
        text = data.decode("utf-8", errors="replace")
    elif isinstance(data, str):
        if len(data.encode("utf-8", errors="ignore")) > MAX_FILE_BYTES:
            text = data[:MAX_FILE_BYTES]
            truncated = True
        else:
            text = data
    else:
        return empty, [f"{source}: unsupported input type {type(data).__name__}"], False

    stripped = text.strip()
    if not stripped:
        return empty, errors, truncated

    low_src = source.lower()

    # 1. Explicit JSON or starts with { / [
    if low_src.endswith(".json") or stripped[0] in ("{", "["):
        res = parse_json_bounded(stripped)
        if res.errors:
            # Try JSONL only when not clearly a broken single JSON object
            lines = [ln for ln in stripped.splitlines() if ln.strip()]
            if len(lines) > 1 or low_src.endswith((".jsonl", ".ndjson")):
                return _parse_jsonl(lines, empty, source)
            return empty, [f"{source}: {e}" for e in res.errors], res.truncated
        if isinstance(res.value, dict):
            return _ingest_dict(res.value, empty), errors, truncated or res.truncated
        if isinstance(res.value, list):
            return _ingest_list(res.value, empty), errors, truncated or res.truncated
        return empty, [f"{source}: unexpected JSON root"], res.truncated

    # 2. JSONL / NDJSON
    if low_src.endswith((".jsonl", ".ndjson")):
        return _parse_jsonl(stripped.splitlines(), empty, source)

    # 3. YARA rule declarations
    if low_src.endswith((".yar", ".yara")) or re.search(
        r"(?m)^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*\s*(?::|\{)",
        stripped,
    ):
        yrules = _parse_yara_rules(stripped)
        if yrules:
            empty["rules"].extend(yrules)
            return empty, errors, truncated

    # 4. YAML (single or multi-document Sigma rules)
    if low_src.endswith((".yml", ".yaml")) or (
        re.search(r"(?m)^(?:title|rules|log_sources|alerts|suppressions|soc_config)\s*:", stripped)
        and "index=" not in stripped.splitlines()[0].lower()
    ):
        docs = re.split(r"(?m)^---\s*$", stripped)
        parsed_any = False
        for doc in docs[:MAX_RULES]:
            doc = doc.strip()
            if not doc:
                continue
            res = parse_yaml_bounded(doc)
            if res.errors:
                errors.extend(f"{source}: {e}" for e in res.errors)
                truncated = truncated or res.truncated
                continue
            if isinstance(res.value, dict):
                parsed_any = True
                empty = _ingest_dict(res.value, empty)
            elif isinstance(res.value, list):
                parsed_any = True
                empty = _ingest_list(res.value, empty)
        if parsed_any:
            return empty, errors, truncated
        if errors:
            return empty, errors, truncated

    # 5. SPL / KQL / generic text query lines
    for line in stripped.splitlines()[:MAX_LINES]:
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        empty["rules"].append({
            "id": "",
            "title": line[:80],
            "query": line[:MAX_LINE_CHARS],
            "status": "stable",
            "level": "medium",
            "enabled": True,
            "format": "query",
        })
        if len(empty["rules"]) >= MAX_RULES:
            truncated = True
            break
    return empty, errors, truncated


def _parse_jsonl(
    lines: Sequence[str],
    bucket: Dict[str, Any],
    source: str,
) -> Tuple[Dict[str, Any], List[str], bool]:
    errors: List[str] = []
    truncated = False
    for idx, line in enumerate(lines, start=1):
        if idx > MAX_ALERTS:
            truncated = True
            break
        ln = line.strip()
        if not ln:
            continue
        res = parse_json_bounded(ln)
        if res.errors or not isinstance(res.value, dict):
            errors.append(f"{source}:{idx}: invalid JSONL record")
            continue
        obj = res.value
        if _is_sigma_rule(obj):
            bucket["rules"].append(obj)
        elif _is_alert_obj(obj):
            bucket["alerts"].append(obj)
        elif any(k in obj for k in ("logsource", "ingesting", "drop_rate")):
            bucket["log_sources"].append(obj)
        else:
            bucket["alerts"].append(obj)
    return bucket, errors, truncated


def _ingest_dict(d: Dict[str, Any], bucket: Dict[str, Any]) -> Dict[str, Any]:
    if _is_sigma_rule(d) and not any(k in d for k in ("rules", "alerts", "log_sources")):
        bucket["rules"].append(d)
        return bucket
    for key in ("rules", "detections", "sigma_rules"):
        val = d.get(key)
        if isinstance(val, list):
            bucket["rules"].extend(x for x in val[:MAX_RULES] if isinstance(x, dict))
    for key in ("alerts", "alert_events", "incidents"):
        val = d.get(key)
        if isinstance(val, list):
            bucket["alerts"].extend(x for x in val[:MAX_ALERTS] if isinstance(x, dict))
    for key in ("log_sources", "logsources", "telemetry"):
        val = d.get(key)
        if isinstance(val, list):
            bucket["log_sources"].extend(x for x in val[:MAX_LOG_SOURCES] if isinstance(x, dict))
    for key in ("suppressions", "allowlists", "exclusions", "tuning_rules"):
        val = d.get(key)
        if isinstance(val, list):
            bucket["suppressions"].extend(x for x in val[:MAX_SUPPRESSIONS] if isinstance(x, dict))
    for key in ("rule_tests", "simulations", "tests"):
        val = d.get(key)
        if isinstance(val, list):
            bucket["rule_tests"].extend(x for x in val[:MAX_RULE_TESTS] if isinstance(x, dict))
    for key in ("soc_config", "siem_config", "pipeline"):
        val = d.get(key)
        if isinstance(val, dict):
            bucket["soc_config"].update(val)
    req = d.get("required_techniques") or d.get("coverage_target") or d.get("attck_target")
    if isinstance(req, list):
        bucket["required_techniques"].extend(str(x).upper() for x in req if x)
    elif isinstance(req, dict):
        ts = req.get("techniques")
        if isinstance(ts, list):
            bucket["required_techniques"].extend(str(x).upper() for x in ts if x)
    if "complete" in d:
        bucket["complete"] = _as_bool(d.get("complete"))
    if d.get("reference_date"):
        bucket["reference_date"] = d.get("reference_date")
    return bucket


def _ingest_list(items: List[Any], bucket: Dict[str, Any]) -> Dict[str, Any]:
    for item in items[:MAX_ALERTS]:
        if not isinstance(item, dict):
            continue
        if _is_sigma_rule(item):
            bucket["rules"].append(item)
        elif _is_alert_obj(item):
            bucket["alerts"].append(item)
    return bucket


# ---------------------------------------------------------------------------
# Core analyzer
# ---------------------------------------------------------------------------

def _rule_enabled(rule: Dict[str, Any]) -> bool:
    if "enabled" in rule:
        val = _as_bool(rule.get("enabled"))
        if val is not None:
            return val
    status = str(rule.get("status") or "").strip().lower()
    if status in ("deprecated", "unsupported", "disabled"):
        return False
    return True


def _extract_tactics_and_techniques(rule: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
    tactics: Set[str] = set()
    techniques: Set[str] = set()
    tags: List[str] = []
    raw_tags = rule.get("tags")
    if isinstance(raw_tags, list):
        tags.extend(str(t) for t in raw_tags)
    elif isinstance(raw_tags, str):
        tags.extend(raw_tags.split(","))
    mitre = rule.get("mitre_attack") or rule.get("attck") or rule.get("techniques")
    if isinstance(mitre, list):
        tags.extend(str(t) for t in mitre)
    elif isinstance(mitre, str):
        tags.append(mitre)
    raw_tactics = rule.get("tactics")
    if isinstance(raw_tactics, list):
        for tac in raw_tactics:
            norm = _TACTIC_ALIASES.get(str(tac).strip().lower())
            if norm:
                tactics.add(norm)
    for t in tags:
        for m in _TECHNIQUE_RE.finditer(t):
            techniques.add(m.group(1).upper())
        for m in _TACTIC_TAG_RE.finditer(t):
            tok = m.group(1).lower()
            if tok in _TACTIC_ALIASES:
                tactics.add(_TACTIC_ALIASES[tok])
    return tactics, techniques


def _analyze_detection_soc_inner(
    data: Union[str, bytes, Dict[str, Any], List[Any]],
    *,
    source: str = "<memory>",
    reference_date: Optional[date] = None,
) -> DetectionSocAnalysis:
    """Analyze provided detection rules, alerts, telemetry & SOC config."""
    parsed, errors, truncated = _parse_input(data, source)
    rules: List[Dict[str, Any]] = parsed["rules"][:MAX_RULES]
    alerts: List[Dict[str, Any]] = parsed["alerts"][:MAX_ALERTS]
    log_sources: List[Dict[str, Any]] = parsed["log_sources"][:MAX_LOG_SOURCES]
    suppressions: List[Dict[str, Any]] = parsed["suppressions"][:MAX_SUPPRESSIONS]
    rule_tests: List[Dict[str, Any]] = parsed["rule_tests"][:MAX_RULE_TESTS]
    soc_cfg: Dict[str, Any] = parsed["soc_config"]
    required_techs: List[str] = sorted({
        t.replace("ATTACK.", "").upper() for t in parsed["required_techniques"]
    })

    ref_date = reference_date or _parse_date(parsed.get("reference_date")) or datetime.now(timezone.utc).date()
    catalog_complete = bool(
        parsed.get("complete") is True
        or soc_cfg.get("complete") is True
        or len(rules) >= 5
    )

    findings: List[Finding] = []
    per_check: Counter = Counter()

    def emit(name: str, evidence: str, **kwargs: Any) -> None:
        if len(findings) >= MAX_FINDINGS or per_check[name] >= MAX_PER_CHECK:
            return
        per_check[name] += 1
        findings.append(_make_finding(name, evidence, source=source, **kwargs))

    # --- Index log sources ---
    healthy_ls = 0
    degraded_ls = 0
    ls_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
    ls_by_cat: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    cfg_retention = _as_float(soc_cfg.get("retention_days"))
    if cfg_retention is not None and cfg_retention < 90:
        emit(
            "logsource_short_retention",
            f"soc_config.retention_days={int(cfg_retention)} (< 90)",
            extra={"retention_days": cfg_retention},
        )
    cfg_lag = _as_float(soc_cfg.get("ingest_lag_minutes"))
    if cfg_lag is not None and cfg_lag >= 60:
        emit(
            "logsource_ingest_lag",
            f"soc_config.ingest_lag_minutes={cfg_lag:.1f} (>= 60)",
            extra={"ingest_lag_minutes": cfg_lag},
        )
    cfg_dropped = _as_float(soc_cfg.get("dropped_events"))
    cfg_total = _as_float(soc_cfg.get("total_events"))
    if cfg_dropped is not None and cfg_total and cfg_total > 0:
        rate = cfg_dropped / cfg_total
        if rate >= 0.05:
            emit(
                "logsource_high_drop_rate",
                f"soc_config drop_rate={rate:.1%} ({int(cfg_dropped)}/{int(cfg_total)})",
                extra={"drop_rate": round(rate, 4)},
            )

    for ls in log_sources:
        name = str(ls.get("name") or ls.get("source") or "log_source")
        cat = str(ls.get("category") or "").strip().lower()
        prod = str(ls.get("product") or ls.get("service") or "").strip().lower()
        enabled = _as_bool(ls.get("enabled"), default=True)
        ingesting = _as_bool(ls.get("ingesting"), default=enabled)
        age_h = _as_float(ls.get("last_event_age_hours"))
        drop_rate = _as_float(ls.get("drop_rate"))
        retention = _as_float(ls.get("retention_days"))
        lag = _as_float(ls.get("ingest_lag_minutes"))

        is_down = (enabled is False) or (ingesting is False) or (age_h is not None and age_h > 24)
        if is_down:
            degraded_ls += 1
        else:
            healthy_ls += 1

        if drop_rate is not None and drop_rate >= 0.05:
            emit(
                "logsource_high_drop_rate",
                f"log_source={name} drop_rate={drop_rate:.1%}",
                extra={"log_source": name, "drop_rate": round(drop_rate, 4)},
            )
        if retention is not None and retention < 90:
            emit(
                "logsource_short_retention",
                f"log_source={name} retention_days={int(retention)} (< 90)",
                extra={"log_source": name, "retention_days": retention},
            )
        if lag is not None and lag >= 60:
            emit(
                "logsource_ingest_lag",
                f"log_source={name} ingest_lag_minutes={lag:.1f} (>= 60)",
                extra={"log_source": name, "ingest_lag_minutes": lag},
            )

        if cat or prod:
            ls_by_key[(cat, prod)] = ls
        if cat:
            ls_by_cat[cat].append(ls)

    # --- Analyze rules ---
    mapped_tactics: Set[str] = set()
    mapped_techniques: Set[str] = set()
    enabled_count = 0
    disabled_count = 0
    experimental_count = 0
    unmapped_count = 0
    blind_spots = 0
    seen_sigs: Dict[str, str] = {}
    seen_ids: Dict[str, int] = {}
    duplicate_groups = 0
    rules_by_id: Dict[str, Dict[str, Any]] = {}

    for idx, rule in enumerate(rules):
        rid = str(rule.get("id") or "").strip()
        title = str(rule.get("title") or rid or f"rule-{idx}").strip()
        status = str(rule.get("status") or "").strip().lower()
        level = _normalize_severity(rule.get("level") or rule.get("severity"))
        enabled = _rule_enabled(rule)
        alerting = _as_bool(rule.get("alerting"), default=enabled)
        is_info_draft = (level == "informational" and not enabled)
        label = f"{rid or title}"

        if rid:
            rules_by_id[rid] = rule
            if enabled:
                if rid in seen_ids:
                    duplicate_groups += 1
                    emit(
                        "rule_duplicate_logic",
                        f"duplicate rule_id={rid} ({title})",
                        extra={"rule_id": rid},
                    )
                else:
                    seen_ids[rid] = idx

        if enabled:
            enabled_count += 1
        else:
            disabled_count += 1

        if status in ("experimental", "test"):
            experimental_count += 1

        tactics, techs = _extract_tactics_and_techniques(rule)
        if enabled:
            mapped_tactics.update(tactics)
            mapped_techniques.update(techs)

        # Disabled critical/high rule
        if not enabled and level in ("high", "critical") and not is_info_draft:
            emit(
                "rule_disabled_critical_coverage",
                f"rule={label} status={status or 'disabled'} level={level}",
                extra={"rule_id": rid, "level": level, "status": status},
            )

        # Auto-close risk on high/critical
        if _as_bool(rule.get("auto_close")) is True and level in ("high", "critical"):
            emit(
                "alert_auto_close_risk",
                f"rule={label} level={level} auto_close=true",
                extra={"rule_id": rid, "level": level},
            )

        if not enabled:
            continue

        # ATT&CK unmapped
        if not tactics and not techs and rule.get("format") != "query":
            unmapped_count += 1
            emit(
                "attck_unmapped_rules",
                f"rule={label} has no MITRE ATT&CK tags",
                extra={"rule_id": rid},
            )

        # Logsource blind spot check (only when operator provided log_sources)
        ls_ref = rule.get("logsource")
        if log_sources and isinstance(ls_ref, dict):
            rcat = str(ls_ref.get("category") or "").strip().lower()
            rprod = str(ls_ref.get("product") or ls_ref.get("service") or "").strip().lower()
            matched_ls = ls_by_key.get((rcat, rprod))
            if matched_ls is not None:
                en = _as_bool(matched_ls.get("enabled"), default=True)
                ing = _as_bool(matched_ls.get("ingesting"), default=en)
                age_h = _as_float(matched_ls.get("last_event_age_hours"))
                if (en is False) or (ing is False) or (age_h is not None and age_h > 24):
                    blind_spots += 1
                    emit(
                        "logsource_blind_spot",
                        f"rule={label} depends on offline/stale logsource "
                        f"{rcat}/{rprod} ({matched_ls.get('name', '')})",
                        extra={"rule_id": rid, "category": rcat, "product": rprod},
                    )
            elif rcat or rprod:
                blind_spots += 1
                emit(
                    "logsource_blind_spot",
                    f"rule={label} depends on missing logsource {rcat}/{rprod}",
                    extra={"rule_id": rid, "category": rcat, "product": rprod},
                )

        # Overly broad match
        is_broad, broad_ev = _is_broad_detection(rule)
        if is_broad:
            emit(
                "rule_overly_broad_match",
                f"rule={label}: {broad_ev}",
                extra={"rule_id": rid},
            )

        # Missing condition / invalid condition ref (for structured detection blocks)
        det = rule.get("detection")
        query_text = str(
            rule.get("query") or rule.get("spl") or rule.get("kql")
            or rule.get("sql") or ""
        ).strip()
        if isinstance(det, dict):
            cond = str(det.get("condition") or "").strip()
            defined_keys = {
                str(k) for k in det
                if str(k).lower() not in ("condition", "timeframe")
            }
            if not defined_keys or not cond:
                emit(
                    "rule_missing_condition",
                    f"rule={label} detection missing condition or selections",
                    extra={"rule_id": rid},
                )
            else:
                refs = _extract_condition_refs(cond)
                missing_refs = [r for r in refs if r not in defined_keys]
                if missing_refs:
                    emit(
                        "rule_invalid_condition_ref",
                        f"rule={label} condition references undefined: "
                        f"{', '.join(missing_refs)}",
                        extra={"rule_id": rid, "missing_refs": missing_refs},
                    )
        elif not query_text and not str(rule.get("condition") or "").strip():
            emit(
                "rule_missing_condition",
                f"rule={label} has neither detection block nor query",
                extra={"rule_id": rid},
            )

        # Experimental rule alerting in prod
        if status in ("experimental", "test") and alerting and level in ("high", "critical"):
            emit(
                "rule_experimental_in_prod",
                f"rule={label} status={status} level={level} alerting=true",
                extra={"rule_id": rid, "status": status, "level": level},
            )

        # Missing metadata (only on structured rules)
        if rule.get("format") != "query":
            missing_meta: List[str] = []
            if not rid:
                missing_meta.append("id")
            if not str(rule.get("description") or "").strip():
                missing_meta.append("description")
            if not str(rule.get("author") or "").strip():
                missing_meta.append("author")
            if not level:
                missing_meta.append("level")
            if not rule.get("logsource"):
                missing_meta.append("logsource")
            if missing_meta:
                emit(
                    "rule_missing_metadata",
                    f"rule={label} missing metadata: {', '.join(missing_meta)}",
                    extra={"rule_id": rid, "missing": missing_meta},
                )

            # Missing severity or routing
            has_routing = bool(
                rule.get("routing") or rule.get("queue")
                or rule.get("owner") or rule.get("playbook")
            )
            if not level or (not has_routing and level in ("high", "critical")):
                emit(
                    "alert_missing_severity_or_routing",
                    f"rule={label} missing {'severity' if not level else 'routing/playbook'}",
                    extra={"rule_id": rid},
                )

            # Missing falsepositives / playbook guidance on HIGH/CRITICAL
            fps = rule.get("falsepositives")
            has_fp = bool(fps) and (
                (isinstance(fps, list) and any(str(x).strip() for x in fps))
                or (isinstance(fps, str) and fps.strip())
            )
            if level in ("high", "critical") and not has_fp and not rule.get("playbook"):
                emit(
                    "rule_missing_fp_guidance",
                    f"rule={label} ({level}) lacks falsepositives/playbook guidance",
                    extra={"rule_id": rid, "level": level},
                )

        # Duplicate logic
        sig = _normalized_rule_signature(rule)
        if sig:
            if sig in seen_sigs:
                duplicate_groups += 1
                emit(
                    "rule_duplicate_logic",
                    f"rule={label} duplicates logic of {seen_sigs[sig]}",
                    extra={"rule_id": rid, "duplicate_of": seen_sigs[sig]},
                )
            else:
                seen_sigs[sig] = label

        # Unbounded / nested-quantifier regex
        regexes: List[str] = list(rule.get("regexes") or [])
        if isinstance(det, dict):
            regexes.extend(_collect_regex_values(det))
        for pat in regexes:
            if _has_nested_quantifier(pat):
                emit(
                    "rule_unbounded_regex",
                    f"rule={label} nested-quantifier regex: {pat[:120]}",
                    extra={"rule_id": rid},
                )
                break

        # Correlation rule missing time window
        rtype = str(rule.get("type") or "").strip().lower()
        cond_str = str(det.get("condition") if isinstance(det, dict) else rule.get("condition") or "")
        is_corr = (
            rtype == "correlation"
            or bool(_CORRELATION_QUERY_RE.search(query_text))
            or bool(_CORRELATION_QUERY_RE.search(cond_str))
        )
        if is_corr:
            has_window = bool(
                rule.get("timeframe")
                or (isinstance(det, dict) and det.get("timeframe"))
                or _TIME_WINDOW_RE.search(query_text)
                or _TIME_WINDOW_RE.search(cond_str)
            )
            if not has_window:
                emit(
                    "rule_missing_time_window",
                    f"correlation rule={label} lacks explicit time window",
                    extra={"rule_id": rid},
                )

        # Stale / unreviewed rule (>365 days)
        last_date = _parse_date(
            rule.get("reviewed_at") or rule.get("modified") or rule.get("date")
        )
        if last_date is not None:
            age_days = (ref_date - last_date).days
            if age_days > 365:
                emit(
                    "rule_stale_unreviewed",
                    f"rule={label} last updated {last_date.isoformat()} ({age_days}d ago)",
                    extra={"rule_id": rid, "age_days": age_days},
                )

    # --- Coverage gaps (only when complete / explicit targets) ---
    missing_tactics: List[str] = []
    if catalog_complete and enabled_count > 0:
        missing_tactics = [t for t in CORE_ATTCK_TACTICS if t not in mapped_tactics]
        if missing_tactics:
            emit(
                "attck_tactic_gap",
                f"uncovered ATT&CK tactics ({len(missing_tactics)}): "
                f"{', '.join(missing_tactics)}",
                extra={"missing_tactics": missing_tactics},
            )

    uncovered_techs: List[str] = []
    for tech in required_techs:
        base = tech.split(".", 1)[0]
        if tech not in mapped_techniques and base not in {
            t.split(".", 1)[0] for t in mapped_techniques if t == tech
        }:
            # Require exact match for sub-technique, or any sub-technique if base required
            if "." in tech:
                covered = tech in mapped_techniques
            else:
                covered = any(t == tech or t.startswith(tech + ".") for t in mapped_techniques)
            if not covered:
                uncovered_techs.append(tech)
                emit(
                    "attck_required_technique_uncovered",
                    f"required technique {tech} has no enabled rule coverage",
                    extra={"technique": tech},
                )

    # --- Rule tests ---
    failing_tests = 0
    for t in rule_tests:
        trid = str(t.get("rule_id") or "unknown")
        passed = _as_bool(t.get("passed"))
        tp_hit = _as_bool(t.get("true_positive_hit"))
        fp_hit = _as_bool(t.get("false_positive_hit"))
        if passed is False or tp_hit is False or fp_hit is True:
            failing_tests += 1
            emit(
                "rule_untested_or_failing",
                f"rule={trid} test failed (passed={passed}, tp_hit={tp_hit}, fp_hit={fp_hit})",
                extra={"rule_id": trid},
            )

    # --- Alert tuning & noise ---
    if _as_bool(soc_cfg.get("auto_close_high_alerts")) is True:
        emit(
            "alert_auto_close_risk",
            "soc_config.auto_close_high_alerts=true",
        )

    if soc_cfg and (soc_cfg.get("complete") is True or parsed.get("complete") is True):
        missing_pipe: List[str] = []
        if _as_bool(soc_cfg.get("heartbeat_enabled")) is False:
            missing_pipe.append("heartbeat_enabled")
        if _as_bool(soc_cfg.get("rule_version_control")) is False:
            missing_pipe.append("rule_version_control")
        if _as_bool(soc_cfg.get("ci_validation")) is False:
            missing_pipe.append("ci_validation")
        if missing_pipe:
            emit(
                "pipeline_missing_heartbeat",
                f"soc_config disables: {', '.join(missing_pipe)}",
                extra={"missing_controls": missing_pipe},
            )

    by_rule_alerts: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_entity_count: Counter = Counter()
    by_rule_entity_ts: Dict[Tuple[str, str], List[float]] = defaultdict(list)
    triaged_count = 0
    fp_count = 0
    tp_count = 0
    open_count = 0
    overdue_high = 0

    for al in alerts:
        aid = str(al.get("id") or al.get("alert_id") or "")
        arid = str(al.get("rule_id") or al.get("rule_name") or "unknown")
        sev = _normalize_severity(al.get("severity") or al.get("level"))
        status = str(al.get("status") or "").strip().lower()
        disp = str(al.get("disposition") or al.get("verdict") or al.get("resolution") or "").strip().lower()
        entity = str(al.get("entity") or al.get("host") or al.get("user") or al.get("src_ip") or "").strip()
        age_m = _as_float(al.get("age_minutes"))
        ts = _parse_ts(al.get("timestamp"))
        routing = al.get("routing") or al.get("queue") or al.get("owner") or al.get("ticket")

        by_rule_alerts[arid].append(al)
        if entity:
            by_entity_count[entity] += 1
        if ts is not None and entity:
            by_rule_entity_ts[(arid, entity)].append(ts)

        is_fp = _as_bool(al.get("false_positive")) is True or disp in ("false_positive", "fp", "benign")
        is_tp = _as_bool(al.get("true_positive")) is True or disp in ("true_positive", "tp", "malicious")
        if is_fp:
            triaged_count += 1
            fp_count += 1
        elif is_tp:
            triaged_count += 1
            tp_count += 1
        elif status in ("closed", "resolved") and disp:
            triaged_count += 1

        if status in ("open", "new", "untriaged", "pending"):
            open_count += 1
            if sev in ("high", "critical") and age_m is not None and age_m > 60:
                overdue_high += 1

        if not sev:
            emit(
                "alert_missing_severity_or_routing",
                f"alert={aid or arid} missing severity",
                extra={"alert_id": aid, "rule_id": arid},
            )

    noisy_rules: List[Dict[str, Any]] = []
    tuning_recs: List[str] = []
    for arid, alist in sorted(by_rule_alerts.items()):
        r_fp = sum(
            1 for a in alist
            if _as_bool(a.get("false_positive")) is True
            or str(a.get("disposition") or a.get("verdict") or "").strip().lower()
            in ("false_positive", "fp", "benign")
        )
        r_tp = sum(
            1 for a in alist
            if _as_bool(a.get("true_positive")) is True
            or str(a.get("disposition") or a.get("verdict") or "").strip().lower()
            in ("true_positive", "tp", "malicious")
        )
        r_triaged = r_fp + r_tp
        if r_triaged >= 5 and (r_fp / r_triaged) >= 0.5:
            fp_rate = r_fp / r_triaged
            noisy_rules.append({"rule_id": arid, "fp_rate": round(fp_rate, 3), "count": len(alist)})
            tuning_recs.append(f"Tune rule {arid} ({fp_rate:.0%} FP across {r_triaged} triaged alerts)")
            emit(
                "alert_high_fp_rate",
                f"rule={arid} fp_rate={fp_rate:.1%} ({r_fp}/{r_triaged} triaged alerts)",
                extra={"rule_id": arid, "fp_rate": round(fp_rate, 3)},
            )
        if len(alist) >= 50 or (len(alerts) >= 20 and len(alist) / len(alerts) >= 0.5):
            emit(
                "alert_storm_noise",
                f"rule={arid} generated {len(alist)}/{len(alerts)} alerts",
                extra={"rule_id": arid, "alert_count": len(alist)},
            )

    duplicate_bursts = 0
    for (arid, entity), timestamps in sorted(by_rule_entity_ts.items()):
        if len(timestamps) < 5:
            continue
        timestamps.sort()
        i = 0
        for j in range(len(timestamps)):
            while timestamps[j] - timestamps[i] > 300.0:
                i += 1
            if (j - i + 1) >= 5:
                duplicate_bursts += 1
                emit(
                    "alert_no_dedup_burst",
                    f"rule={arid} entity={entity} fired {j - i + 1} alerts within 5 minutes",
                    extra={"rule_id": arid, "entity": entity, "burst": j - i + 1},
                )
                break

    if alerts and (overdue_high >= 1 or (len(alerts) >= 10 and open_count / len(alerts) >= 0.5)):
        emit(
            "alert_unactioned_backlog",
            f"open={open_count}/{len(alerts)} alerts, overdue_high={overdue_high}",
            extra={"open_alerts": open_count, "total_alerts": len(alerts), "overdue_high": overdue_high},
        )

    # --- Suppressions / allowlists ---
    overbroad_sup = 0
    expired_sup = 0
    for sup in suppressions:
        sid = str(sup.get("id") or "suppression")
        srule = str(sup.get("rule_id") or "").strip()
        match = sup.get("match")
        reason = str(sup.get("reason") or "").strip()
        owner = str(sup.get("owner") or "").strip()
        expires = _parse_date(sup.get("expires_at"))

        is_broad_sup = False
        if srule in ("*", "all", "") or _as_bool(sup.get("broad")) is True:
            is_broad_sup = True
        elif isinstance(match, dict):
            if not match:
                is_broad_sup = True
            else:
                for mk, mv in match.items():
                    ms = str(mv or "").strip().lower()
                    if ms in ("*", ".*", "any", "all", "0.0.0.0/0", "::/0", ""):
                        is_broad_sup = True
                        break
        if is_broad_sup:
            overbroad_sup += 1
            emit(
                "suppression_overbroad",
                f"suppression={sid} rule_id={srule or '*'} has wildcard/empty scope",
                extra={"suppression_id": sid, "rule_id": srule},
            )

        issues: List[str] = []
        if not owner:
            issues.append("missing owner")
        if not reason:
            issues.append("missing reason")
        if expires is None:
            issues.append("missing expires_at")
        elif expires < ref_date:
            issues.append(f"expired {expires.isoformat()}")
        if issues:
            expired_sup += 1
            emit(
                "suppression_expired_or_unowned",
                f"suppression={sid}: {', '.join(issues)}",
                extra={"suppression_id": sid, "issues": issues},
            )

    # --- Summaries & scores ---
    coverage_ratio = 1.0
    if required_techs:
        covered_n = len(required_techs) - len(uncovered_techs)
        coverage_ratio = round(covered_n / len(required_techs), 3)
    elif catalog_complete and enabled_count > 0:
        coverage_ratio = round(
            (len(CORE_ATTCK_TACTICS) - len(missing_tactics)) / len(CORE_ATTCK_TACTICS), 3
        )

    overall_fp_rate = round(fp_count / triaged_count, 3) if triaged_count else 0.0
    rule_quality_penalties = sum(
        1 for f in findings
        if f.metadata.get("check_id", "").startswith("detection_soc.rule_")
    ) * 5
    quality_score = max(0, 100 - rule_quality_penalties)

    by_sev = Counter(f.severity.name for f in findings)
    by_check = Counter(
        f.metadata.get("check_id", "")
        for f in findings
        if isinstance(f.metadata, dict) and f.metadata.get("check_id")
    )

    coverage_section = {
        "mapped_tactics": sorted(mapped_tactics),
        "missing_tactics": missing_tactics,
        "mapped_techniques": sorted(mapped_techniques),
        "required_techniques": required_techs,
        "uncovered_techniques": uncovered_techs,
        "coverage_ratio": coverage_ratio,
        "rule_count": len(rules),
        "enabled_rules": enabled_count,
        "tier": "simulated",
    }
    quality_section = {
        "total_rules": len(rules),
        "enabled_rules": enabled_count,
        "disabled_rules": disabled_count,
        "experimental_rules": experimental_count,
        "unmapped_rules": unmapped_count,
        "failing_tests": failing_tests,
        "duplicate_groups": duplicate_groups,
        "quality_score": quality_score,
    }
    tuning_section = {
        "total_alerts": len(alerts),
        "triaged_alerts": triaged_count,
        "false_positives": fp_count,
        "true_positives": tp_count,
        "open_alerts": open_count,
        "overall_fp_rate": overall_fp_rate,
        "noisy_rules": noisy_rules[:20],
        "duplicate_bursts": duplicate_bursts,
        "tuning_recommendations": tuning_recs[:20],
        "tier": "simulated",
    }
    ls_section = {
        "total": len(log_sources),
        "healthy": healthy_ls,
        "degraded_or_offline": degraded_ls,
        "blind_spots": blind_spots,
    }
    sup_section = {
        "total": len(suppressions),
        "overbroad": overbroad_sup,
        "expired_or_unowned": expired_sup,
    }
    summary = {
        "files": 1 if source != "<memory>" else 0,
        "rules": len(rules),
        "alerts": len(alerts),
        "log_sources": len(log_sources),
        "suppressions": len(suppressions),
        "findings": len(findings),
        "by_severity": dict(sorted(by_sev.items())),
        "by_check": dict(sorted(by_check.items())),
        "errors": len(errors),
        "truncated": truncated,
        "checks_total": _catalog_total(),
    }
    return DetectionSocAnalysis(
        findings=findings,
        sources=[source],
        errors=errors,
        coverage=coverage_section,
        rule_quality=quality_section,
        alert_tuning=tuning_section,
        log_sources=ls_section,
        suppressions=sup_section,
        summary=summary,
        truncated=truncated,
    )


def _catalog_total() -> int:
    from .check_catalog import list_checks
    return len(list_checks("detection_soc"))


def discover_detection_corpus(corpus, *, events=()):
    """Corpus discovery over detection system snapshots + alert
    aggregates (app.detection_diff, corpus-seeded offline,
    provided data only, nothing connected to or probed)."""
    from .detection_diff import discover_detection_corpus as _discover
    return _discover(corpus, events=events)


def analyze_detection_differential(baseline, current):
    """Snapshot differential between two detection-system corpora
    (app.detection_diff)."""
    from .detection_diff import (
        analyze_detection_differential as _diff)
    return _diff(baseline, current)


_CORPUS_KEYS = ("detection_corpus", "system_snapshots",
                "sensor_snapshots", "detection_systems")
_AGGREGATE_KEYS = ("alert_aggregates",
                   "detection_alert_aggregates", "sensor_events")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _AGGREGATE_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def _split_bundle(data):
    """Split a corpus/differential bundle dict from rule/alert data.

    Returns (discovery, differential, extra_findings, rest).
    """
    bundle = dict(data)
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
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
    if corpus is not None or aggregates:
        found, discovery = discover_detection_corpus(
            corpus if corpus is not None else [],
            events=aggregates if isinstance(aggregates, list)
            else [aggregates])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_detection_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra, bundle


def analyze_detection_soc(
    data: Union[str, bytes, Dict[str, Any], List[Any]],
    *,
    source: str = "<memory>",
    reference_date: Optional[date] = None,
) -> DetectionSocAnalysis:
    """Analyze provided detection rules, alerts, telemetry & SOC config.

    A dict may instead/additionally carry the Wave 28 bundle keys
    (``detection_corpus``/``system_snapshots`` + ``alert_aggregates``,
    ``baseline_snapshot`` + ``current_snapshot``), analysed by
    app.detection_diff and excluded from the rule/alert analysis.
    Aggregates are provided data, never VERIFIED.
    """
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    bundle_findings: List[Finding] = []
    if isinstance(data, (str, bytes)):
        text = data.decode("utf-8", "ignore") \
            if isinstance(data, bytes) else data
        if text.lstrip().startswith("{"):
            try:
                parsed_json = json.loads(text)
            except (ValueError, RecursionError):
                parsed_json = None
            if isinstance(parsed_json, dict) and any(
                    k in parsed_json for k in _BUNDLE_KEYS):
                data = parsed_json
    if isinstance(data, dict) and any(k in data for k in _BUNDLE_KEYS):
        discovery, differential, bundle_findings, data = \
            _split_bundle(data)
    result = _analyze_detection_soc_inner(
        data, source=source, reference_date=reference_date)
    if bundle_findings:
        result.findings = (bundle_findings + result.findings)[
            :MAX_FINDINGS]
        by_sev = Counter(f.severity.name for f in result.findings)
        by_check = Counter(
            f.metadata.get("check_id", "")
            for f in result.findings
            if isinstance(f.metadata, dict)
            and f.metadata.get("check_id"))
        result.summary["findings"] = len(result.findings)
        result.summary["by_severity"] = dict(sorted(by_sev.items()))
        result.summary["by_check"] = dict(sorted(by_check.items()))
    result.summary["checks_total"] = _catalog_total()
    result.discovery = discovery
    result.differential = differential
    return result


def analyze_detection_soc_paths(paths: Sequence[str]) -> DetectionSocAnalysis:
    """Analyze one or more local files/directories (symlink-safe, bounded)."""
    files: List[str] = []
    errors: List[str] = []
    for raw in paths:
        path = str(raw or "").strip()
        if not path:
            continue
        if os.path.isdir(path):
            walked_dirs = 0
            for root, dirs, names in os.walk(path, followlinks=False):
                walked_dirs += 1
                if walked_dirs > MAX_WALK_DIRS:
                    errors.append(f"{path}: directory walk cap reached")
                    break
                dirs.sort()
                for name in sorted(names):
                    full = os.path.join(root, name)
                    if os.path.islink(full):
                        continue
                    files.append(full)
                    if len(files) >= MAX_FILES:
                        break
                if len(files) >= MAX_FILES:
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append(path)
        else:
            errors.append(f"{path}: not found")

    all_findings: List[Finding] = []
    sources: List[str] = []
    merged_cov: Dict[str, Any] = {}
    merged_qual: Dict[str, Any] = {}
    merged_tune: Dict[str, Any] = {}
    merged_ls: Dict[str, Any] = {}
    merged_sup: Dict[str, Any] = {}
    total_rules = total_alerts = total_ls = total_sup = 0
    truncated = False
    merged_discovery: Dict[str, Any] = {}
    merged_differential: Dict[str, Any] = {}

    for path in files[:MAX_FILES]:
        res = read_file_bounded(path, max_bytes=MAX_FILE_BYTES)
        if res.errors or res.value is None:
            errors.extend(res.errors)
            truncated = truncated or res.truncated
            continue
        sources.append(path)
        sub = analyze_detection_soc(res.value, source=path)
        all_findings.extend(sub.findings)
        errors.extend(sub.errors)
        merged_cov = sub.coverage if not merged_cov else merged_cov
        merged_qual = sub.rule_quality if not merged_qual else merged_qual
        merged_tune = sub.alert_tuning if not merged_tune else merged_tune
        merged_ls = sub.log_sources if not merged_ls else merged_ls
        merged_sup = sub.suppressions if not merged_sup else merged_sup
        total_rules += int(sub.summary.get("rules", 0))
        total_alerts += int(sub.summary.get("alerts", 0))
        total_ls += int(sub.summary.get("log_sources", 0))
        total_sup += int(sub.summary.get("suppressions", 0))
        truncated = truncated or sub.truncated
        if sub.discovery and not merged_discovery:
            merged_discovery = sub.discovery
        if sub.differential and not merged_differential:
            merged_differential = sub.differential

    by_sev = Counter(f.severity.name for f in all_findings)
    by_check = Counter(
        f.metadata.get("check_id", "")
        for f in all_findings
        if isinstance(f.metadata, dict) and f.metadata.get("check_id")
    )
    summary = {
        "files": len(sources),
        "rules": total_rules,
        "alerts": total_alerts,
        "log_sources": total_ls,
        "suppressions": total_sup,
        "findings": len(all_findings),
        "by_severity": dict(sorted(by_sev.items())),
        "by_check": dict(sorted(by_check.items())),
        "errors": len(errors),
        "truncated": truncated,
        "checks_total": _catalog_total(),
    }
    return DetectionSocAnalysis(
        findings=all_findings[:MAX_FINDINGS],
        sources=sources,
        errors=errors,
        coverage=merged_cov,
        rule_quality=merged_qual,
        alert_tuning=merged_tune,
        log_sources=merged_ls,
        suppressions=merged_sup,
        summary=summary,
        truncated=truncated,
        discovery=merged_discovery,
        differential=merged_differential,
    )


class DetectionSocScanner:
    """Scanner wrapper matching WebRipper's specialist lane interface."""

    def __init__(
        self,
        report: Any = None,
        settings: Any = None,
        progress_callback: Any = None,
        recon: Any = None,
    ) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return LANE_ID

    @property
    def description(self) -> str:
        return (
            "Detection engineering & SOC posture: ATT&CK coverage mapping, "
            "rule quality, and alert tuning over provided rules/logs (offline)"
        )

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "detection_soc_paths", []) or [])
        if not paths:
            result = ScanResult(
                scanner_name=LANE_ID,
                description=self.description,
                metadata={"enabled": False},
            )
            result.scan_time = time.time() - start
            return result
        analysis = analyze_detection_soc_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
