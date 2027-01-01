"""Detection/SOC corpus discovery + snapshot differential (Wave 28 D4).

Single-bundle analysis (``app.detection_soc``) scores one set of
rules, alerts and pipeline config in isolation.  Dedicated
detection-engineering / SOC platforms also answer two
cross-system questions, offline, from data the operator already
holds (detection rule/sensor snapshot exports -- system/sensor,
environment, owner, detection-engine/alert-routing/heartbeat/
tamper/telemetry/correlation/rule-testing posture, retention,
ingest lag and drop rate, sensor support state, credential and
rule-logic fingerprints and the rule/alert export itself -- plus
alert aggregates):

* **Discovery** -- given a corpus of system snapshots plus alert
  aggregates, discover the system/credential/rule graph inside
  it.  Each system's export is run through the real base
  analyzer (``app.detection_soc.analyze_detection_soc``), then
  correlated across the corpus: detection engine, alert
  routing, heartbeat monitoring, tamper protection, telemetry
  ingestion, correlation and rule-testing/CI off, short
  retention, high ingest lag and high drop rate in prod
  systems, overly-broad-rule / disabled-critical-coverage /
  high-false-positive / auto-close / overbroad-suppression
  indicators in prod systems, end-of-life sensors and silent
  or stale-reviewed critical systems, credential fingerprints
  shared across systems (and between prod and non-prod), rule
  fingerprints shared across systems, detection-policy drift
  outliers, ownerless/terminated-owner/decommissioned-but-
  enabled systems, duplicate identities, and alert aggregates
  for unknown systems or recording an unactioned critical
  alert.
* **Differential** -- given baseline and current snapshots,
  prove what regressed: detection/routing/heartbeat/tamper/
  telemetry/correlation/rule-testing lost, retention, lag or
  drop rate crossing threshold, rule/alert indicators
  appearing, sensor support ending, credentials newly shared,
  owners lost, decommissioned systems newly enabled, review
  staleness crossing threshold and new shadow alert sources.
  Identical snapshots and improvements produce no findings
  (twin controls).

Nothing is connected to, fetched, probed or executed; no SIEM,
SOAR, EDR or rule is run.  Credential values are never read
(only operator-supplied fingerprints match).  Findings are
static observations at POSSIBLE confidence
(``tier="observed"``), never VERIFIED -- alert aggregates are
provided data, not live collection by this lane.  Absence
findings require explicit fields: a partial export that omits
engine, routing or owner settings invents nothing.  Discovery
is corpus-seeded offline by design: it finds relationships
inside supplied snapshots/aggregates, it does not crawl a
SIEM or sensor fleet, and a system absent from the supplied
corpus is invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .detection_soc import _redact
from .models import Finding, Severity

DETECTION_INTEL_VERSION = "2027-01-01.1"
MAX_SYSTEMS = 500
MAX_EVENTS = 20000
REVIEW_STALE_DAYS = 365
RETENTION_MIN_DAYS = 90
INGEST_LAG_MAX_MINUTES = 60
DROP_RATE_MAX_PERCENT = 5
SILENT_MAX_DAYS = 14

CHECK_IDS: Tuple[str, ...] = (
    "detection_soc.discovery.detection_engine_disabled_prod_system",
    "detection_soc.discovery.alert_routing_disabled_prod_system",
    "detection_soc.discovery.heartbeat_disabled_prod_system",
    "detection_soc.discovery.tamper_protection_disabled_prod_system",
    "detection_soc.discovery.telemetry_ingestion_disabled_prod_system",
    "detection_soc.discovery.correlation_disabled_prod_system",
    "detection_soc.discovery.rule_testing_disabled_prod_system",
    "detection_soc.discovery.short_retention_prod_system",
    "detection_soc.discovery.ingest_lag_prod_system",
    "detection_soc.discovery.high_drop_rate_prod_system",
    "detection_soc.discovery.broad_rule_indicator_prod_system",
    "detection_soc.discovery.disabled_critical_coverage_indicator_prod_system",
    "detection_soc.discovery.high_fp_indicator_prod_system",
    "detection_soc.discovery.auto_close_indicator_prod_system",
    "detection_soc.discovery.overbroad_suppression_indicator_prod_system",
    "detection_soc.discovery.sensor_eol_critical_system",
    "detection_soc.discovery.credential_fingerprint_shared_across_systems",
    "detection_soc.discovery.credential_fingerprint_shared_prod_nonprod",
    "detection_soc.discovery.rule_fingerprint_shared_across_systems",
    "detection_soc.discovery.policy_drift_outlier",
    "detection_soc.discovery.ownerless_prod_system",
    "detection_soc.discovery.terminated_owner_active_system",
    "detection_soc.discovery.decommissioned_system_still_enabled",
    "detection_soc.discovery.duplicate_system_identity",
    "detection_soc.discovery.stale_review_critical_system",
    "detection_soc.discovery.silent_critical_system",
    "detection_soc.discovery.alert_unknown_system",
    "detection_soc.discovery.alert_critical_unactioned_aggregate",
    "detection_soc.diff.detection_engine_disabled",
    "detection_soc.diff.alert_routing_lost",
    "detection_soc.diff.heartbeat_disabled",
    "detection_soc.diff.tamper_protection_disabled",
    "detection_soc.diff.telemetry_ingestion_disabled",
    "detection_soc.diff.correlation_disabled",
    "detection_soc.diff.rule_testing_disabled",
    "detection_soc.diff.retention_crossed_threshold",
    "detection_soc.diff.ingest_lag_crossed_threshold",
    "detection_soc.diff.drop_rate_crossed_threshold",
    "detection_soc.diff.broad_rule_indicator_appeared",
    "detection_soc.diff.disabled_critical_coverage_appeared",
    "detection_soc.diff.high_fp_indicator_appeared",
    "detection_soc.diff.auto_close_indicator_appeared",
    "detection_soc.diff.sensor_support_ended",
    "detection_soc.diff.credential_fingerprint_newly_shared",
    "detection_soc.diff.system_became_ownerless_or_terminated",
    "detection_soc.diff.decommissioned_system_newly_enabled",
    "detection_soc.diff.review_staleness_crossed_threshold",
    "detection_soc.diff.new_shadow_alert_source",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful aggregate statuses, sensor
# end-of-life states, base-analyzer indicator kind families, and
# first-party system prefixes whose alerts are expected even when
# a system registry export omits them (SIEM/sensor/collectors).
_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox",
            "trial", "demo"}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod",
                "pci", "cde"}
_DECOMMISSIONED = {"decommissioned", "archived", "deprecated",
                   "retired", "sunset", "eol", "closed", "deleted"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "successful", "allowed",
            "completed", "accepted", "observed", "recorded",
            "detected", "permitted", "active", "fired", "open",
            "unactioned"}
_FAILED = {"failed", "failure", "denied", "rejected", "error",
           "blocked", "prevented", "suppressed", "closed",
           "resolved"}
_SENSOR_EOL = {"eol", "endoflife", "unsupported", "endofsale",
               "endofsupport", "discontinued"}
KNOWN_SYSTEM_PREFIXES = (
    "siem-", "siem_", "sensor-", "collector-", "forwarder-",
    "monitoring-", "canary-", "soc-", "detection-", "edr-",
    "log-aggregator-",
)
_BASE_INDICATORS: Dict[str, Set[str]] = {
    "broad_rule": {"detection_soc.rule_overly_broad_match"},
    "disabled_critical": {
        "detection_soc.rule_disabled_critical_coverage"},
    "high_fp": {"detection_soc.alert_high_fp_rate"},
    "auto_close": {"detection_soc.alert_auto_close_risk"},
    "overbroad_suppression": {
        "detection_soc.suppression_overbroad"},
}


def _known_system(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SYSTEM_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="detection_soc", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id,
                  "detection_kind": check_id,
                  "lane": "detection_soc",
                  "mode_lane": "detection_soc",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": subject,
                  **({"cwe": cwe} if cwe else {}),
                  **({"attack": attack} if attack else {})})


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "",
            attack: str = "") -> None:
        check_id = f"detection_soc.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, attack=attack,
            subject=subject))


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _dicts(value: Any) -> List[Dict[str, Any]]:
    return [v for v in _as_list(value) if isinstance(v, dict)]


def _first(entry: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in entry and entry[key] not in (None, ""):
            return entry[key]
    return None


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes", "1", "enabled", "on", "required",
                 "allowed", "present", "complete", "active"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "absent", "missing", "incomplete", "inactive"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(str(value).strip().rstrip("%"))
    except (TypeError, ValueError, OverflowError):
        return None


def _norm_token(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _merged(raw: Dict[str, Any], *sections: str) -> Dict[str, Any]:
    out = dict(raw)
    for section in sections:
        sub = raw.get(section)
        if isinstance(sub, dict):
            for key, value in sub.items():
                out.setdefault(key, value)
    return out


def _flag(src: Dict[str, Any], pos: Tuple[str, ...],
          neg: Tuple[str, ...] = ()) -> Optional[bool]:
    """Explicit boolean posture: positive keys state the control,
    negative keys state its absence.  Unstated stays None.  When
    aliases conflict, an explicit disable wins over a stale
    enable (exports merge fields from several collectors)."""
    values = []
    for key in pos:
        if key in src and src[key] is not None:
            parsed = _bool(src[key])
            if parsed is not None:
                values.append(parsed)
    for key in neg:
        if key in src and src[key] is not None:
            parsed = _bool(src[key])
            if parsed is not None:
                values.append(not parsed)
    if not values:
        return None
    return all(values)


def _num_worst(src: Dict[str, Any], keys: Tuple[str, ...],
               mode: str) -> Optional[float]:
    """Numeric posture across aliases: worst explicit value wins
    (shortest retention, largest lag/drop/staleness/silence)."""
    values = [v for v in (_num(src.get(k)) for k in keys)
              if v is not None]
    if not values:
        return None
    if mode == "min":
        return min(values)
    return max(values)


_BUNDLE_KEYS = ("detection_corpus", "system_snapshots",
                "sensor_snapshots", "alert_aggregates",
                "detection_alert_aggregates",
                "baseline_snapshot", "current_snapshot")


def _export_of(raw: Dict[str, Any]) -> Optional[Any]:
    for key in ("export", "detection_export", "soc_export",
                "rule_export", "bundle"):
        value = raw.get(key)
        if isinstance(value, (dict, list, str)) and value:
            return value
    return None


def _base_kinds(raw: Dict[str, Any]) -> Set[str]:
    """Run the real base analyzer over the nested rule/alert/
    pipeline export."""
    export = _export_of(raw)
    if not export:
        return set()
    if isinstance(export, dict):
        export = {k: v for k, v in export.items()
                  if k not in _BUNDLE_KEYS}
        if not export:
            return set()
    from .detection_soc import analyze_detection_soc
    kinds: Set[str] = set()
    try:
        for finding in analyze_detection_soc(export).findings:
            kinds.add(str(finding.metadata.get("kind", "")))
            kinds.add(str(finding.metadata.get("check_id", "")))
    except Exception:
        return kinds
    return kinds


def _fingerprints(raw: Dict[str, Any], *keys: str) -> Set[str]:
    fps: Set[str] = set()
    for key in keys:
        for value in _as_list(raw.get(key)):
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    return fps


def _normalise_system(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "detection", "pipeline",
                  "sensor", "policy", "soc")
    name = str(_first(src, "system", "name", "sensor", "hostname",
                      "system_id", "sensor_id", "id")
               or "unnamed-system")
    system_id = str(_first(src, "system_id", "sensor_id", "id",
                           "guid") or name)
    env = _norm_token(_first(src, "environment", "env", "tier"))
    criticality = _norm_token(_first(src, "criticality",
                                     "classification"))
    status = _norm_token(_first(src, "status", "state",
                                "lifecycle"))
    owner_present = "owner" in src or "owner_team" in src
    owner = str(_first(src, "owner", "owner_team") or "")
    retention = _num_worst(src, ("retention_days",
                                 "log_retention_days",
                                 "alert_retention_days"), "min")
    lag = _num_worst(src, ("ingest_lag_minutes",
                           "ingestion_lag_minutes",
                           "lag_minutes"), "max")
    lag_hours = _num_worst(src, ("ingest_lag_hours",
                                 "ingestion_lag_hours"), "max")
    if lag_hours is not None and (lag is None or
                                  lag_hours * 60 > lag):
        lag = lag_hours * 60
    drop = _num_worst(src, ("drop_rate_percent",
                            "event_drop_rate_percent",
                            "dropped_percent"), "max")
    drop_fraction = _num(src.get("drop_rate"))
    if drop_fraction is not None:
        pct = drop_fraction * 100 if drop_fraction <= 1 \
            else drop_fraction
        if drop is None or pct > drop:
            drop = pct
    support_days = _num(_first(src, "support_days_remaining",
                               "sensor_support_days_remaining",
                               "agent_support_days_remaining"))
    sensor_state = _norm_token(_first(
        src, "sensor_status", "agent_status", "support_status",
        "sensor_support"))
    sensor_eol = (
        sensor_state in _SENSOR_EOL
        or (support_days is not None and support_days < 0)
        or _flag(src, ("sensor_eol", "agent_eol")) is True)
    sensor_known = bool(sensor_state) or \
        support_days is not None or \
        _flag(src, ("sensor_eol", "agent_eol")) is not None
    kinds = _base_kinds(raw)
    indicators: Dict[str, bool] = {}
    flag_keys = {
        "broad_rule": ("broad_rule_indicator",
                       "overly_broad_rule", "broad_rule"),
        "disabled_critical": (
            "disabled_critical_coverage_indicator",
            "critical_rule_disabled",
            "disabled_critical_coverage"),
        "high_fp": ("high_fp_indicator",
                    "high_false_positive_indicator",
                    "high_fp_rate"),
        "auto_close": ("auto_close_indicator",
                       "auto_close_high_alerts",
                       "auto_close_critical_alerts"),
        "overbroad_suppression": (
            "overbroad_suppression_indicator",
            "suppression_overbroad_indicator",
            "overbroad_suppression"),
    }
    for family, base_kinds in _BASE_INDICATORS.items():
        indicators[family] = bool(kinds & base_kinds) or \
            _flag(src, flag_keys[family]) is True
    return {
        "name": name, "id": system_id,
        "key": system_id.lower(),
        "env": env, "criticality": criticality, "status": status,
        "prod": env in _PROD,
        "nonprod": env in _NONPROD,
        "critical": criticality in _CRITICALITY or env in _PROD,
        "decommissioned": status in _DECOMMISSIONED,
        "owner": owner, "owner_present": owner_present,
        "owner_status": _norm_token(_first(src, "owner_status")),
        "enabled": _flag(src, ("enabled", "alerting",
                               "sensor_enabled", "agent_enabled")),
        "detection_engine": _flag(
            src, ("detection_engine_enabled",
                  "rule_engine_enabled", "detection_enabled",
                  "engine_enabled", "rules_enabled"),
            ("detection_disabled", "rule_engine_disabled",
             "detection_engine_disabled")),
        "alert_routing": _flag(
            src, ("alert_routing_enabled", "routing_enabled",
                  "soar_routing_enabled", "alert_forwarding",
                  "alert_forwarding_enabled"),
            ("alert_routing_disabled", "routing_disabled",
             "alert_forwarding_disabled")),
        "heartbeat": _flag(
            src, ("heartbeat_enabled", "heartbeat_monitoring",
                  "heartbeat_monitoring_enabled"),
            ("heartbeat_disabled",
             "heartbeat_monitoring_disabled")),
        "tamper": _flag(src, ("tamper_protection",
                              "tamper_protection_enabled",
                              "sensor_tamper_protection"),
                        ("tamper_protection_disabled",)),
        "telemetry": _flag(
            src, ("telemetry_ingestion_enabled",
                  "ingestion_enabled", "log_ingestion_enabled",
                  "telemetry_enabled"),
            ("telemetry_ingestion_disabled",
             "ingestion_disabled", "telemetry_disabled")),
        "correlation": _flag(
            src, ("correlation_enabled",
                  "correlation_engine_enabled"),
            ("correlation_disabled",
             "correlation_engine_disabled")),
        "rule_testing": _flag(
            src, ("rule_testing_enabled", "ci_validation",
                  "ci_validation_enabled", "rule_ci_enabled",
                  "detection_ci_enabled"),
            ("rule_testing_disabled", "ci_validation_disabled")),
        "retention_days": retention,
        "ingest_lag_minutes": lag,
        "drop_rate_percent": drop,
        "sensor_eol": sensor_eol,
        "sensor_known": sensor_known,
        "review_days": _num_worst(
            src, ("last_review_days_ago", "review_days_ago",
                  "last_detection_review_days_ago"), "max"),
        "silent_days": _num_worst(
            src, ("last_alert_days_ago",
                  "last_heartbeat_days_ago", "silent_days",
                  "days_since_last_alert", "last_seen_days_ago"),
            "max"),
        "policy_group": str(_first(src, "policy_group",
                                   "detection_policy", "policy")
                            or ""),
        "credential_fps": _fingerprints(
            src, "credential_fingerprints",
            "sensor_credential_fingerprints",
            "key_fingerprints", "fingerprints"),
        "rule_fps": _fingerprints(
            src, "rule_fingerprints", "rule_logic_fingerprints",
            "detection_fingerprints", "rule_hashes"),
        "indicators": indicators,
        "base_kinds": kinds,
    }


def _normalise_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "system", "sensor", "source", "name",
                      "system_id", "sensor_id") or "")
    status = _norm_token(_first(raw, "status", "outcome",
                                "result"))
    kind = _norm_token(_first(raw, "kind", "event", "event_type",
                              "type", "action"))
    return {"source": name, "key": name.lower(), "status": status,
            "kind": kind,
            "successful": status in _SUCCESS or not status,
            "failed": status in _FAILED}


_SYSTEM_KEYS = ("detection_corpus", "system_snapshots",
                "sensor_snapshots", "detection_systems",
                "systems", "sensors")
_EVENT_KEYS = ("alert_aggregates", "detection_alert_aggregates",
               "sensor_events", "alert_events", "events")


def _split_corpus(corpus: Any, events: Sequence[Any]
                  ) -> Tuple[List[Dict[str, Any]],
                             List[Dict[str, Any]]]:
    raw_systems: List[Dict[str, Any]] = []
    raw_events: List[Dict[str, Any]] = _dicts(list(events or ()))
    if isinstance(corpus, dict):
        for key in _SYSTEM_KEYS:
            if corpus.get(key):
                raw_systems = _dicts(corpus[key])
                break
        if not raw_events:
            for key in _EVENT_KEYS:
                if corpus.get(key):
                    raw_events = _dicts(corpus[key])
                    break
    elif isinstance(corpus, (list, tuple)):
        raw_systems = _dicts(list(corpus))
    systems = [_normalise_system(s)
               for s in raw_systems[:MAX_SYSTEMS]]
    normalised_events = [_normalise_event(e)
                         for e in raw_events[:MAX_EVENTS]]
    return systems, normalised_events


def _inventory(systems: List[Dict[str, Any]],
               events: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "systems": len(systems),
        "events": len(events),
        "alert_aggregates": len(events),
        "prod_systems": sum(1 for s in systems if s["prod"]),
        "critical_systems": sum(
            1 for s in systems if s["critical"]),
        "corpus_seeded_offline": True,
        "provided_data_only": True,
        "intel_version": DETECTION_INTEL_VERSION,
    }


def _shared_fps(systems: List[Dict[str, Any]], field: str
                ) -> Dict[str, List[Dict[str, Any]]]:
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for system in systems:
        for fp in system[field]:
            if system not in by_fp[fp]:
                by_fp[fp].append(system)
    return {fp: holders for fp, holders in by_fp.items()
            if len({h["key"] for h in holders}) >= 2}


def _shadow_events(systems: List[Dict[str, Any]],
                   events: List[Dict[str, Any]]
                   ) -> List[Dict[str, Any]]:
    known = {s["name"].lower() for s in systems} | \
        {s["id"].lower() for s in systems}
    return [e for e in events
            if e["source"] and e["successful"] and not e["failed"]
            and e["key"] not in known
            and not _known_system(e["source"])]


# (field, discovery check, severity, title, remediation, cwe, attack)
_POSTURE: Tuple[Tuple[str, str, Severity, str, str, str, str], ...] = (
    ("detection_engine",
     "discovery.detection_engine_disabled_prod_system",
     Severity.HIGH, "Detection engine disabled in prod system",
     "Enable the detection/rule engine.", "CWE-778", "T1562.001"),
    ("alert_routing",
     "discovery.alert_routing_disabled_prod_system",
     Severity.HIGH, "Alert routing disabled in prod system",
     "Route alerts to the SOC queue/SOAR.", "CWE-778",
     "T1562.001"),
    ("heartbeat", "discovery.heartbeat_disabled_prod_system",
     Severity.MEDIUM, "Heartbeat monitoring disabled in prod system",
     "Enable sensor/pipeline heartbeat monitoring.", "CWE-778",
     "T1562.001"),
    ("tamper", "discovery.tamper_protection_disabled_prod_system",
     Severity.HIGH, "Tamper protection disabled in prod system",
     "Enable sensor tamper protection.", "CWE-778", "T1562.001"),
    ("telemetry",
     "discovery.telemetry_ingestion_disabled_prod_system",
     Severity.HIGH, "Telemetry ingestion disabled in prod system",
     "Restore telemetry ingestion.", "CWE-778", "T1562.001"),
    ("correlation", "discovery.correlation_disabled_prod_system",
     Severity.MEDIUM, "Correlation disabled in prod system",
     "Enable correlation rules/engine.", "CWE-778", "T1562.001"),
    ("rule_testing",
     "discovery.rule_testing_disabled_prod_system",
     Severity.MEDIUM, "Rule testing disabled in prod system",
     "Validate rules in CI before production.", "CWE-754",
     "T1562.001"),
)

_INDICATOR_CHECKS: Tuple[Tuple[str, str, Severity, str, str, str,
                               str], ...] = (
    ("broad_rule", "discovery.broad_rule_indicator_prod_system",
     Severity.HIGH, "Overly broad rule indicator in prod system",
     "Constrain the rule to specific events/fields.",
     "CWE-185", "T1562.001"),
    ("disabled_critical",
     "discovery.disabled_critical_coverage_indicator_prod_system",
     Severity.HIGH,
     "Disabled critical coverage indicator in prod system",
     "Re-enable or replace the critical detection.",
     "CWE-778", "T1562.001"),
    ("high_fp", "discovery.high_fp_indicator_prod_system",
     Severity.HIGH, "High false-positive indicator in prod system",
     "Tune or retire the noisy rule.", "CWE-754", "T1562.001"),
    ("auto_close", "discovery.auto_close_indicator_prod_system",
     Severity.HIGH, "Alert auto-close indicator in prod system",
     "Require analyst review for high/critical alerts.",
     "CWE-754", "T1562.001"),
    ("overbroad_suppression",
     "discovery.overbroad_suppression_indicator_prod_system",
     Severity.HIGH,
     "Overbroad suppression indicator in prod system",
     "Scope the suppression and give it an expiry.",
     "CWE-276", "T1562.001"),
)


def discover_detection_corpus(corpus: Any, *,
                              events: Sequence[Any] = ()
                              ) -> Tuple[List[Finding],
                                         Dict[str, Any]]:
    """Corpus discovery over detection system snapshots + alert
    aggregates (corpus-seeded offline, provided data only)."""
    systems, normalised_events = _split_corpus(corpus, events)
    c = _Collector()
    for s in systems:
        subject = f"system:{s['key']}"
        active = not s["decommissioned"] or s["enabled"] is True
        if s["prod"] and active:
            for field, check, sev, title, fix, cwe, attack in \
                    _POSTURE:
                if s[field] is False:
                    c.add(sev, check, f"{title} {s['name']}",
                          "Explicit posture export states the "
                          "control is off on a production "
                          "detection system. Provided data only; "
                          "nothing was connected to or probed.",
                          subject=subject,
                          evidence=f"system={s['name']} "
                                   f"{field}=disabled",
                          remediation=fix, cwe=cwe, attack=attack)
            if s["retention_days"] is not None and \
                    s["retention_days"] < RETENTION_MIN_DAYS:
                c.add(Severity.MEDIUM,
                      "discovery.short_retention_prod_system",
                      f"Short retention in prod system {s['name']}",
                      "Log/alert retention is below ninety days "
                      "on a production system, so older "
                      "activity is unrecoverable from it.",
                      subject=subject,
                      evidence=f"system={s['name']} "
                               f"retention_days="
                               f"{int(s['retention_days'])}",
                      remediation="Retain at least 90 days "
                                  "(longer if critical).",
                      cwe="CWE-778", attack="T1070")
            if s["ingest_lag_minutes"] is not None and \
                    s["ingest_lag_minutes"] > \
                    INGEST_LAG_MAX_MINUTES:
                c.add(Severity.MEDIUM,
                      "discovery.ingest_lag_prod_system",
                      f"Ingest lag in prod system {s['name']}",
                      "Telemetry ingestion lag exceeds sixty "
                      "minutes on a production system, so "
                      "alerting from it is materially delayed.",
                      subject=subject,
                      evidence=f"system={s['name']} "
                               f"ingest_lag_minutes="
                               f"{int(s['ingest_lag_minutes'])}",
                      remediation="Fix pipeline backpressure; "
                                  "keep lag under 15 minutes.",
                      cwe="CWE-778", attack="T1562.001")
            if s["drop_rate_percent"] is not None and \
                    s["drop_rate_percent"] > \
                    DROP_RATE_MAX_PERCENT:
                c.add(Severity.HIGH,
                      "discovery.high_drop_rate_prod_system",
                      f"High drop rate in prod system {s['name']}",
                      "Event drop rate exceeds five percent on "
                      "a production system: attacker activity "
                      "in the dropped share is invisible.",
                      subject=subject,
                      evidence=f"system={s['name']} "
                               f"drop_rate_percent="
                               f"{s['drop_rate_percent']:.1f}",
                      remediation="Add collector capacity and "
                                  "alert on sustained drops.",
                      cwe="CWE-778", attack="T1562.001")
            for family, check, sev, title, fix, cwe, attack in \
                    _INDICATOR_CHECKS:
                if s["indicators"][family]:
                    c.add(sev, check, f"{title} {s['name']}",
                          "The system export (run through the "
                          "base detection analyzer) or its "
                          "explicit indicator flags record this "
                          "on a production system. Provided "
                          "data only, never VERIFIED.",
                          subject=subject,
                          evidence=f"system={s['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack)
            if s["owner_present"] and not s["owner"]:
                c.add(Severity.MEDIUM,
                      "discovery.ownerless_prod_system",
                      f"Prod system has no owner {s['name']}",
                      "Production detection system with an "
                      "explicitly empty owner: nobody is "
                      "accountable for its coverage health.",
                      subject=subject,
                      evidence=f"system={s['name']} owner=",
                      remediation="Assign an owning team or "
                                  "decommission the system.",
                      cwe="CWE-862", attack="T1078")
        if s["critical"] and active and s["sensor_eol"]:
            c.add(Severity.HIGH,
                  "discovery.sensor_eol_critical_system",
                  f"End-of-life sensor in critical system "
                  f"{s['name']}",
                  "The sensor/agent on a critical system is "
                  "past vendor support, so detection gaps and "
                  "parser drift will go unpatched.",
                  subject=subject,
                  evidence=f"system={s['name']} sensor=eol",
                  remediation="Upgrade or replace the sensor.",
                  cwe="CWE-1104", attack="T1562.001")
        if not s["decommissioned"] and \
                s["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_system",
                  f"Active system owned by terminated holder "
                  f"{s['name']}",
                  "Active detection system whose owner has "
                  "left: coverage health and credential "
                  "custody are unowned in practice.",
                  subject=subject,
                  evidence=f"system={s['name']} "
                           f"owner_status={s['owner_status']}",
                  remediation="Reassign ownership; rotate "
                              "sensor credentials.",
                  cwe="CWE-613", attack="T1078")
        if s["decommissioned"] and s["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_system_still_enabled",
                  f"Decommissioned system still enabled "
                  f"{s['name']}",
                  "Decommissioned detection system still "
                  "alerting/ingesting: stale alerts and an "
                  "unowned credential remain live.",
                  subject=subject,
                  evidence=f"system={s['name']} "
                           f"status={s['status']} enabled=true",
                  remediation="Disable it or un-archive with "
                              "owner and baseline.",
                  cwe="CWE-862", attack="T1078")
        if s["critical"] and active and \
                s["review_days"] is not None and \
                s["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_review_critical_system",
                  f"Stale detection review in critical system "
                  f"{s['name']}",
                  "Critical system not reviewed for over a "
                  "year: coverage and tuning assumptions are "
                  "unverified.",
                  subject=subject,
                  evidence=f"system={s['name']} "
                           f"review_days={int(s['review_days'])}",
                  remediation="Run the detection-coverage "
                              "review.",
                  cwe="CWE-778", attack="T1562.001")
        if s["critical"] and not s["decommissioned"] and \
                s["silent_days"] is not None and \
                s["silent_days"] > SILENT_MAX_DAYS:
            c.add(Severity.HIGH,
                  "discovery.silent_critical_system",
                  f"Silent critical system {s['name']}",
                  "Critical system has produced no alerts or "
                  "heartbeat for over two weeks: detection "
                  "may be broken or suppressed, and the gap "
                  "is itself a blind spot.",
                  subject=subject,
                  evidence=f"system={s['name']} "
                           f"silent_days={int(s['silent_days'])}",
                  remediation="Restore the sensor/pipeline "
                              "and account for the gap.",
                  cwe="CWE-778", attack="T1562.001")

    for fp, holders in _shared_fps(systems,
                                   "credential_fps").items():
        names = sorted(h["name"] for h in holders)
        subject = "systems:" + ",".join(
            sorted(h["key"] for h in holders))
        c.add(Severity.HIGH,
              "discovery.credential_fingerprint_shared_across_systems",
              "Credential fingerprint shared across systems "
              + ", ".join(names[:4]),
              "One sensor credential fingerprint appears on "
              "multiple detection systems: compromise of one "
              "impersonates the others. Fingerprints only; "
              "no credential value was read.",
              subject=subject,
              evidence="systems=" + ",".join(names[:6]),
              remediation="One credential per system; rotate.",
              cwe="CWE-798", attack="T1552")
        if any(h["prod"] for h in holders) and \
                any(h["nonprod"] for h in holders):
            c.add(Severity.HIGH,
                  "discovery.credential_fingerprint_shared_prod_nonprod",
                  "Prod credential fingerprint also in non-prod "
                  "system " + ", ".join(names[:4]),
                  "A production sensor credential fingerprint "
                  "also appears on a non-prod system, bridging "
                  "the trust boundary.",
                  subject=subject,
                  evidence="systems=" + ",".join(names[:6]),
                  remediation="Separate prod/non-prod "
                              "credentials; rotate.",
                  cwe="CWE-798", attack="T1552")

    for fp, holders in _shared_fps(systems, "rule_fps").items():
        if not any(h["prod"] for h in holders):
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.MEDIUM,
              "discovery.rule_fingerprint_shared_across_systems",
              "Rule fingerprint shared across systems "
              + ", ".join(names[:4]),
              "The same rule-logic fingerprint runs on "
              "multiple systems including a production one: "
              "one tuning error or blind spot replicates "
              "across all of them. Fingerprints only.",
              subject="systems:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="systems=" + ",".join(names[:6]),
              remediation="Deduplicate rule ownership; tune "
                          "once, deploy deliberately.",
              cwe="CWE-710", attack="T1562.001")

    by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for s in systems:
        by_id[s["id"].lower()].append(s)
    for system_id, holders in by_id.items():
        if len({h["name"].lower() for h in holders}) >= 2:
            c.add(Severity.MEDIUM,
                  "discovery.duplicate_system_identity",
                  f"Duplicate system identity {system_id}",
                  "Two registry records share one system "
                  "identity under different names, so alert "
                  "attribution between them is ambiguous.",
                  subject=f"system-id:{system_id}",
                  evidence="systems=" + ",".join(
                      sorted(h["name"] for h in holders)[:6]),
                  remediation="Reconcile duplicate registry "
                              "records.",
                  cwe="CWE-1059", attack="T1036")

    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for s in systems:
        if s["policy_group"]:
            groups[s["policy_group"]].append(s)
    for group, members in groups.items():
        if len(members) < 4:
            continue
        tuples = {}
        for s in members:
            retention = s["retention_days"]
            tuples[s["key"]] = (
                s["detection_engine"], s["alert_routing"],
                s["heartbeat"], s["tamper"], s["correlation"],
                None if retention is None else
                retention >= RETENTION_MIN_DAYS)
        counts = Counter(tuples.values())
        common, common_count = counts.most_common(1)[0]
        if common_count < len(members) - 1 or common_count < 3:
            continue
        for s in members:
            if tuples[s["key"]] != common:
                c.add(Severity.MEDIUM,
                      "discovery.policy_drift_outlier",
                      f"Detection policy drift outlier system "
                      f"{s['name']}",
                      "System diverges from the detection "
                      "policy shared by the rest of its group "
                      "(engine/routing/heartbeat/tamper/"
                      "correlation/retention tuple).",
                      subject=f"system:{s['key']}",
                      evidence=f"system={s['name']} "
                               f"policy_group={group}",
                      remediation="Re-apply the group "
                                  "detection baseline.",
                      cwe="CWE-778", attack="T1562.001")

    for event in _shadow_events(systems, normalised_events):
        c.add(Severity.HIGH, "discovery.alert_unknown_system",
              f"Alert aggregate for unknown system "
              f"{event['source']}",
              "Successful alert aggregates reference a system "
              "absent from the corpus: a shadow sensor or "
              "unregistered pipeline. Aggregates are "
              "provided data, not live collection.",
              subject=f"system:{event['key']}",
              evidence=f"system={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the system or remove it.",
              cwe="CWE-862", attack="T1078")
    for event in normalised_events:
        if event["kind"] in ("criticalalert",
                             "unactionedcritical",
                             "criticalunactioned",
                             "criticalalertunactioned") and \
                event["successful"] and not event["failed"]:
            c.add(Severity.HIGH,
                  "discovery.alert_critical_unactioned_aggregate",
                  f"Critical unactioned alert aggregate for "
                  f"{event['source'] or 'unknown system'}",
                  "Alert aggregates record a critical alert "
                  "left unactioned. Aggregates are provided "
                  "data, not live collection.",
                  subject=f"system:{event['key']}",
                  evidence=f"system={event['source']} "
                           f"kind={event['kind']}",
                  remediation="Action the alert and review "
                              "queue routing/escalation.",
                  cwe="CWE-778", attack="T1562.001")

    return c.findings, _inventory(systems, normalised_events)


_DIFF_POSTURE: Tuple[Tuple[str, str, Severity, str, str, str,
                           str], ...] = (
    ("detection_engine", "diff.detection_engine_disabled",
     Severity.HIGH, "Detection engine disabled since baseline",
     "Re-enable the detection/rule engine.", "CWE-778",
     "T1562.001"),
    ("alert_routing", "diff.alert_routing_lost",
     Severity.HIGH, "Alert routing lost since baseline",
     "Restore alert routing to the SOC queue/SOAR.",
     "CWE-778", "T1562.001"),
    ("heartbeat", "diff.heartbeat_disabled",
     Severity.MEDIUM, "Heartbeat monitoring disabled since baseline",
     "Re-enable heartbeat monitoring.", "CWE-778", "T1562.001"),
    ("tamper", "diff.tamper_protection_disabled",
     Severity.HIGH, "Tamper protection disabled since baseline",
     "Re-enable sensor tamper protection.", "CWE-778",
     "T1562.001"),
    ("telemetry", "diff.telemetry_ingestion_disabled",
     Severity.HIGH, "Telemetry ingestion disabled since baseline",
     "Restore telemetry ingestion.", "CWE-778", "T1562.001"),
    ("correlation", "diff.correlation_disabled",
     Severity.MEDIUM, "Correlation disabled since baseline",
     "Re-enable correlation.", "CWE-778", "T1562.001"),
    ("rule_testing", "diff.rule_testing_disabled",
     Severity.MEDIUM, "Rule testing disabled since baseline",
     "Restore CI rule validation.", "CWE-754", "T1562.001"),
)

_DIFF_INDICATORS: Tuple[Tuple[str, str, Severity, str, str, str,
                              str], ...] = (
    ("broad_rule", "diff.broad_rule_indicator_appeared",
     Severity.HIGH, "Overly broad rule indicator appeared",
     "Constrain the rule.", "CWE-185", "T1562.001"),
    ("disabled_critical",
     "diff.disabled_critical_coverage_appeared",
     Severity.HIGH, "Disabled critical coverage appeared",
     "Re-enable or replace the critical detection.",
     "CWE-778", "T1562.001"),
    ("high_fp", "diff.high_fp_indicator_appeared",
     Severity.HIGH, "High false-positive indicator appeared",
     "Tune or retire the noisy rule.", "CWE-754", "T1562.001"),
    ("auto_close", "diff.auto_close_indicator_appeared",
     Severity.HIGH, "Alert auto-close indicator appeared",
     "Require analyst review for high/critical alerts.",
     "CWE-754", "T1562.001"),
)


def analyze_detection_differential(baseline: Any, current: Any
                                   ) -> Tuple[List[Finding],
                                              Dict[str, Any]]:
    """Snapshot differential between two detection-system
    corpora.  Regressions only: identical snapshots and
    improvements are quiet (twin controls)."""
    base_systems, base_events = _split_corpus(baseline, ())
    cur_systems, cur_events = _split_corpus(current, ())
    base_by_key = {s["key"]: s for s in base_systems}
    c = _Collector()
    for cur in cur_systems:
        base = base_by_key.get(cur["key"])
        if base is None:
            continue
        subject = f"system:{cur['key']}"
        for field, check, sev, title, fix, cwe, attack in \
                _DIFF_POSTURE:
            if base[field] is True and cur[field] is False:
                c.add(sev, check, f"{title} in {cur['name']}",
                      "Detection posture regressed between "
                      "snapshots. Provided data only; nothing "
                      "was connected to or probed.",
                      subject=subject,
                      evidence=f"system={cur['name']} "
                               f"{field}=disabled",
                      remediation=fix, cwe=cwe, attack=attack)
        if base["retention_days"] is not None and \
                cur["retention_days"] is not None and \
                base["retention_days"] >= RETENTION_MIN_DAYS and \
                cur["retention_days"] < RETENTION_MIN_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.retention_crossed_threshold",
                  f"Retention crossed threshold in {cur['name']}",
                  "Retention fell below ninety days between "
                  "snapshots.",
                  subject=subject,
                  evidence=f"system={cur['name']} "
                           f"retention_days="
                           f"{int(cur['retention_days'])}",
                  remediation="Restore retention to at least "
                              "90 days.",
                  cwe="CWE-778", attack="T1070")
        if base["ingest_lag_minutes"] is not None and \
                cur["ingest_lag_minutes"] is not None and \
                base["ingest_lag_minutes"] <= \
                INGEST_LAG_MAX_MINUTES and \
                cur["ingest_lag_minutes"] > \
                INGEST_LAG_MAX_MINUTES:
            c.add(Severity.MEDIUM,
                  "diff.ingest_lag_crossed_threshold",
                  f"Ingest lag crossed threshold in {cur['name']}",
                  "Ingestion lag crossed sixty minutes "
                  "between snapshots; alerting is delayed.",
                  subject=subject,
                  evidence=f"system={cur['name']} "
                           f"ingest_lag_minutes="
                           f"{int(cur['ingest_lag_minutes'])}",
                  remediation="Fix pipeline backpressure.",
                  cwe="CWE-778", attack="T1562.001")
        if base["drop_rate_percent"] is not None and \
                cur["drop_rate_percent"] is not None and \
                base["drop_rate_percent"] <= \
                DROP_RATE_MAX_PERCENT and \
                cur["drop_rate_percent"] > \
                DROP_RATE_MAX_PERCENT:
            c.add(Severity.HIGH,
                  "diff.drop_rate_crossed_threshold",
                  f"Drop rate crossed threshold in {cur['name']}",
                  "Event drop rate crossed five percent "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"system={cur['name']} "
                           f"drop_rate_percent="
                           f"{cur['drop_rate_percent']:.1f}",
                  remediation="Add collector capacity.",
                  cwe="CWE-778", attack="T1562.001")
        if cur["prod"]:
            for family, check, sev, title, fix, cwe, attack in \
                    _DIFF_INDICATORS:
                if cur["indicators"][family] and \
                        not base["indicators"][family]:
                    c.add(sev, check, f"{title} in {cur['name']}",
                          "A rule/alert indicator absent from "
                          "the baseline export appears in the "
                          "current one. Provided data only, "
                          "never VERIFIED.",
                          subject=subject,
                          evidence=f"system={cur['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack)
        if base["sensor_known"] and not base["sensor_eol"] \
                and cur["sensor_eol"]:
            c.add(Severity.HIGH, "diff.sensor_support_ended",
                  f"Sensor support ended for {cur['name']}",
                  "The sensor/agent crossed end of support "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"system={cur['name']} sensor=eol",
                  remediation="Upgrade or replace the sensor.",
                  cwe="CWE-1104", attack="T1562.001")
        base_owned = bool(base["owner"]) and \
            base["owner_status"] not in _TERMINATED
        cur_unowned = (cur["owner_present"] and not cur["owner"]) \
            or cur["owner_status"] in _TERMINATED
        if base_owned and cur_unowned:
            c.add(Severity.MEDIUM,
                  "diff.system_became_ownerless_or_terminated",
                  f"System became ownerless in {cur['name']}",
                  "System ownership was lost or its owner "
                  "left between snapshots.",
                  subject=subject,
                  evidence=f"system={cur['name']} "
                           f"owner_status={cur['owner_status']}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862", attack="T1098")
        if cur["decommissioned"] and base["enabled"] is False and \
                cur["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_system_newly_enabled",
                  f"Decommissioned system newly enabled "
                  f"{cur['name']}",
                  "A decommissioned system resumed alerting "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"system={cur['name']} enabled=true",
                  remediation="Disable or un-archive with owner "
                              "and baseline.",
                  cwe="CWE-862", attack="T1078")
        if base["review_days"] is not None and \
                cur["review_days"] is not None and \
                base["review_days"] <= REVIEW_STALE_DAYS and \
                cur["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.review_staleness_crossed_threshold",
                  f"Review staleness crossed threshold in "
                  f"{cur['name']}",
                  "Detection review age crossed one year "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"system={cur['name']} "
                           f"review_days={int(cur['review_days'])}",
                  remediation="Run the detection-coverage "
                              "review.",
                  cwe="CWE-778", attack="T1562.001")

    base_shared = set(_shared_fps(base_systems,
                                  "credential_fps"))
    for fp, holders in _shared_fps(cur_systems,
                                   "credential_fps").items():
        if fp in base_shared:
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.HIGH,
              "diff.credential_fingerprint_newly_shared",
              "Credential fingerprint newly shared across "
              "systems " + ", ".join(names[:4]),
              "A sensor credential fingerprint became shared "
              "between snapshots. Fingerprints only; no "
              "credential value was read.",
              subject="systems:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="systems=" + ",".join(names[:6]),
              remediation="One credential per system; rotate.",
              cwe="CWE-798", attack="T1552")

    base_shadow = {e["key"] for e in _shadow_events(
        base_systems, base_events)}
    for event in _shadow_events(cur_systems, cur_events):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_alert_source",
              f"New shadow alert source {event['source']}",
              "Alert aggregates for a system absent from "
              "the corpus appeared since baseline: a shadow "
              "sensor or unregistered pipeline. Aggregates "
              "are provided data, not live collection.",
              subject=f"system:{event['key']}",
              evidence=f"system={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the system or remove it.",
              cwe="CWE-862", attack="T1078")

    inventory = _inventory(cur_systems, cur_events)
    inventory["baseline_systems"] = len(base_systems)
    inventory["baseline_events"] = len(base_events)
    return c.findings, inventory
