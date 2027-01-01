"""Forensics corpus discovery + snapshot differential (Wave 27 D4).

Single-bundle analysis (``app.forensics``) scores one set of logs,
events and artifact listings in isolation.  Dedicated DFIR /
evidence-management platforms also answer two cross-source
questions, offline, from data the operator already holds
(evidence-source snapshot exports -- source/host, environment,
owner, audit/forwarding/retention/clock/integrity/encryption/
tamper posture, process/command-line/script-block logging,
collector support state, credential and indicator fingerprints
and the log/event/artifact export itself -- plus event
aggregates):

* **Discovery** -- given a corpus of source snapshots plus
  event aggregates, discover the source/credential/indicator
  graph inside it.  Each source's export is run through the real
  base analyzer (``app.forensics.analyze_forensics``), then
  correlated across the corpus: audit logging, central
  forwarding, integrity chaining, evidence encryption, tamper
  protection, process/command-line/script-block logging off,
  short retention and large clock skew in prod sources, log-
  cleared / auth-compromise / persistence / credential-access /
  artifact-tampering indicators in prod sources, end-of-life
  collectors and silent or stale-reviewed critical sources,
  credential fingerprints shared across sources (and between
  prod and non-prod), indicator fingerprints shared across
  sources, collection-policy drift outliers, ownerless/
  terminated-owner/decommissioned-but-enabled sources,
  duplicate identities, and event aggregates for unknown
  sources or recording a cleared log.
* **Differential** -- given baseline and current snapshots,
  prove what regressed: audit/forwarding/integrity/encryption/
  tamper/process/command-line/script-block logging lost,
  retention or clock skew crossing threshold, compromise
  indicators appearing, collector support ending, credentials
  newly shared, owners lost, decommissioned sources newly
  enabled, review staleness crossing threshold and new shadow
  event sources.  Identical snapshots and improvements produce
  no findings (twin controls).

Nothing is collected, fetched, probed or executed; no memory or
disk image is read.  Credential values are never read (only
operator-supplied fingerprints match).  Findings are static
observations at POSSIBLE confidence (``tier="observed"``),
never VERIFIED -- event aggregates are provided data, not live
collection by this lane.  Absence findings require explicit
fields: a partial export that omits audit, forwarding or owner
settings invents nothing.  Discovery is corpus-seeded offline
by design: it finds relationships inside supplied snapshots/
events, it does not crawl hosts or a SIEM, and a source absent
from the supplied corpus is invisible to it.  That limit is
published in ``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

FORENSICS_INTEL_VERSION = "2027-01-01.1"
MAX_SOURCES = 500
MAX_EVENTS = 20000
REVIEW_STALE_DAYS = 365
RETENTION_MIN_DAYS = 90
CLOCK_SKEW_MAX_SECONDS = 300
SILENT_MAX_DAYS = 14

CHECK_IDS: Tuple[str, ...] = (
    "forensics.discovery.audit_logging_disabled_prod_source",
    "forensics.discovery.log_forwarding_disabled_prod_source",
    "forensics.discovery.short_retention_prod_source",
    "forensics.discovery.clock_skew_prod_source",
    "forensics.discovery.integrity_chain_disabled_prod_source",
    "forensics.discovery.evidence_encryption_disabled_prod_source",
    "forensics.discovery.tamper_protection_disabled_prod_source",
    "forensics.discovery.process_logging_disabled_prod_source",
    "forensics.discovery.commandline_logging_disabled_prod_source",
    "forensics.discovery.scriptblock_logging_disabled_prod_source",
    "forensics.discovery.log_cleared_prod_source",
    "forensics.discovery.auth_compromise_indicator_prod_source",
    "forensics.discovery.persistence_indicator_prod_source",
    "forensics.discovery.credential_access_indicator_prod_source",
    "forensics.discovery.artifact_tampering_indicator_prod_source",
    "forensics.discovery.collector_eol_critical_source",
    "forensics.discovery.credential_fingerprint_shared_across_sources",
    "forensics.discovery.credential_fingerprint_shared_prod_nonprod",
    "forensics.discovery.indicator_fingerprint_shared_across_sources",
    "forensics.discovery.policy_drift_outlier",
    "forensics.discovery.ownerless_prod_source",
    "forensics.discovery.terminated_owner_active_source",
    "forensics.discovery.decommissioned_source_still_enabled",
    "forensics.discovery.duplicate_source_identity",
    "forensics.discovery.stale_review_critical_source",
    "forensics.discovery.silent_critical_source",
    "forensics.discovery.event_unknown_source",
    "forensics.discovery.event_log_cleared_aggregate",
    "forensics.diff.audit_logging_disabled",
    "forensics.diff.log_forwarding_lost",
    "forensics.diff.retention_crossed_threshold",
    "forensics.diff.clock_skew_introduced",
    "forensics.diff.integrity_chain_disabled",
    "forensics.diff.evidence_encryption_disabled",
    "forensics.diff.tamper_protection_disabled",
    "forensics.diff.process_logging_disabled",
    "forensics.diff.commandline_logging_disabled",
    "forensics.diff.scriptblock_logging_disabled",
    "forensics.diff.log_cleared_appeared_prod",
    "forensics.diff.auth_compromise_indicator_appeared",
    "forensics.diff.persistence_indicator_appeared",
    "forensics.diff.credential_access_indicator_appeared",
    "forensics.diff.collector_support_ended",
    "forensics.diff.credential_fingerprint_newly_shared",
    "forensics.diff.source_became_ownerless_or_terminated",
    "forensics.diff.decommissioned_source_newly_enabled",
    "forensics.diff.review_staleness_crossed_threshold",
    "forensics.diff.new_shadow_event_source",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful event statuses, collector
# end-of-life states, base-analyzer indicator kind families, and
# first-party source prefixes whose events are expected even when
# a source registry export omits them (collectors / forwarders).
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
            "detected", "permitted", "active"}
_FAILED = {"failed", "failure", "denied", "rejected", "error",
           "blocked", "prevented"}
_COLLECTOR_EOL = {"eol", "endoflife", "unsupported", "endofsale",
                  "endofsupport", "discontinued"}
KNOWN_SOURCE_PREFIXES = (
    "collector-", "collector_", "forwarder-", "siem-", "sensor-",
    "monitoring-", "canary-", "agent-", "log-aggregator-",
)
_BASE_INDICATORS: Dict[str, Set[str]] = {
    "log_cleared": {"log-cleared", "evtx-log-cleared",
                    "corr-log-cleared-after-activity"},
    "auth_compromise": {"auth-success-after-failures",
                        "scanner-then-auth-success",
                        "impossible-travel", "rapid-country-change",
                        "corr-auth-fail-then-priv-esc"},
    "persistence": {"corr-exec-then-persistence",
                    "autorun-suspicious-command",
                    "autorun-user-writable",
                    "evtx-service-installed",
                    "evtx-scheduled-task-created"},
    "credential_access": {"evtx-process-access-lsass"},
    "artifact_tampering": {"artifact-timestomp-indicator",
                           "artifact-masquerade-name",
                           "artifact-double-extension",
                           "artifact-unicode-spoof-name"},
}


def _known_source(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SOURCE_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="forensics", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id,
                  "forensics_kind": check_id,
                  "lane": "forensics",
                  "mode_lane": "forensics",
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
        check_id = f"forensics.{check}"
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
        return float(str(value).strip())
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
    (shortest retention, largest skew/staleness/silence)."""
    values = [v for v in (_num(src.get(k)) for k in keys)
              if v is not None]
    if not values:
        return None
    if mode == "min":
        return min(values)
    if mode == "absmax":
        return max(values, key=abs)
    return max(values)


_BUNDLE_KEYS = ("forensics_corpus", "source_snapshots",
                "evidence_sources", "event_aggregates",
                "source_events", "baseline_snapshot",
                "current_snapshot")


def _export_of(raw: Dict[str, Any]) -> Optional[Any]:
    for key in ("export", "evidence_export", "forensics_export",
                "artifact", "bundle"):
        value = raw.get(key)
        if isinstance(value, (dict, list, str)) and value:
            return value
    return None


def _base_kinds(raw: Dict[str, Any]) -> Set[str]:
    """Run the real base analyzer over the nested log/event/
    artifact export."""
    export = _export_of(raw)
    if not export:
        return set()
    if isinstance(export, dict):
        export = {k: v for k, v in export.items()
                  if k not in _BUNDLE_KEYS}
        if not export:
            return set()
    from .forensics import analyze_forensics
    kinds: Set[str] = set()
    try:
        for finding in analyze_forensics(export).findings:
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


def _normalise_source(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "collection", "logging",
                  "evidence", "collector", "policy")
    name = str(_first(src, "source", "name", "host", "hostname",
                      "source_id", "id") or "unnamed-source")
    source_id = str(_first(src, "source_id", "id", "guid") or name)
    env = _norm_token(_first(src, "environment", "env", "tier"))
    criticality = _norm_token(_first(src, "criticality",
                                     "classification"))
    status = _norm_token(_first(src, "status", "state",
                                "lifecycle"))
    owner_present = "owner" in src or "owner_team" in src
    owner = str(_first(src, "owner", "owner_team") or "")
    retention = _num_worst(src, ("retention_days",
                                 "log_retention_days",
                                 "evidence_retention_days"), "min")
    skew = _num_worst(src, ("clock_skew_seconds",
                            "time_skew_seconds",
                            "clock_offset_seconds"), "absmax")
    minutes = _num_worst(src, ("clock_skew_minutes",
                               "time_skew_minutes"), "absmax")
    if minutes is not None and (skew is None or
                                abs(minutes * 60) > abs(skew)):
        skew = minutes * 60
    support_days = _num(_first(src, "support_days_remaining",
                               "collector_support_days_remaining",
                               "agent_support_days_remaining"))
    collector_state = _norm_token(_first(
        src, "collector_status", "agent_status", "support_status",
        "collector_support"))
    collector_eol = (
        collector_state in _COLLECTOR_EOL
        or (support_days is not None and support_days < 0)
        or _flag(src, ("collector_eol", "agent_eol")) is True)
    collector_known = bool(collector_state) or \
        support_days is not None or \
        _flag(src, ("collector_eol", "agent_eol")) is not None
    kinds = _base_kinds(raw)
    indicators: Dict[str, bool] = {}
    flag_keys = {
        "log_cleared": ("log_cleared", "audit_log_cleared"),
        "auth_compromise": ("auth_compromise_indicator",
                            "compromise_indicator",
                            "success_after_failures"),
        "persistence": ("persistence_indicator",
                        "persistence_detected"),
        "credential_access": ("credential_access_indicator",
                              "lsass_access", "lsass_access_detected"),
        "artifact_tampering": ("artifact_tampering_indicator",
                               "timestomp_indicator",
                               "timestomping_detected"),
    }
    for family, base_kinds in _BASE_INDICATORS.items():
        indicators[family] = bool(kinds & base_kinds) or \
            _flag(src, flag_keys[family]) is True
    return {
        "name": name, "id": source_id,
        "key": source_id.lower(),
        "env": env, "criticality": criticality, "status": status,
        "prod": env in _PROD,
        "nonprod": env in _NONPROD,
        "critical": criticality in _CRITICALITY or env in _PROD,
        "decommissioned": status in _DECOMMISSIONED,
        "owner": owner, "owner_present": owner_present,
        "owner_status": _norm_token(_first(src, "owner_status")),
        "enabled": _flag(src, ("enabled", "collecting",
                               "agent_enabled", "collector_enabled")),
        "audit": _flag(src, ("audit_logging", "audit_enabled",
                             "logging_enabled",
                             "audit_policy_enabled"),
                       ("audit_logging_disabled",
                        "audit_disabled", "logging_disabled")),
        "forwarding": _flag(src, ("log_forwarding",
                                  "forwarding_enabled",
                                  "central_collection",
                                  "siem_forwarding"),
                            ("forwarding_disabled",
                             "log_forwarding_disabled")),
        "retention_days": retention,
        "clock_skew_seconds": skew,
        "integrity": _flag(src, ("integrity_chain",
                                 "hash_chain_enabled", "log_signing",
                                 "integrity_protection",
                                 "integrity_chain_enabled"),
                           ("integrity_disabled",
                            "integrity_chain_disabled")),
        "encryption": _flag(src, ("encryption_at_rest",
                                  "evidence_encryption",
                                  "encrypted_at_rest",
                                  "evidence_encrypted"),
                            ("encryption_disabled",
                             "evidence_unencrypted")),
        "tamper": _flag(src, ("tamper_protection",
                              "tamper_protection_enabled"),
                        ("tamper_protection_disabled",)),
        "process_logging": _flag(
            src, ("process_creation_logging", "process_logging",
                  "sysmon_enabled", "process_creation_enabled"),
            ("process_logging_disabled",
             "process_creation_logging_disabled")),
        "commandline": _flag(
            src, ("command_line_logging", "process_command_line",
                  "commandline_included", "command_line_included"),
            ("commandline_logging_disabled",
             "command_line_logging_disabled")),
        "scriptblock": _flag(
            src, ("scriptblock_logging",
                  "powershell_scriptblock_logging",
                  "script_block_logging"),
            ("scriptblock_logging_disabled",
             "script_block_logging_disabled")),
        "collector_eol": collector_eol,
        "collector_known": collector_known,
        "review_days": _num_worst(
            src, ("last_review_days_ago", "review_days_ago",
                  "last_forensics_review_days_ago"), "max"),
        "silent_days": _num_worst(
            src, ("last_event_days_ago", "silent_days",
                  "days_since_last_event", "last_seen_days_ago"),
            "max"),
        "policy_group": str(_first(src, "policy_group",
                                   "collection_policy", "policy")
                            or ""),
        "credential_fps": _fingerprints(
            src, "credential_fingerprints",
            "collector_credential_fingerprints",
            "key_fingerprints", "fingerprints"),
        "indicator_fps": _fingerprints(
            src, "indicator_fingerprints", "ioc_fingerprints",
            "indicator_hashes"),
        "indicators": indicators,
        "base_kinds": kinds,
    }


def _normalise_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "source", "host", "hostname",
                      "source_id", "name") or "")
    status = _norm_token(_first(raw, "status", "outcome",
                                "result"))
    kind = _norm_token(_first(raw, "kind", "event", "event_type",
                              "type", "action"))
    return {"source": name, "key": name.lower(), "status": status,
            "kind": kind,
            "successful": status in _SUCCESS or not status,
            "failed": status in _FAILED}


_SOURCE_KEYS = ("forensics_corpus", "source_snapshots",
                "evidence_sources", "sources", "hosts")
_EVENT_KEYS = ("event_aggregates", "source_events",
               "forensic_event_aggregates", "events")


def _split_corpus(corpus: Any, events: Sequence[Any]
                  ) -> Tuple[List[Dict[str, Any]],
                             List[Dict[str, Any]]]:
    raw_sources: List[Dict[str, Any]] = []
    raw_events: List[Dict[str, Any]] = _dicts(list(events or ()))
    if isinstance(corpus, dict):
        for key in _SOURCE_KEYS:
            if corpus.get(key):
                raw_sources = _dicts(corpus[key])
                break
        if not raw_events:
            for key in _EVENT_KEYS:
                if corpus.get(key):
                    raw_events = _dicts(corpus[key])
                    break
    elif isinstance(corpus, (list, tuple)):
        raw_sources = _dicts(list(corpus))
    sources = [_normalise_source(s)
               for s in raw_sources[:MAX_SOURCES]]
    normalised_events = [_normalise_event(e)
                         for e in raw_events[:MAX_EVENTS]]
    return sources, normalised_events


def _inventory(sources: List[Dict[str, Any]],
               events: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "sources": len(sources),
        "events": len(events),
        "prod_sources": sum(1 for s in sources if s["prod"]),
        "critical_sources": sum(1 for s in sources if s["critical"]),
        "corpus_seeded_offline": True,
        "provided_data_only": True,
        "intel_version": FORENSICS_INTEL_VERSION,
    }


def _shared_fps(sources: List[Dict[str, Any]], field: str
                ) -> Dict[str, List[Dict[str, Any]]]:
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for source in sources:
        for fp in source[field]:
            if source not in by_fp[fp]:
                by_fp[fp].append(source)
    return {fp: holders for fp, holders in by_fp.items()
            if len({h["key"] for h in holders}) >= 2}


def _shadow_events(sources: List[Dict[str, Any]],
                   events: List[Dict[str, Any]]
                   ) -> List[Dict[str, Any]]:
    known = {s["name"].lower() for s in sources} | \
        {s["id"].lower() for s in sources}
    return [e for e in events
            if e["source"] and e["successful"] and not e["failed"]
            and e["key"] not in known
            and not _known_source(e["source"])]


# (field, discovery check, severity, title, remediation, cwe, attack)
_POSTURE: Tuple[Tuple[str, str, Severity, str, str, str, str], ...] = (
    ("audit", "discovery.audit_logging_disabled_prod_source",
     Severity.HIGH, "Audit logging disabled in prod source",
     "Enable audit logging on the source.", "CWE-778", "T1562.001"),
    ("forwarding", "discovery.log_forwarding_disabled_prod_source",
     Severity.HIGH, "Log forwarding disabled in prod source",
     "Forward logs to central collection.", "CWE-778", "T1562.001"),
    ("integrity", "discovery.integrity_chain_disabled_prod_source",
     Severity.MEDIUM, "Integrity chain disabled in prod source",
     "Enable hash-chaining/signing of evidence.", "CWE-778",
     "T1562.001"),
    ("encryption",
     "discovery.evidence_encryption_disabled_prod_source",
     Severity.MEDIUM, "Evidence encryption disabled in prod source",
     "Encrypt evidence at rest.", "CWE-311", "T1005"),
    ("tamper", "discovery.tamper_protection_disabled_prod_source",
     Severity.HIGH, "Tamper protection disabled in prod source",
     "Enable collector tamper protection.", "CWE-778", "T1562.001"),
    ("process_logging",
     "discovery.process_logging_disabled_prod_source",
     Severity.MEDIUM, "Process logging disabled in prod source",
     "Enable process-creation logging.", "CWE-778", "T1562.001"),
    ("commandline",
     "discovery.commandline_logging_disabled_prod_source",
     Severity.MEDIUM,
     "Command-line logging disabled in prod source",
     "Include command lines in process events.", "CWE-778",
     "T1562.001"),
    ("scriptblock",
     "discovery.scriptblock_logging_disabled_prod_source",
     Severity.MEDIUM,
     "Script-block logging disabled in prod source",
     "Enable PowerShell script-block logging.", "CWE-778",
     "T1562.001"),
)

_INDICATOR_CHECKS: Tuple[Tuple[str, str, Severity, str, str, str,
                               str], ...] = (
    ("log_cleared", "discovery.log_cleared_prod_source",
     Severity.HIGH, "Log cleared in prod source",
     "Investigate the cleared log; preserve remaining evidence.",
     "CWE-778", "T1070.001"),
    ("auth_compromise",
     "discovery.auth_compromise_indicator_prod_source",
     Severity.HIGH, "Auth compromise indicator in prod source",
     "Investigate the account and source host.", "CWE-287",
     "T1078"),
    ("persistence", "discovery.persistence_indicator_prod_source",
     Severity.HIGH, "Persistence indicator in prod source",
     "Remove the persistence mechanism and hunt siblings.",
     "CWE-862", "T1547"),
    ("credential_access",
     "discovery.credential_access_indicator_prod_source",
     Severity.CRITICAL,
     "Credential-access indicator in prod source",
     "Isolate the host and rotate exposed credentials.",
     "CWE-522", "T1003.001"),
    ("artifact_tampering",
     "discovery.artifact_tampering_indicator_prod_source",
     Severity.MEDIUM,
     "Artifact tampering indicator in prod source",
     "Quarantine the artifact and verify its provenance.",
     "CWE-345", "T1070.006"),
)


def discover_forensics_corpus(corpus: Any, *,
                              events: Sequence[Any] = ()
                              ) -> Tuple[List[Finding],
                                         Dict[str, Any]]:
    """Corpus discovery over evidence-source snapshots + event
    aggregates (corpus-seeded offline, provided data only)."""
    sources, normalised_events = _split_corpus(corpus, events)
    c = _Collector()
    for s in sources:
        subject = f"source:{s['key']}"
        active = not s["decommissioned"] or s["enabled"] is True
        if s["prod"] and active:
            for field, check, sev, title, fix, cwe, attack in \
                    _POSTURE:
                if s[field] is False:
                    c.add(sev, check, f"{title} {s['name']}",
                          "Explicit posture export states the "
                          "control is off on a production evidence "
                          "source. Provided data only; nothing was "
                          "collected or probed.",
                          subject=subject,
                          evidence=f"source={s['name']} "
                                   f"{field}=disabled",
                          remediation=fix, cwe=cwe, attack=attack)
            if s["retention_days"] is not None and \
                    s["retention_days"] < RETENTION_MIN_DAYS:
                c.add(Severity.MEDIUM,
                      "discovery.short_retention_prod_source",
                      f"Short retention in prod source {s['name']}",
                      "Evidence retention is below ninety days "
                      "on a production source, so older activity "
                      "is unrecoverable from this source.",
                      subject=subject,
                      evidence=f"source={s['name']} "
                               f"retention_days="
                               f"{int(s['retention_days'])}",
                      remediation="Retain evidence at least "
                                  "90 days (longer if critical).",
                      cwe="CWE-778", attack="T1070")
            if s["clock_skew_seconds"] is not None and \
                    abs(s["clock_skew_seconds"]) > \
                    CLOCK_SKEW_MAX_SECONDS:
                c.add(Severity.MEDIUM,
                      "discovery.clock_skew_prod_source",
                      f"Clock skew in prod source {s['name']}",
                      "Source clock skew exceeds five minutes, "
                      "so cross-source timelines from it cannot "
                      "be trusted at face value.",
                      subject=subject,
                      evidence=f"source={s['name']} "
                               f"skew_seconds="
                               f"{int(s['clock_skew_seconds'])}",
                      remediation="Sync the source clock (NTP) "
                                  "and record the offset.",
                      cwe="CWE-778", attack="T1070.006")
            for family, check, sev, title, fix, cwe, attack in \
                    _INDICATOR_CHECKS:
                if s["indicators"][family]:
                    c.add(sev, check, f"{title} {s['name']}",
                          "The source export (run through the "
                          "base forensics analyzer) or its "
                          "explicit indicator flags record this "
                          "activity on a production source. "
                          "Provided data only, never VERIFIED.",
                          subject=subject,
                          evidence=f"source={s['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack)
            if s["owner_present"] and not s["owner"]:
                c.add(Severity.MEDIUM,
                      "discovery.ownerless_prod_source",
                      f"Prod source has no owner {s['name']}",
                      "Production evidence source with an "
                      "explicitly empty owner: nobody is "
                      "accountable for its collection health.",
                      subject=subject,
                      evidence=f"source={s['name']} owner=",
                      remediation="Assign an owning team or "
                                  "decommission the source.",
                      cwe="CWE-862", attack="T1078")
        if s["critical"] and active and s["collector_eol"]:
            c.add(Severity.HIGH,
                  "discovery.collector_eol_critical_source",
                  f"End-of-life collector in critical source "
                  f"{s['name']}",
                  "The collector/agent on a critical source is "
                  "past vendor support, so collection gaps and "
                  "parser drift will go unpatched.",
                  subject=subject,
                  evidence=f"source={s['name']} collector=eol",
                  remediation="Upgrade or replace the collector.",
                  cwe="CWE-1104", attack="T1562.001")
        if not s["decommissioned"] and \
                s["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_source",
                  f"Active source owned by terminated holder "
                  f"{s['name']}",
                  "Active evidence source whose owner has "
                  "left: collection health and credential "
                  "custody are unowned in practice.",
                  subject=subject,
                  evidence=f"source={s['name']} "
                           f"owner_status={s['owner_status']}",
                  remediation="Reassign ownership; rotate "
                              "collector credentials.",
                  cwe="CWE-613", attack="T1078")
        if s["decommissioned"] and s["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_source_still_enabled",
                  f"Decommissioned source still enabled "
                  f"{s['name']}",
                  "Decommissioned evidence source still "
                  "collecting/forwarding: stale evidence and "
                  "an unowned credential remain live.",
                  subject=subject,
                  evidence=f"source={s['name']} "
                           f"status={s['status']} enabled=true",
                  remediation="Disable collection or un-archive "
                              "with owner and baseline.",
                  cwe="CWE-862", attack="T1078")
        if s["critical"] and active and \
                s["review_days"] is not None and \
                s["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_review_critical_source",
                  f"Stale forensics review in critical source "
                  f"{s['name']}",
                  "Critical source not reviewed for over a "
                  "year: coverage and retention assumptions "
                  "are unverified.",
                  subject=subject,
                  evidence=f"source={s['name']} "
                           f"review_days={int(s['review_days'])}",
                  remediation="Run the collection-coverage "
                              "review.",
                  cwe="CWE-778", attack="T1562.001")
        if s["critical"] and not s["decommissioned"] and \
                s["silent_days"] is not None and \
                s["silent_days"] > SILENT_MAX_DAYS:
            c.add(Severity.HIGH,
                  "discovery.silent_critical_source",
                  f"Silent critical source {s['name']}",
                  "Critical source has produced no events for "
                  "over two weeks: collection may be broken "
                  "or suppressed, and the gap is itself "
                  "evidence loss.",
                  subject=subject,
                  evidence=f"source={s['name']} "
                           f"silent_days={int(s['silent_days'])}",
                  remediation="Restore collection and account "
                              "for the gap.",
                  cwe="CWE-778", attack="T1562.001")

    for fp, holders in _shared_fps(sources, "credential_fps").items():
        names = sorted(h["name"] for h in holders)
        subject = "sources:" + ",".join(
            sorted(h["key"] for h in holders))
        c.add(Severity.HIGH,
              "discovery.credential_fingerprint_shared_across_sources",
              "Credential fingerprint shared across sources "
              + ", ".join(names[:4]),
              "One collector credential fingerprint appears on "
              "multiple evidence sources: compromise of one "
              "source impersonates collection from the others. "
              "Fingerprints only; no credential value was read.",
              subject=subject,
              evidence="sources=" + ",".join(names[:6]),
              remediation="One credential per source; rotate.",
              cwe="CWE-798", attack="T1552")
        if any(h["prod"] for h in holders) and \
                any(h["nonprod"] for h in holders):
            c.add(Severity.HIGH,
                  "discovery.credential_fingerprint_shared_prod_nonprod",
                  "Prod credential fingerprint also in non-prod "
                  "source " + ", ".join(names[:4]),
                  "A production collector credential "
                  "fingerprint also appears on a non-prod "
                  "source, bridging the trust boundary.",
                  subject=subject,
                  evidence="sources=" + ",".join(names[:6]),
                  remediation="Separate prod/non-prod "
                              "credentials; rotate.",
                  cwe="CWE-798", attack="T1552")

    for fp, holders in _shared_fps(sources, "indicator_fps").items():
        if not any(h["prod"] for h in holders):
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.MEDIUM,
              "discovery.indicator_fingerprint_shared_across_sources",
              "Indicator fingerprint shared across sources "
              + ", ".join(names[:4]),
              "The same indicator fingerprint was recorded by "
              "multiple sources including a production one: "
              "one campaign or one shared artifact, not "
              "isolated noise. Fingerprints only.",
              subject="sources:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="sources=" + ",".join(names[:6]),
              remediation="Correlate the sources into one "
                          "investigation.",
              cwe="CWE-778", attack="T1071")

    by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for s in sources:
        by_id[s["id"].lower()].append(s)
    for source_id, holders in by_id.items():
        if len({h["name"].lower() for h in holders}) >= 2:
            c.add(Severity.MEDIUM,
                  "discovery.duplicate_source_identity",
                  f"Duplicate source identity {source_id}",
                  "Two registry records share one source "
                  "identity under different names, so evidence "
                  "attribution between them is ambiguous.",
                  subject=f"source-id:{source_id}",
                  evidence="sources=" + ",".join(
                      sorted(h["name"] for h in holders)[:6]),
                  remediation="Reconcile duplicate registry "
                              "records.",
                  cwe="CWE-1059", attack="T1036")

    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for s in sources:
        if s["policy_group"]:
            groups[s["policy_group"]].append(s)
    for group, members in groups.items():
        if len(members) < 4:
            continue
        tuples = {}
        for s in members:
            retention = s["retention_days"]
            tuples[s["key"]] = (
                s["audit"], s["forwarding"], s["integrity"],
                s["process_logging"],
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
                      f"Collection policy drift outlier source "
                      f"{s['name']}",
                      "Source diverges from the collection "
                      "policy shared by the rest of its group "
                      "(audit/forwarding/integrity/process/"
                      "retention tuple).",
                      subject=f"source:{s['key']}",
                      evidence=f"source={s['name']} "
                               f"policy_group={group}",
                      remediation="Re-apply the group "
                                  "collection baseline.",
                      cwe="CWE-778", attack="T1562.001")

    for event in _shadow_events(sources, normalised_events):
        c.add(Severity.HIGH, "discovery.event_unknown_source",
              f"Event aggregate for unknown source "
              f"{event['source']}",
              "Successful event aggregates reference a source "
              "absent from the corpus: a shadow collector or "
              "unregistered host. Aggregates are provided "
              "data, not live collection.",
              subject=f"source:{event['key']}",
              evidence=f"source={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the source or remove it.",
              cwe="CWE-862", attack="T1078")
    for event in normalised_events:
        if event["kind"] in ("logcleared", "auditlogcleared",
                             "logclear", "clearlog") and \
                event["successful"] and not event["failed"]:
            c.add(Severity.HIGH,
                  "discovery.event_log_cleared_aggregate",
                  f"Log-cleared event aggregate for "
                  f"{event['source'] or 'unknown source'}",
                  "Event aggregates record a cleared audit "
                  "log. Aggregates are provided data, not "
                  "live collection.",
                  subject=f"source:{event['key']}",
                  evidence=f"source={event['source']} "
                           f"kind={event['kind']}",
                  remediation="Investigate who cleared the log "
                              "and preserve remaining evidence.",
                  cwe="CWE-778", attack="T1070.001")

    return c.findings, _inventory(sources, normalised_events)


_DIFF_POSTURE: Tuple[Tuple[str, str, Severity, str, str, str,
                           str], ...] = (
    ("audit", "diff.audit_logging_disabled",
     Severity.HIGH, "Audit logging disabled since baseline",
     "Re-enable audit logging.", "CWE-778", "T1562.001"),
    ("forwarding", "diff.log_forwarding_lost",
     Severity.HIGH, "Log forwarding lost since baseline",
     "Restore central forwarding.", "CWE-778", "T1562.001"),
    ("integrity", "diff.integrity_chain_disabled",
     Severity.MEDIUM, "Integrity chain disabled since baseline",
     "Re-enable hash-chaining/signing.", "CWE-778", "T1562.001"),
    ("encryption", "diff.evidence_encryption_disabled",
     Severity.MEDIUM,
     "Evidence encryption disabled since baseline",
     "Encrypt evidence at rest.", "CWE-311", "T1005"),
    ("tamper", "diff.tamper_protection_disabled",
     Severity.HIGH, "Tamper protection disabled since baseline",
     "Re-enable tamper protection.", "CWE-778", "T1562.001"),
    ("process_logging", "diff.process_logging_disabled",
     Severity.MEDIUM, "Process logging disabled since baseline",
     "Re-enable process-creation logging.", "CWE-778",
     "T1562.001"),
    ("commandline", "diff.commandline_logging_disabled",
     Severity.MEDIUM,
     "Command-line logging disabled since baseline",
     "Include command lines in process events.", "CWE-778",
     "T1562.001"),
    ("scriptblock", "diff.scriptblock_logging_disabled",
     Severity.MEDIUM,
     "Script-block logging disabled since baseline",
     "Re-enable script-block logging.", "CWE-778", "T1562.001"),
)

_DIFF_INDICATORS: Tuple[Tuple[str, str, Severity, str, str, str,
                              str], ...] = (
    ("log_cleared", "diff.log_cleared_appeared_prod",
     Severity.HIGH, "Log cleared appeared in prod source",
     "Investigate the cleared log.", "CWE-778", "T1070.001"),
    ("auth_compromise", "diff.auth_compromise_indicator_appeared",
     Severity.HIGH, "Auth compromise indicator appeared",
     "Investigate the account and source host.", "CWE-287",
     "T1078"),
    ("persistence", "diff.persistence_indicator_appeared",
     Severity.HIGH, "Persistence indicator appeared",
     "Remove the persistence mechanism.", "CWE-862", "T1547"),
    ("credential_access",
     "diff.credential_access_indicator_appeared",
     Severity.CRITICAL, "Credential-access indicator appeared",
     "Isolate the host and rotate credentials.", "CWE-522",
     "T1003.001"),
)


def analyze_forensics_differential(baseline: Any, current: Any
                                   ) -> Tuple[List[Finding],
                                              Dict[str, Any]]:
    """Snapshot differential between two evidence-source corpora.
    Regressions only: identical snapshots and improvements are
    quiet (twin controls)."""
    base_sources, base_events = _split_corpus(baseline, ())
    cur_sources, cur_events = _split_corpus(current, ())
    base_by_key = {s["key"]: s for s in base_sources}
    c = _Collector()
    for cur in cur_sources:
        base = base_by_key.get(cur["key"])
        if base is None:
            continue
        subject = f"source:{cur['key']}"
        for field, check, sev, title, fix, cwe, attack in \
                _DIFF_POSTURE:
            if base[field] is True and cur[field] is False:
                c.add(sev, check, f"{title} in {cur['name']}",
                      "Collection posture regressed between "
                      "snapshots. Provided data only; nothing "
                      "was collected or probed.",
                      subject=subject,
                      evidence=f"source={cur['name']} "
                               f"{field}=disabled",
                      remediation=fix, cwe=cwe, attack=attack)
        if base["retention_days"] is not None and \
                cur["retention_days"] is not None and \
                base["retention_days"] >= RETENTION_MIN_DAYS and \
                cur["retention_days"] < RETENTION_MIN_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.retention_crossed_threshold",
                  f"Retention crossed threshold in {cur['name']}",
                  "Evidence retention fell below ninety days "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"source={cur['name']} "
                           f"retention_days="
                           f"{int(cur['retention_days'])}",
                  remediation="Restore retention to at least "
                              "90 days.",
                  cwe="CWE-778", attack="T1070")
        if base["clock_skew_seconds"] is not None and \
                cur["clock_skew_seconds"] is not None and \
                abs(base["clock_skew_seconds"]) <= \
                CLOCK_SKEW_MAX_SECONDS and \
                abs(cur["clock_skew_seconds"]) > \
                CLOCK_SKEW_MAX_SECONDS:
            c.add(Severity.MEDIUM, "diff.clock_skew_introduced",
                  f"Clock skew introduced in {cur['name']}",
                  "Source clock skew crossed five minutes "
                  "between snapshots; timelines from it are "
                  "no longer directly comparable.",
                  subject=subject,
                  evidence=f"source={cur['name']} "
                           f"skew_seconds="
                           f"{int(cur['clock_skew_seconds'])}",
                  remediation="Sync the source clock (NTP).",
                  cwe="CWE-778", attack="T1070.006")
        if cur["prod"]:
            for family, check, sev, title, fix, cwe, attack in \
                    _DIFF_INDICATORS:
                if cur["indicators"][family] and \
                        not base["indicators"][family]:
                    c.add(sev, check, f"{title} in {cur['name']}",
                          "A compromise indicator absent from "
                          "the baseline export appears in the "
                          "current one. Provided data only, "
                          "never VERIFIED.",
                          subject=subject,
                          evidence=f"source={cur['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack)
        if base["collector_known"] and not base["collector_eol"] \
                and cur["collector_eol"]:
            c.add(Severity.HIGH, "diff.collector_support_ended",
                  f"Collector support ended for {cur['name']}",
                  "The collector/agent crossed end of support "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"source={cur['name']} collector=eol",
                  remediation="Upgrade or replace the collector.",
                  cwe="CWE-1104", attack="T1562.001")
        base_owned = bool(base["owner"]) and \
            base["owner_status"] not in _TERMINATED
        cur_unowned = (cur["owner_present"] and not cur["owner"]) \
            or cur["owner_status"] in _TERMINATED
        if base_owned and cur_unowned:
            c.add(Severity.MEDIUM,
                  "diff.source_became_ownerless_or_terminated",
                  f"Source became ownerless in {cur['name']}",
                  "Source ownership was lost or its owner "
                  "left between snapshots.",
                  subject=subject,
                  evidence=f"source={cur['name']} "
                           f"owner_status={cur['owner_status']}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862", attack="T1098")
        if cur["decommissioned"] and base["enabled"] is False and \
                cur["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_source_newly_enabled",
                  f"Decommissioned source newly enabled "
                  f"{cur['name']}",
                  "A decommissioned source resumed collection "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"source={cur['name']} enabled=true",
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
                  "Collection-coverage review aged past one "
                  "year between snapshots.",
                  subject=subject,
                  evidence=f"source={cur['name']} "
                           f"days={int(cur['review_days'])}",
                  remediation="Run the collection-coverage "
                              "review.",
                  cwe="CWE-778", attack="T1562.001")

    base_shared = set(_shared_fps(base_sources, "credential_fps"))
    for fp, holders in _shared_fps(cur_sources,
                                   "credential_fps").items():
        if fp in base_shared:
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.HIGH,
              "diff.credential_fingerprint_newly_shared",
              "Credential fingerprint newly shared across "
              + ", ".join(names[:4]),
              "A collector credential fingerprint became "
              "shared across sources since the baseline. "
              "Fingerprints only; no value was read.",
              subject="sources:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="sources=" + ",".join(names[:6]),
              remediation="One credential per source; rotate.",
              cwe="CWE-798", attack="T1552")

    base_shadow = {e["key"] for e in _shadow_events(base_sources,
                                                    base_events)}
    for event in _shadow_events(cur_sources, cur_events):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_event_source",
              f"New shadow event source {event['source']}",
              "Successful event aggregates for a source absent "
              "from the corpus appeared since the baseline. "
              "Aggregates are provided data, not live "
              "collection.",
              subject=f"source:{event['key']}",
              evidence=f"source={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the source or remove it.",
              cwe="CWE-862", attack="T1078")

    inventory = _inventory(cur_sources, cur_events)
    inventory["baseline_sources"] = len(base_sources)
    return c.findings, inventory
