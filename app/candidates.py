"""Candidate reconciliation queue.

Static analysis, templates, dynamic scanners and the hypothesis planner all
produce leads at different strengths.  This module merges those leads into
one typed queue so a run can say, precisely, what was confirmed, what was
discarded and what is still unresolved.  An incomplete queue is not a clean
result: CI gets a distinct exit code (6) for that state.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit

from .ledger import redact_url


STATES = (
    "queued",
    "testing",
    "exploited-or-confirmed",
    "blocked",
    "discarded",
    # Terminal: a passive observation reported at POSSIBLE/LIKELY with
    # no decisive confirmation step in the pipeline.  The scan is
    # complete; the finding stands as reported, neither confirmed nor
    # discarded, and must not make CI exit 6.
    "reported-unconfirmed",
)
INCOMPLETE_STATES = frozenset({"queued", "testing", "blocked"})
# Higher wins when several sources describe the same candidate.  Discarded is
# deliberately weakest: one refuted hypothesis must not erase a live finding.
_STATE_RANK = {
    "discarded": 0,
    "reported-unconfirmed": 1,
    "blocked": 2,
    "queued": 3,
    "testing": 4,
    "exploited-or-confirmed": 5,
}
_SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
_PASSIVE_CATEGORIES = {
    "headers", "cookies", "tech", "waf", "dns", "tls", "emails",
    "javascript", "forms", "cves", "scenarios", "network",
}

_FAMILY_ALIASES = {
    "sql": "sqli",
    "sql-injection": "sqli",
    "cross-site-scripting": "xss",
    "stored_xss": "stored-xss",
    "business": "business-logic",
    "business_logic": "business-logic",
    "bola": "idor",
    "bfla": "idor",
    "access": "header-trust",
    "templates": "template",
    "whitebox": "whitebox",
}


def normalise_family(value: Any) -> str:
    text = str(value or "").strip().lower().replace("_", "-").replace(" ", "-")
    return _FAMILY_ALIASES.get(text, text or "unknown")


def _endpoint_key(url: str, file_path: str = "", line_number: int = 0) -> str:
    if url:
        clean = redact_url(url)
        try:
            parts = urlsplit(clean)
        except ValueError:
            return clean[:512]
        names = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
        base = f"{parts.scheme}://{parts.netloc}{parts.path}" if parts.netloc else parts.path
        return base + (("?" + "&".join(names)) if names else "")
    if file_path:
        return f"{file_path}:{line_number or 0}"
    return ""


def _title_key(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (title or "").lower()).strip("-")[:120]


@dataclass
class Candidate:
    candidate_id: str
    key: Tuple[str, str, str]
    family: str
    title: str
    state: str = "queued"
    reason: str = ""
    severity: str = "INFO"
    confidence: str = "POSSIBLE"
    endpoint: str = ""
    file_path: str = ""
    line_number: int = 0
    sources: List[str] = field(default_factory=list)
    source_refs: List[str] = field(default_factory=list)
    evidence_refs: List[str] = field(default_factory=list)
    finding_titles: List[str] = field(default_factory=list)
    hypothesis_ids: List[str] = field(default_factory=list)
    template_ids: List[str] = field(default_factory=list)

    @property
    def priority(self) -> float:
        score = _SEVERITY_RANK.get(self.severity, 1) * 20.0
        score += {"VERIFIED": 15.0, "LIKELY": 10.0, "POSSIBLE": 5.0}.get(
            self.confidence, 0.0)
        score += min(10.0, len(set(self.sources)) * 2.5)
        if self.state in INCOMPLETE_STATES:
            score += 5.0
        return round(score, 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.candidate_id,
            "family": self.family,
            "title": self.title,
            "state": self.state,
            "reason": self.reason,
            "severity": self.severity,
            "confidence": self.confidence,
            "priority": self.priority,
            "endpoint": redact_url(self.endpoint) if self.endpoint else "",
            "file_path": self.file_path,
            "line_number": self.line_number,
            "sources": list(dict.fromkeys(self.sources)),
            "source_refs": list(dict.fromkeys(self.source_refs)),
            "evidence_refs": list(dict.fromkeys(self.evidence_refs)),
            "finding_titles": list(dict.fromkeys(self.finding_titles)),
            "hypothesis_ids": list(dict.fromkeys(self.hypothesis_ids)),
            "template_ids": list(dict.fromkeys(self.template_ids)),
        }


class CandidateQueue:
    """Deduplicating, state-reconciling candidate store."""

    def __init__(self) -> None:
        self._by_key: Dict[Tuple[str, str, str], Candidate] = {}
        self._seq = 0

    def add(
        self,
        *,
        family: str,
        title: str,
        state: str,
        reason: str = "",
        severity: str = "INFO",
        confidence: str = "POSSIBLE",
        endpoint: str = "",
        file_path: str = "",
        line_number: int = 0,
        source: str = "",
        source_ref: str = "",
        evidence_refs: Sequence[str] = (),
        finding_title: str = "",
        hypothesis_id: str = "",
        template_id: str = "",
        merge_key: Optional[Tuple[str, str, str]] = None,
    ) -> Candidate:
        family = normalise_family(family)
        state = state if state in STATES else "queued"
        severity = str(severity or "INFO").upper()
        confidence = str(confidence or "POSSIBLE").upper()
        location = _endpoint_key(endpoint, file_path, line_number)
        # White-box candidates are source-location specific; dynamic leads
        # merge by endpoint+family so static/dynamic twins reconcile.
        if merge_key is not None:
            key = merge_key
        elif file_path and not endpoint:
            key = (family, location, _title_key(title))
        else:
            key = (family, location, "")
        candidate = self._by_key.get(key)
        if candidate is None:
            # A dynamic lead may match a source-only candidate by family and
            # route path even though the static key carries file:line.
            candidate = self._find_compatible(family, endpoint, title)
        if candidate is None:
            self._seq += 1
            candidate = Candidate(
                candidate_id=f"cand-{self._seq:04d}",
                key=key,
                family=family,
                title=title,
                state=state,
                reason=reason,
                severity=severity,
                confidence=confidence,
                endpoint=endpoint,
                file_path=file_path,
                line_number=int(line_number or 0),
            )
            self._by_key[key] = candidate
        else:
            if _STATE_RANK[state] > _STATE_RANK[candidate.state]:
                candidate.state = state
                candidate.reason = reason or candidate.reason
            elif state == candidate.state and reason and not candidate.reason:
                candidate.reason = reason
            if _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK.get(candidate.severity, 0):
                candidate.severity = severity
            conf_rank = {"VERIFIED": 3, "LIKELY": 2, "POSSIBLE": 1, "INFO": 0}
            if conf_rank.get(confidence, 0) > conf_rank.get(candidate.confidence, 0):
                candidate.confidence = confidence
            if endpoint and not candidate.endpoint:
                candidate.endpoint = endpoint
            if file_path and not candidate.file_path:
                candidate.file_path = file_path
                candidate.line_number = int(line_number or 0)
            if title and len(title) > len(candidate.title):
                candidate.title = title
        if source and source not in candidate.sources:
            candidate.sources.append(source)
        if source_ref and source_ref not in candidate.source_refs:
            candidate.source_refs.append(source_ref)
        for ref in evidence_refs or ():
            if ref and str(ref) not in candidate.evidence_refs:
                candidate.evidence_refs.append(str(ref))
        if finding_title and finding_title not in candidate.finding_titles:
            candidate.finding_titles.append(finding_title)
        if hypothesis_id and hypothesis_id not in candidate.hypothesis_ids:
            candidate.hypothesis_ids.append(hypothesis_id)
        if template_id and template_id not in candidate.template_ids:
            candidate.template_ids.append(template_id)
        return candidate

    def _find_compatible(self, family: str, endpoint: str, title: str) -> Optional[Candidate]:
        if not endpoint:
            return None
        try:
            path = urlsplit(endpoint).path or "/"
        except ValueError:
            path = endpoint
        for candidate in self._by_key.values():
            if candidate.family != family:
                continue
            candidate_path = ""
            if candidate.endpoint:
                try:
                    candidate_path = urlsplit(candidate.endpoint).path or "/"
                except ValueError:
                    candidate_path = candidate.endpoint
            if candidate_path and candidate_path == path:
                return candidate
        return None

    @property
    def candidates(self) -> List[Candidate]:
        return sorted(
            self._by_key.values(),
            key=lambda c: (-c.priority, c.family, c.endpoint, c.file_path, c.title),
        )

    def summary(self) -> Dict[str, Any]:
        counts = {state: 0 for state in STATES}
        by_family: Dict[str, int] = {}
        by_source: Dict[str, int] = {}
        for candidate in self.candidates:
            counts[candidate.state] += 1
            by_family[candidate.family] = by_family.get(candidate.family, 0) + 1
            for source in set(candidate.sources):
                by_source[source] = by_source.get(source, 0) + 1
        incomplete = sum(counts[state] for state in INCOMPLETE_STATES)
        complete = incomplete == 0
        return {
            "total": len(self.candidates),
            "counts": counts,
            "by_family": dict(sorted(by_family.items())),
            "by_source": dict(sorted(by_source.items())),
            "incomplete": incomplete,
            "complete": complete,
            # Clean means every candidate was reconciled.  Confirmed
            # candidates are complete but obviously not clean.
            "clean": complete and counts["exploited-or-confirmed"] == 0,
            "ci_exit_code": 0 if complete else 6,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary(),
            "candidates": [c.to_dict() for c in self.candidates],
        }


def _finding_family(scanner_name: str, finding: Any) -> str:
    meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
    for value in (
        meta.get("check_family"),
        meta.get("candidate_kind"),
        getattr(finding, "category", ""),
        scanner_name,
    ):
        if value:
            family = normalise_family(value)
            if family not in {"whitebox", "unknown"}:
                return family
    return normalise_family(scanner_name or getattr(finding, "category", ""))


def _is_candidate_finding(scanner_name: str, finding: Any) -> bool:
    meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
    confidence = str(getattr(finding, "confidence", "POSSIBLE") or "POSSIBLE").upper()
    severity = getattr(getattr(finding, "severity", None), "value", getattr(finding, "severity", "INFO"))
    severity = str(severity).upper()
    if confidence == "INFO" or severity == "INFO":
        return False
    if scanner_name in {"whitebox", "templates"} or meta.get("candidate_source"):
        return True
    if confidence in {"VERIFIED", "LIKELY"}:
        return True
    category = str(getattr(finding, "category", "") or scanner_name).lower()
    if category in _PASSIVE_CATEGORIES and severity in {"LOW", "MEDIUM"}:
        return False
    return severity in {"MEDIUM", "HIGH", "CRITICAL"}


def build_candidate_queue(recon: Any, scan_complete: bool = False) -> Dict[str, Any]:
    """Reconcile every lead currently attached to *recon* into one queue.

    ``scan_complete`` is set by the worker at wrap-up of a finished
    (not cancelled) scan: passive POSSIBLE/LIKELY observations then
    terminalise as ``reported-unconfirmed`` instead of sitting queued
    forever, while genuinely unresolved work (white-box candidates
    awaiting dynamic confirmation, active POSSIBLE leads, blocked
    templates, inconclusive hypotheses) stays incomplete.
    """
    queue = CandidateQueue()
    scan_results = list(getattr(recon, "scan_results", []) or [])
    ran_scanners = {
        str(getattr(result, "scanner_name", "") or "").lower()
        for result in scan_results
    }
    target_url = str(getattr(recon, "url", "") or "")

    # 1. Scanner / white-box / template findings.
    for result in scan_results:
        scanner_name = str(getattr(result, "scanner_name", "") or "").lower()
        for finding in getattr(result, "findings", []) or []:
            if not _is_candidate_finding(scanner_name, finding):
                continue
            meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
            confidence = str(getattr(finding, "confidence", "POSSIBLE") or "POSSIBLE").upper()
            severity = getattr(getattr(finding, "severity", None), "value", getattr(finding, "severity", "INFO"))
            if confidence == "VERIFIED":
                state, reason = "exploited-or-confirmed", "verified finding with proof"
            elif scanner_name == "whitebox" and not target_url:
                state, reason = "blocked", "static candidate has no target URL for dynamic confirmation"
            elif scanner_name == "whitebox":
                state, reason = "queued", "static candidate awaiting dynamic confirmation"
            elif scan_complete and (
                    scanner_name in _PASSIVE_CATEGORIES
                    or str(getattr(finding, "category", "") or "").lower()
                    in _PASSIVE_CATEGORIES):
                state, reason = (
                    "reported-unconfirmed",
                    "passive observation reported as-is; no decisive "
                    "confirmation step exists in the pipeline")
            elif confidence == "LIKELY":
                state, reason = "testing", "likely finding still lacks decisive proof"
            else:
                state, reason = "queued", "possible finding awaiting decisive confirmation"
            source = "whitebox" if scanner_name == "whitebox" else (
                "template" if scanner_name == "templates" else "scanner")
            queue.add(
                family=_finding_family(scanner_name, finding),
                title=str(getattr(finding, "title", "") or "Untitled candidate"),
                state=state,
                reason=reason,
                severity=str(severity),
                confidence=confidence,
                endpoint=str(getattr(finding, "url", "") or ""),
                file_path=str(getattr(finding, "file_path", "") or ""),
                line_number=int(getattr(finding, "line_number", 0) or 0),
                source=source,
                source_ref=f"{scanner_name}:{getattr(finding, 'title', '')}",
                evidence_refs=[str(x) for x in (meta.get("exchange_ids") or [])],
                finding_title=str(getattr(finding, "title", "") or ""),
                template_id=str(meta.get("template_id", "") or ""),
            )

        # Template execution outcomes that produced no finding still belong
        # in the queue: unsupported/budget/scope outcomes are blocked, and
        # calibration-suppressed matches are discarded with their reason.
        metadata = getattr(result, "metadata", None)
        if scanner_name == "templates" and isinstance(metadata, dict):
            for skipped in metadata.get("skipped_templates") or []:
                if not isinstance(skipped, dict) or not skipped.get("fully_skipped", True):
                    continue
                reasons = "; ".join(str(x) for x in (skipped.get("reasons") or []))
                queue.add(
                    family="template",
                    title=f"Template not executed: {skipped.get('template_id', 'unknown')}",
                    state="blocked",
                    reason=reasons or "template skipped",
                    severity="MEDIUM",
                    source="template",
                    source_ref=str(skipped.get("source_path", "") or ""),
                    template_id=str(skipped.get("template_id", "") or ""),
                    merge_key=("template", str(skipped.get("template_id", "")), "skipped"),
                )
            for suppressed in metadata.get("suppressed_matches") or []:
                if not isinstance(suppressed, dict):
                    continue
                queue.add(
                    family="template",
                    title=f"Template match suppressed: {suppressed.get('template_id', 'unknown')}",
                    state="discarded",
                    reason=str(suppressed.get("reason", "") or "calibration baseline matched"),
                    severity=str(suppressed.get("severity", "MEDIUM")),
                    endpoint=str(suppressed.get("url", "") or ""),
                    source="template",
                    template_id=str(suppressed.get("template_id", "") or ""),
                    merge_key=(
                        "template",
                        _endpoint_key(str(suppressed.get("url", "") or "")),
                        str(suppressed.get("template_id", "")),
                    ),
                )
            if metadata.get("budget_exhausted"):
                queue.add(
                    family="template",
                    title="Template checks stopped by request budget",
                    state="blocked",
                    reason="template request budget exhausted before all checks ran",
                    severity="MEDIUM",
                    source="template",
                    merge_key=("template", "budget", "exhausted"),
                )
            for refusal in metadata.get("scope_refusals") or []:
                if not isinstance(refusal, dict):
                    continue
                queue.add(
                    family="template",
                    title=f"Template request refused by scope: {refusal.get('template_id', 'unknown')}",
                    state="blocked",
                    reason=str(refusal.get("reason", "") or "out of scope"),
                    severity="MEDIUM",
                    endpoint=str(refusal.get("url", "") or ""),
                    source="template",
                    template_id=str(refusal.get("template_id", "") or ""),
                    merge_key=(
                        "template",
                        _endpoint_key(str(refusal.get("url", "") or "")),
                        f"scope:{refusal.get('template_id', '')}",
                    ),
                )

    # 2. Hypothesis outcomes.  A hypothesis whose scanner simply was not
    # enabled in this profile is discarded for this run; budget/cancelled
    # and inconclusive outcomes remain blocked/incomplete.
    ledger = getattr(recon, "hypothesis_ledger", None) or {}
    for hyp in ledger.get("hypotheses") or []:
        if not isinstance(hyp, dict):
            continue
        hyp_state = str(hyp.get("state", "") or "").lower()
        reason = str(hyp.get("outcome_reason", "") or "")
        scanner = str(hyp.get("scanner", "") or "").lower()
        if hyp_state == "confirmed":
            state = "exploited-or-confirmed"
        elif hyp_state == "refuted":
            state = "discarded"
        elif hyp_state == "inconclusive":
            state = "blocked"
        elif hyp_state == "testing":
            state = "testing"
        elif hyp_state == "skipped":
            lowered = reason.lower()
            if any(word in lowered for word in ("budget", "cancel", "wrap-up", "did not settle")):
                state = "blocked"
            elif scanner and scanner not in ran_scanners:
                state = "discarded"
                reason = reason or "check family not enabled in this run"
            elif any(word in lowered for word in (
                    "did not test", "not tested", "did not run",
                    "not enabled")):
                # The check never exercised this endpoint in this run;
                # that is a settled negative-space record, not
                # unfinished work blocking CI.
                state = "discarded"
            else:
                state = "blocked"
        else:
            state = "queued"
        queue.add(
            family=str(hyp.get("check_family", "") or "unknown"),
            title=str(hyp.get("title", "") or "Hypothesis candidate"),
            state=state,
            reason=reason,
            severity="MEDIUM",
            endpoint=str(hyp.get("endpoint", "") or ""),
            source="hypothesis",
            source_ref=str(hyp.get("id", "") or ""),
            evidence_refs=[str(x) for x in (hyp.get("evidence_refs") or [])],
            finding_title=(hyp.get("finding_titles") or [""])[0],
            hypothesis_id=str(hyp.get("id", "") or ""),
        )

    return queue.to_dict()


def queue_is_incomplete(queue: Any) -> bool:
    if not isinstance(queue, dict):
        return False
    summary = queue.get("summary") or {}
    if "incomplete" in summary:
        return int(summary.get("incomplete") or 0) > 0
    return any(
        isinstance(item, dict) and item.get("state") in INCOMPLETE_STATES
        for item in queue.get("candidates") or []
    )
