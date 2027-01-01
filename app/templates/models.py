"""
Data models for declarative YAML HTTP check templates and runner reports.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..models import Finding


@dataclass
class TemplateInfo:
    """Metadata block from a template's `info:` section."""
    name: str = ""
    severity: str = "info"
    tags: List[str] = field(default_factory=list)
    description: str = ""
    author: str = ""
    reference: List[str] = field(default_factory=list)
    remediation: str = ""
    cve_ids: List[str] = field(default_factory=list)
    cwe_ids: List[str] = field(default_factory=list)


@dataclass
class TemplateMatcher:
    """Single HTTP response matcher."""
    type: str = "word"  # status | word | regex | size | header
    part: str = "body"  # body | header | all
    condition: str = "or"  # and | or
    negative: bool = False
    case_insensitive: bool = False
    status: List[int] = field(default_factory=list)
    words: List[str] = field(default_factory=list)
    regex: List[str] = field(default_factory=list)
    size: List[int] = field(default_factory=list)
    header: str = ""
    name: str = ""


@dataclass
class TemplateExtractor:
    """Single HTTP response extractor."""
    type: str = "regex"  # regex | header
    name: str = ""
    part: str = "body"  # body | header | all
    regex: List[str] = field(default_factory=list)
    group: int = 0
    header: str = ""
    headers: List[str] = field(default_factory=list)
    internal: bool = False


@dataclass
class TemplateNegativeControl:
    """Optional negative-control request used to verify a match is not a soft-404/catch-all."""
    method: str = ""
    path: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None


@dataclass
class TemplateVersionSource:
    """One place a product version may be observable in a response."""
    type: str = "body"  # header | body | meta | json
    header: str = ""    # header name, for type=header
    name: str = ""      # meta name/property, for type=meta
    path: str = ""      # dotted JSON path, for type=json
    regex: str = ""     # optional capture regex (group 1 / (?P<version>))
    group: int = 1


@dataclass
class TemplateVersionCheck:
    """Version confirmation declared next to a request's matchers.

    ``affected`` is a range spec (see app.templates.version) and/or
    ``fixed_in`` the first patched release.  A fingerprint match whose
    observed version is refuted is suppressed; one with no observable
    version stays fingerprint-only POSSIBLE.

    ``mode`` is ``range`` (default), ``disclosure`` (the disclosed
    version is itself the finding) or ``unobservable`` (the scheme
    cannot be graded from the probed surface; ``reason`` documents
    why and the match is always capped at POSSIBLE).
    ``inconclusive`` is an optional range for builds the vendor never
    evaluated: observed there caps at POSSIBLE, never suppressed.
    """
    product: str = ""
    affected: str = ""
    fixed_in: str = ""
    sources: List[TemplateVersionSource] = field(default_factory=list)
    mode: str = "range"
    reason: str = ""
    inconclusive: str = ""


@dataclass
class TemplateRequest:
    """Single HTTP request block inside a template's `http:` / `requests:` section."""
    method: str = "GET"
    paths: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    matchers: List[TemplateMatcher] = field(default_factory=list)
    matchers_condition: str = "or"  # and | or
    extractors: List[TemplateExtractor] = field(default_factory=list)
    negative_control: Optional[TemplateNegativeControl] = None
    version_check: Optional[TemplateVersionCheck] = None
    follow_redirects: bool = False
    stop_at_first_match: bool = False
    skip_reasons: List[str] = field(default_factory=list)


@dataclass
class Template:
    """Parsed HTTP check template."""
    id: str
    info: TemplateInfo = field(default_factory=TemplateInfo)
    requests: List[TemplateRequest] = field(default_factory=list)
    variables: Dict[str, str] = field(default_factory=dict)
    source_path: str = ""
    unsupported_features: List[str] = field(default_factory=list)
    skipped: bool = False
    skip_reasons: List[str] = field(default_factory=list)


@dataclass
class TemplateSkipRecord:
    """Recorded reason why a template (or one of its features) was skipped."""
    template_id: str
    source_path: str
    reasons: List[str] = field(default_factory=list)
    unsupported_features: List[str] = field(default_factory=list)
    fully_skipped: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "source_path": self.source_path,
            "reasons": list(self.reasons),
            "unsupported_features": list(self.unsupported_features),
            "fully_skipped": self.fully_skipped,
        }


@dataclass
class TemplateRunReport:
    """Summary output of executing a set of templates against a target."""
    target: str = ""
    findings: List[Finding] = field(default_factory=list)
    executed_templates: int = 0
    matched_templates: int = 0
    skipped_templates: List[TemplateSkipRecord] = field(default_factory=list)
    requests_sent: int = 0
    budget_limit: int = 0
    budget_exhausted: bool = False
    scope_refusals: List[Dict[str, str]] = field(default_factory=list)
    errors: List[Dict[str, str]] = field(default_factory=list)
    clusters: List[Dict[str, Any]] = field(default_factory=list)
    cluster_stats: Dict[str, Any] = field(default_factory=dict)
    calibrations: List[Dict[str, Any]] = field(default_factory=list)
    suppressed_matches: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "executed_templates": self.executed_templates,
            "matched_templates": self.matched_templates,
            "skipped_templates": [s.to_dict() for s in self.skipped_templates],
            "requests_sent": self.requests_sent,
            "budget_limit": self.budget_limit,
            "budget_exhausted": self.budget_exhausted,
            "scope_refusals": list(self.scope_refusals),
            "errors": list(self.errors),
            "findings_count": len(self.findings),
            "clusters": list(self.clusters),
            "cluster_stats": dict(self.cluster_stats),
            "calibrations": list(self.calibrations),
            "suppressed_matches": list(self.suppressed_matches),
            "warnings": list(self.warnings),
        }
