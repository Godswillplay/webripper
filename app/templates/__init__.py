"""
Native YAML HTTP template importer, selector, and runner for WebRipper Recon.

Zero external dependencies: uses a focused, safe YAML subset parser designed
for declarative HTTP check templates (never executes code, headless browsers,
raw network protocols, or workflow scripts).
"""

from .models import (
    Template,
    TemplateExtractor,
    TemplateInfo,
    TemplateMatcher,
    TemplateNegativeControl,
    TemplateRequest,
    TemplateRunReport,
    TemplateSkipRecord,
    TemplateVersionCheck,
    TemplateVersionSource,
)
from .version import (
    Version,
    VersionVerdict,
    compare_versions,
    evaluate_version_check,
    extract_versions,
    parse_affected_spec,
    parse_version,
    version_in_affected,
)
from .parser import (
    UNSUPPORTED_SECTIONS,
    load_template_file,
    load_templates_from_dir,
    parse_template_text,
)
from .clustering import (
    HostCalibration,
    body_similarity,
    calibration_url,
    cluster_key,
    cluster_template_requests,
    path_shape,
)
from .runner import (
    TemplateRunner,
    TemplateScanner,
    is_url_in_scope,
    substitute_variables,
)
from .selection import (
    extract_template_cves,
    filter_templates,
    load_kev_cve_ids,
)
from .yaml_loader import YamlParseError, load_yaml


def builtin_corpus_dir() -> str:
    """Path to WebRipper's built-in original template corpus."""
    import os
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")


def load_builtin_corpus():
    """Load the built-in corpus; returns (templates, skip_records)."""
    return load_templates_from_dir(builtin_corpus_dir())

__all__ = [
    "Template",
    "TemplateExtractor",
    "TemplateInfo",
    "TemplateMatcher",
    "TemplateNegativeControl",
    "TemplateRequest",
    "TemplateRunReport",
    "TemplateRunner",
    "TemplateScanner",
    "TemplateSkipRecord",
    "TemplateVersionCheck",
    "TemplateVersionSource",
    "Version",
    "VersionVerdict",
    "compare_versions",
    "evaluate_version_check",
    "extract_versions",
    "parse_affected_spec",
    "parse_version",
    "version_in_affected",
    "HostCalibration",
    "body_similarity",
    "builtin_corpus_dir",
    "load_builtin_corpus",
    "calibration_url",
    "cluster_key",
    "cluster_template_requests",
    "path_shape",
    "UNSUPPORTED_SECTIONS",
    "YamlParseError",
    "extract_template_cves",
    "filter_templates",
    "is_url_in_scope",
    "load_kev_cve_ids",
    "load_template_file",
    "load_templates_from_dir",
    "load_yaml",
    "parse_template_text",
    "substitute_variables",
]
