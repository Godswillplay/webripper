"""
WebRipper Recon 6.5 — Deduplication & Submission-Quality Guard Package.

Provides 64-bit SimHash locality-sensitive clustering, endpoint shape normalization,
and duplicate risk scoring against HackerOne disclosures in intel.db.
"""

from __future__ import annotations

from .simhash import (
    compute_finding_simhash,
    extract_endpoint_shape,
    simhash_hamming_distance,
    simhash_similarity,
)
from .cluster import (
    cluster_findings,
    collapse_identical_content_findings,
    collapse_identical_content_scan_results,
    collapse_systemic_findings,
    collapse_systemic_scan_results,
    deduplicate_header_cookie_findings,
    deduplicate_bfla_exposure_duplicates,
    deduplicate_scan_results,
)
from .submission import (
    DuplicateRiskScorer,
    score_finding_submission_risk,
    evaluate_submission_quality,
)

__all__ = [
    "collapse_identical_content_findings",
    "collapse_identical_content_scan_results",
    "extract_endpoint_shape",
    "compute_finding_simhash",
    "simhash_hamming_distance",
    "simhash_similarity",
    "cluster_findings",
    "collapse_systemic_findings",
    "collapse_systemic_scan_results",
    "deduplicate_header_cookie_findings",
    "deduplicate_bfla_exposure_duplicates",
    "deduplicate_scan_results",
    "DuplicateRiskScorer",
    "score_finding_submission_risk",
    "evaluate_submission_quality",
]
