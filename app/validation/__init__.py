"""
WebRipper Recon 6.5 — Proof-Based Validator Layer.

This package provides deterministic, non-destructive, proof-based verification
for candidate security findings discovered by upstream scanners.

In WebRipper Recon 6.5, scanners ONLY produce candidate findings (LIKELY or POSSIBLE).
Only a validator in this package may elevate a finding to VERIFIED by attaching
machine-checkable proof (request, response hash/snippet, and observed delta).
"""

from .base import BaseValidator, HTTPResponse, DifferentialDelta
from .xss import XSSValidator
from .sqli import SQLiValidator
from .cors import CORSValidator
from .redirect import OpenRedirectValidator
from .exposed_files import ExposedFilesValidator
from .secrets import SecretsValidator
from .canaries import CanaryValidator
from .engine import ValidationEngine
from .negative_control import (
    attach_negative_control,
    evaluate_negative_control,
    fired_control,
    silent_control,
)
from .receipt import (
    claimed_exchange_ids, enforce_exchange_binding, enforce_receipt_gate,
    exchange_binding_required, extract_captured_blobs,
    verify_exchange_binding, verify_receipt_evidence,
)

__all__ = [
    "BaseValidator",
    "HTTPResponse",
    "DifferentialDelta",
    "XSSValidator",
    "SQLiValidator",
    "CORSValidator",
    "OpenRedirectValidator",
    "ExposedFilesValidator",
    "SecretsValidator",
    "CanaryValidator",
    "ValidationEngine",
    "extract_captured_blobs",
    "verify_receipt_evidence",
    "enforce_receipt_gate",
    "attach_negative_control",
    "evaluate_negative_control",
    "fired_control",
    "silent_control",
    "claimed_exchange_ids",
    "exchange_binding_required",
    "verify_exchange_binding",
    "enforce_exchange_binding",
]
