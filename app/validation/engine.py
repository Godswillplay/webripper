"""
ValidationEngine — Central coordinator for proof-based validation in WebRipper Recon 5.0.

Orchestrates all specialized proof-based validators across all findings in a ReconReport.
Ensures that no scanner finding is marked VERIFIED without machine-checkable proof.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional

from ..models import EventType, Finding, ProgressEvent, ReconReport, RipperSettings
from .authz import AuthzValidator
from .base import BaseValidator
from .canaries import CanaryValidator
from .cmdi import CommandInjectionValidator
from .cors import CORSValidator
from .crlf import CRLFValidator
from .exposed_files import ExposedFilesValidator
from .receipt import enforce_receipt_gate
from .redirect import OpenRedirectValidator
from .secrets import SecretsValidator
from .sqli import SQLiValidator
from .ssti import SSTIValidator
from .xss import XSSValidator

logger = logging.getLogger("webripper.validation")


class ValidationEngine:
    """
    Coordinates specialized proof-based validators across all findings in a ReconReport.
    Updates findings in place with machine-checkable proof and 'VERIFIED' confidence.
    """

    def __init__(
        self,
        settings: Optional[RipperSettings] = None,
        progress_callback: Optional[Callable[[ProgressEvent], None]] = None,
    ):
        self.settings = settings or RipperSettings()
        self.progress_callback = progress_callback

        # Initialize validators in prioritized order
        self._canary_validator = CanaryValidator(self.settings)
        self.validators: List[BaseValidator] = [
            XSSValidator(self.settings),
            SQLiValidator(self.settings),
            SSTIValidator(self.settings),
            CommandInjectionValidator(self.settings),
            CRLFValidator(self.settings),
            CORSValidator(self.settings),
            OpenRedirectValidator(self.settings),
            ExposedFilesValidator(self.settings),
            SecretsValidator(self.settings),
            AuthzValidator(self.settings),
            self._canary_validator,
        ]

    def _elevate_assignment_proof(self, finding: Finding) -> bool:
        """Elevate a primed assignment-differential candidate.

        The scanner phase already ran benign/false controls against
        the stateful endpoint; replaying unprimed would 500 and
        downgrade a proven hit. Elevation still passes the receipt
        gate: proof artifact + verbatim evidence quote required.
        """
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        proof = meta.get("proof") if isinstance(
            meta.get("proof"), dict) else {}
        if not meta.get("assignment_proof") or \
                proof.get("validator") != "assignment_proof":
            return False
        finding.confidence = "VERIFIED"
        eff_conf, _reason, _receipt = enforce_receipt_gate(
            finding, mutate=True)
        return eff_conf == "VERIFIED"

    def _select_validator(self, finding: Finding) -> Optional[BaseValidator]:
        """Select the highest-priority validator for a finding.

        Scenario findings (identified by 'scenario_id' in metadata) are always
        dispatched to CanaryValidator before generic category validators.
        """
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        if "scenario_id" in meta:
            try:
                if self._canary_validator.can_validate(finding):
                    return self._canary_validator
            except Exception as err:
                logger.debug("CanaryValidator match error: %s", err)

        for val in self.validators:
            try:
                if val.can_validate(finding):
                    return val
            except Exception as err:
                logger.debug("Validator match error for %s: %s", val.name, err)
        return None

    def _emit(self, event_type: EventType, message: str, phase: str = "Validating") -> None:
        """Emit progress event if callback is registered."""
        if self.progress_callback:
            try:
                self.progress_callback(ProgressEvent(
                    event_type=event_type,
                    message=message,
                    phase=phase,
                ))
            except Exception:
                pass

    def validate_report(self, recon: ReconReport) -> ReconReport:
        """
        Coordinate validators across all findings in a ReconReport.
        Updates findings in place and returns the validated ReconReport.
        """
        all_findings = recon.all_findings
        if not all_findings:
            self._emit(EventType.LOG, "No candidate findings to validate.")
            return recon

        self._emit(
            EventType.PHASE_CHANGE,
            f"Evaluating {len(all_findings)} candidate findings through proof-based validators...",
            phase="Validation",
        )

        candidates_evaluated = 0
        verified_count = 0
        # Identical findings (same validator/title/url/evidence/param/
        # payload, e.g. repeated per seeded URL) validate once; the
        # verdict + proof metadata are copied to the duplicates instead
        # of re-sending the same proof requests.
        validated_cache: Dict[tuple, tuple] = {}
        validation_cache_hits = 0

        # Budget-aware ordering: validate high-severity candidates
        # first so a request/time cap is spent on proof that matters,
        # not on hundreds of duplicate low findings in scan order.
        _sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3,
                     "INFO": 4}
        _ordered = [f for sr in recon.scan_results
                    for f in sr.findings]
        _ordered.sort(key=lambda f: _sev_rank.get(
            str(getattr(f.severity, "value", f.severity)).upper(), 5))
        for finding in _ordered:
            if True:
                meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
                if meta.get("downranked") is True:
                    continue

                if self._elevate_assignment_proof(finding):
                    candidates_evaluated += 1
                    verified_count += 1
                    continue

                matching_validator = self._select_validator(finding)

                if matching_validator:
                    candidates_evaluated += 1
                    # CORS verdict is an origin policy: identical
                    # observed ACAO findings across hundreds of asset
                    # URLs validate once per origin, not per URL.
                    _cache_url = finding.url
                    if matching_validator.name == "cors":
                        from urllib.parse import urlparse as _up
                        _p = _up(finding.url or "")
                        _cache_url = f"{_p.scheme}://{_p.netloc}"
                    cache_key = (
                        matching_validator.name, finding.title,
                        _cache_url, str(finding.evidence or "")[:500],
                        str(meta.get("parameter") or ""),
                        str(meta.get("payload") or ""),
                        str(meta.get("method") or ""))
                    cached = validated_cache.get(cache_key)
                    if cached is not None:
                        validation_cache_hits += 1
                        finding.confidence = cached[0]
                        if finding.metadata is None:
                            finding.metadata = {}
                        for k, v in cached[1].items():
                            finding.metadata.setdefault(k, v)
                        continue
                    try:
                        # Stateful assignment/wizard forms only work
                        # after their content page was opened in the
                        # same session; replay must prime it or the
                        # proof probe 500s and downgrades a real hit.
                        page_url = str(meta.get("page_url") or "")
                        if page_url.startswith(("http://", "https://")):
                            try:
                                matching_validator.send_request(page_url)
                            except Exception:
                                pass
                        matching_validator.validate(finding)
                        eff_conf, downgrade_reason, _ = enforce_receipt_gate(finding, mutate=True)
                        # Cache only the post-gate verdict.
                        validated_cache[cache_key] = (
                            finding.confidence,
                            {k: v for k, v in
                             (finding.metadata or {}).items()
                             if k in ("proof", "validation_note",
                                      "validated_by", "validator")})
                        if downgrade_reason:
                            self._emit(
                                EventType.LOG,
                                f"⚠ [DOWNGRADED] {finding.title} — VERIFIED -> POSSIBLE ({downgrade_reason}).",
                            )
                        elif eff_conf == "VERIFIED":
                            verified_count += 1
                            self._emit(
                                EventType.LOG,
                                f"✓ [VERIFIED] {finding.title} — machine-checkable proof attached by {matching_validator.name} validator.",
                            )
                    except Exception as exc:
                        logger.error("Validation error on finding '%s' with %s: %s", finding.title, matching_validator.name, exc)
                        finding.confidence = "POSSIBLE"
                        finding.metadata["validation_error"] = str(exc)
                else:
                    # Enforce receipt-verbatim gate on any pre-marked VERIFIED findings
                    eff_conf, downgrade_reason, _ = enforce_receipt_gate(finding, mutate=True)
                    if downgrade_reason:
                        self._emit(
                            EventType.LOG,
                            f"⚠ [DOWNGRADED] {finding.title} — VERIFIED -> POSSIBLE ({downgrade_reason}).",
                        )

        # Drain operational anomalies observed during validation probes into recon.anomalies
        try:
            from ..anomalies import deduplicate_anomalies
            collected = list(getattr(recon, "anomalies", None) or [])
            for val in self.validators:
                val_anoms = getattr(val, "_anomalies", None)
                if val_anoms:
                    collected.extend(val_anoms)
                    val_anoms.clear()
            if collected:
                recon.anomalies = deduplicate_anomalies(collected)
        except Exception:
            pass

        self._emit(
            EventType.LOG,
            f"Validation complete: {candidates_evaluated} candidates evaluated, {verified_count} confirmed VERIFIED with machine-checkable proof"
            + (f" ({validation_cache_hits} identical duplicates reused a cached verdict)" if validation_cache_hits else "") + ".",
            phase="Validation",
        )

        return recon

    def validate_finding(self, finding: Finding) -> Finding:
        """Validate a single candidate finding."""
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        if meta.get("downranked") is True:
            return finding

        if self._elevate_assignment_proof(finding):
            return finding
        matching_validator = self._select_validator(finding)
        if not matching_validator:
            enforce_receipt_gate(finding, mutate=True)
            return finding
        try:
            page_url = str(meta.get("page_url") or "")
            if page_url.startswith(("http://", "https://")):
                try:
                    matching_validator.send_request(page_url)
                except Exception:
                    pass
            result = matching_validator.validate(finding)
            enforce_receipt_gate(result, mutate=True)
            return result
        except Exception as exc:
            logger.error("Validation error on finding '%s' with %s: %s", finding.title, matching_validator.name, exc)
            finding.confidence = "POSSIBLE"
            if not isinstance(getattr(finding, "metadata", None), dict):
                finding.metadata = {}
            finding.metadata["validation_error"] = str(exc)
            return finding
