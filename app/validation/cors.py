"""
CORSValidator — Proof-based differential verification for Cross-Origin Resource Sharing (CORS) candidates.

Methodology:
  1. Sends baseline request without an Origin header.
  2. Sends probe request with an untrusted attacker Origin (and Origin: null).
  3. Evaluates response headers:
     - Access-Control-Allow-Origin (ACAO)
     - Access-Control-Allow-Credentials (ACAC)
  4. Confirms ONLY if:
     - Origin is dynamically reflected AND credentials flag is explicitly true.
     - Wildcard '*' without credentials or without origin reflection does NOT verify.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from ..models import Finding
from .base import BaseValidator, HTTPResponse


_TEST_ORIGIN = "https://attacker-controlled.example.com"
_NULL_ORIGIN = "null"


class CORSValidator(BaseValidator):
    """Differential validator for candidate CORS misconfiguration findings."""

    name = "cors"

    def can_validate(self, finding: Finding) -> bool:
        """Match CORS candidates without hijacking unrelated vulnerability or non-CORS header findings."""
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        title = (finding.title or "").lower()
        desc = (finding.description or "").lower()
        cat = (finding.category or "").lower()
        vuln_type = str(meta.get("vuln_type", "") or "").lower()

        if cat == "vulns":
            if vuln_type:
                return "cors" in vuln_type or "cross-origin" in vuln_type
            return "cors" in title

        if cat == "headers":
            return "cors" in title

        if cat in (
            "secrets", "paths", "exposed_files", "cookies", "forms",
            "endpoints", "javascript", "tech", "emails", "waf",
        ):
            return False

        return (
            cat == "cors"
            or "cors" in title
            or "cors" in vuln_type
            or "cross-origin resource sharing" in desc
        )

    def validate(self, finding: Finding) -> Finding:
        """Perform differential CORS verification."""
        target_url = finding.url or finding.metadata.get("url", "")
        if not target_url:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "No target URL provided for CORS verification."
            return finding

        parsed = urlparse(target_url)
        if not parsed.scheme or not parsed.netloc:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "Invalid or schemeless target URL for CORS verification."
            return finding

        # 1. Baseline Request (no Origin header)
        baseline = self.send_request(target_url, method="GET")
        base_acao = baseline.header("access-control-allow-origin").strip()
        base_acao_lower = base_acao.lower()

        # Build candidate untrusted origins: arbitrary, null, subdomain bypass, prefix bypass
        origins_to_test: List[str] = [_TEST_ORIGIN, _NULL_ORIGIN]
        target_host = (parsed.hostname or "").strip().lower()
        scheme = parsed.scheme or "https"
        if target_host:
            origins_to_test.append(f"{scheme}://evil.{target_host}")
            origins_to_test.append(f"{scheme}://{target_host}.evil.com")

        confirmed = False
        verified_origin = ""
        verified_resp: Optional[HTTPResponse] = None

        for candidate_origin in origins_to_test:
            probe_resp = self.send_request(
                target_url,
                method="GET",
                headers={
                    "Origin": candidate_origin,
                    "Access-Control-Request-Method": "GET",
                },
            )
            if probe_resp.status == 0 or probe_resp.error:
                continue

            acao_probe = probe_resp.header("access-control-allow-origin").strip()
            acao_probe_lower = acao_probe.lower()
            acac_probe = probe_resp.header("access-control-allow-credentials").strip().lower()

            # Wildcard * never verifies; dynamic reflection must differ from baseline and include credentials=true
            if acao_probe == "*":
                continue
            if (
                acao_probe_lower == candidate_origin.lower()
                and acao_probe_lower != base_acao_lower
                and acac_probe == "true"
            ):
                confirmed = True
                verified_origin = candidate_origin
                verified_resp = probe_resp
                break

        if confirmed and verified_resp is not None:
            base_acao_display = base_acao or "<none>"
            self.package_proof(
                finding=finding,
                request_info={
                    "method": "GET",
                    "url": target_url,
                    "headers": {
                        "Origin": verified_origin,
                        "Access-Control-Request-Method": "GET",
                    },
                    "verification_type": "differential_cors_origin_reflection",
                },
                response_info={
                    "status": verified_resp.status,
                    "access_control_allow_origin": verified_resp.header("access-control-allow-origin"),
                    "access_control_allow_credentials": verified_resp.header("access-control-allow-credentials"),
                    "baseline_acao": base_acao_display,
                },
                observed_delta=(
                    f"Differential CORS verification confirmed: Origin '{verified_origin}' "
                    f"was dynamically reflected in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true. "
                    f"Baseline request without Origin header returned: '{base_acao_display}'."
                ),
                extra={
                    "origin_tested": verified_origin,
                    "credentials_allowed": True,
                },
            )
            return finding

        finding.confidence = "POSSIBLE"
        finding.metadata["validation_note"] = (
            "CORS validation failed: Origin was not reflected with credentials=true "
            "(wildcard without credentials or unreflected origin does not verify)."
        )
        return finding
