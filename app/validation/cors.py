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

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ..models import Finding
from .base import BaseValidator, HTTPResponse
from .negative_control import silent_control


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

    def _is_url_in_scope(self, url: str) -> bool:
        """Respect existing same_origin_only / include_external / multi_targets scope guards."""
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return False
        if getattr(self.settings, "include_external", False):
            return True

        allowed_urls: List[str] = []
        primary = getattr(self.settings, "url", "") or ""
        if primary:
            allowed_urls.append(primary)
        for mt in getattr(self.settings, "multi_targets", []) or []:
            if mt:
                allowed_urls.append(mt)
        if not allowed_urls:
            return True

        same_origin = bool(getattr(self.settings, "same_origin_only", True))
        req_netloc = parsed.netloc.lower()
        req_host = (parsed.hostname or "").lower()
        for base in allowed_urls:
            bp = urlparse(base)
            if not bp.netloc:
                continue
            if same_origin:
                if req_netloc == bp.netloc.lower():
                    return True
            else:
                base_host = (bp.hostname or "").lower()
                if base_host and (req_host == base_host or req_host.endswith("." + base_host)):
                    return True
        return False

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

        if not self._is_url_in_scope(target_url):
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                f"Target URL '{target_url}' is out of scope under current scope settings; skipped active CORS verification."
            )
            return finding

        # Ensure rate_limit_delay mutations after settings construction are honored by BaseValidator.send_request
        raw_delay = getattr(self.settings, "delay", 0.0)
        if not raw_delay:
            rld = getattr(self.settings, "rate_limit_delay", None)
            if rld:
                self.settings.delay = rld

        # 1. Baseline Request (no Origin header)
        baseline = self.send_request(target_url, method="GET")
        base_acao = baseline.header("access-control-allow-origin").strip()
        base_acao_lower = base_acao.lower()

        # Build candidate untrusted origins: arbitrary, null, subdomain bypass, prefix bypass
        origins_to_test: List[str] = [_TEST_ORIGIN, _NULL_ORIGIN]
        target_host = (parsed.hostname or "").strip().lower()
        scheme = parsed.scheme.lower() or "https"
        if target_host:
            origins_to_test.append(f"{scheme}://evil.{target_host}")
            origins_to_test.append(f"{scheme}://{target_host}.evil.com")

        confirmed = False
        verified_origin = ""
        verified_resp: Optional[HTTPResponse] = None

        wildcard_with_creds: Optional[Tuple[str, str, str]] = None
        wildcard_without_creds: Optional[Tuple[str, str, str]] = None
        reflected_without_creds: Optional[Tuple[str, str, str]] = None
        saw_any_acao = False
        saw_response = False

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

            saw_response = True
            acao_probe = probe_resp.header("access-control-allow-origin").strip()
            acao_probe_lower = acao_probe.lower()
            acac_probe_raw = probe_resp.header("access-control-allow-credentials").strip()
            acac_probe = acac_probe_raw.lower()

            if acao_probe:
                saw_any_acao = True

            # Wildcard * never verifies (even with ACAC: true, which is an invalid spec combo)
            if acao_probe == "*":
                if acac_probe == "true" and wildcard_with_creds is None:
                    wildcard_with_creds = (candidate_origin, acao_probe, acac_probe_raw)
                elif acac_probe != "true" and wildcard_without_creds is None:
                    wildcard_without_creds = (candidate_origin, acao_probe, acac_probe_raw)
                continue

            # Exact origin reflection check
            if acao_probe == candidate_origin and acao_probe_lower != base_acao_lower:
                if acac_probe == "true":
                    confirmed = True
                    verified_origin = candidate_origin
                    verified_resp = probe_resp
                    break
                if reflected_without_creds is None:
                    reflected_without_creds = (candidate_origin, acao_probe, acac_probe_raw)

        if confirmed and verified_resp is not None:
            base_acao_display = base_acao or "<none>"
            resp_hdrs = dict(verified_resp.raw_headers or verified_resp.headers)
            acao_line = ""
            for hk, hv in resp_hdrs.items():
                if hk.lower() == "access-control-allow-origin":
                    acao_line = f"{hk}: {hv}"
                    break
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
                    "headers": resp_hdrs,
                    "access_control_allow_origin": verified_resp.header("access-control-allow-origin").strip(),
                    "access_control_allow_credentials": verified_resp.header("access-control-allow-credentials").strip(),
                    "baseline_acao": base_acao_display,
                },
                observed_delta=(
                    f"Differential CORS verification confirmed: Origin '{verified_origin}' "
                    f"was reflected in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true. "
                    f"Baseline request without Origin header returned: '{base_acao_display}'."
                ),
                extra={
                    "origin_tested": verified_origin,
                    "credentials_allowed": True,
                },
                evidence_quote=acao_line or None,
                negative_control=silent_control(
                    "baseline_no_origin", baseline_status=baseline.status,
                    baseline_acao=base_acao_display),
            )
            return finding

        finding.confidence = "POSSIBLE"
        if wildcard_with_creds is not None:
            origin_t, acao_t, acac_t = wildcard_with_creds
            finding.metadata["observed_acao"] = acao_t
            finding.metadata["observed_acac"] = acac_t
            finding.metadata["origin_tested"] = origin_t
            finding.metadata["credentials_allowed"] = False
            finding.metadata["invalid_spec_combo"] = True
            finding.metadata["validation_note"] = (
                "CORS validation not verified: server returned wildcard Access-Control-Allow-Origin: * "
                "with Access-Control-Allow-Credentials: true, which is an invalid CORS specification combination "
                "(browsers reject credentials with wildcard '*')."
            )
        elif reflected_without_creds is not None:
            origin_t, acao_t, acac_t = reflected_without_creds
            finding.metadata["observed_acao"] = acao_t
            finding.metadata["observed_acac"] = acac_t or "<none>"
            finding.metadata["origin_tested"] = origin_t
            finding.metadata["credentials_allowed"] = False
            finding.metadata["validation_note"] = (
                f"CORS validation not verified: Origin '{origin_t}' was reflected in Access-Control-Allow-Origin "
                f"without Access-Control-Allow-Credentials: true (observed ACAC: {acac_t or '<none>'})."
            )
        elif wildcard_without_creds is not None:
            origin_t, acao_t, acac_t = wildcard_without_creds
            finding.metadata["observed_acao"] = acao_t
            finding.metadata["observed_acac"] = acac_t or "<none>"
            finding.metadata["origin_tested"] = origin_t
            finding.metadata["credentials_allowed"] = False
            finding.metadata["validation_note"] = (
                "CORS validation not verified: wildcard Access-Control-Allow-Origin: * without credentials "
                "does not allow credentialed cross-origin reads."
            )
        elif saw_response and not saw_any_acao:
            finding.metadata["observed_acao"] = "<none>"
            finding.metadata["credentials_allowed"] = False
            finding.metadata["validation_note"] = (
                "CORS validation not verified: no Access-Control-Allow-Origin header was returned in response."
            )
        else:
            finding.metadata["validation_note"] = (
                "CORS validation failed: Origin was not reflected with credentials=true "
                "(wildcard without credentials or unreflected origin does not verify)."
            )
        return finding
