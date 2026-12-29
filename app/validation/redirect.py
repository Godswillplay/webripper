"""
OpenRedirectValidator — Proof-based differential verification for Open Redirect candidates.

Methodology:
  1. Sends baseline request without redirect payload (or with internal path next=/).
  2. Sends probe request targeting an external attacker destination (e.g. https://attacker.example.com/defense-proof).
  3. Prohibits following redirects (allow_redirects=False) to directly inspect the response status and headers.
  4. Confirms ONLY if:
     - Response status is 301, 302, 303, 307, or 308.
     - Location header strictly matches or points to the external redirection target.
     - Location header exhibits a machine-checkable delta from baseline.
"""

from __future__ import annotations

import urllib.parse
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlencode, urlparse

from ..models import Finding
from .base import BaseValidator, HTTPResponse


_EXTERNAL_TARGET = "https://attacker.example.com/defense-proof"
_EXTERNAL_HOST = "attacker.example.com"
_SCHEME_RELATIVE = "//attacker.example.com/defense-proof"


class OpenRedirectValidator(BaseValidator):
    """Differential validator for candidate Open Redirect findings."""

    name = "redirect"

    def can_validate(self, finding: Finding) -> bool:
        """Match redirect candidates without hijacking unrelated vulnerability types."""
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        title = (finding.title or "").lower()
        desc = (finding.description or "").lower()
        cat = (finding.category or "").lower()
        vuln_type = str(meta.get("vuln_type", "") or "").lower()

        if cat == "vulns":
            if vuln_type:
                return "redirect" in vuln_type
            if any(other in title for other in ("ssrf", "lfi", "sqli", "sql injection", "xss", "xxe", "ssti", "rce", "command injection")):
                return False
            return "open redirect" in title or "open redirect" in desc or title.startswith("redirect")

        if cat in ("headers", "paths", "exposed_files", "secrets", "cookies", "forms", "endpoints", "javascript", "cors", "tech", "emails", "waf"):
            return False

        return (
            cat == "redirect"
            or "open redirect" in title
            or "open redirect" in desc
            or "redirect" in vuln_type
        )

    def validate(self, finding: Finding) -> Finding:
        """Perform differential baseline vs probe check for Open Redirect."""
        target_url = finding.url or finding.metadata.get("url", "")
        param = finding.metadata.get("parameter", "")

        if not target_url:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "No target URL provided for open redirect verification."
            return finding

        parsed = urlparse(target_url)
        if not parsed.scheme or not parsed.netloc:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "Invalid or schemeless target URL for open redirect verification."
            return finding

        params = parse_qs(parsed.query, keep_blank_values=True)
        if not param and params:
            common_redirect_names = (
                "redirect", "redirect_uri", "redirect_url", "redirect_to",
                "url", "next", "next_url", "return", "returnto", "return_to",
                "returnurl", "return_url", "goto", "continue", "continue_url",
                "dest", "destination", "redir", "callback", "callback_url",
                "forward", "out", "view", "target", "rurl", "success_url",
                "back", "ref",
            )
            params_lower = {k.lower(): k for k in params}
            for cp in common_redirect_names:
                if cp in params_lower:
                    param = params_lower[cp]
                    break
            if not param:
                param = list(params.keys())[0]

        if not param:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "No redirect parameter identified for probe."
            return finding

        # 1. Baseline Request (safe internal redirect target)
        baseline_params = dict(params)
        baseline_params[param] = ["/"]
        baseline_url = urllib.parse.urlunparse(parsed._replace(query=urlencode(baseline_params, doseq=True)))
        baseline = self.send_request(baseline_url, method="GET", allow_redirects=False)

        baseline_loc = baseline.header("location").strip()

        # 2. Probe Requests (Candidate payload, Absolute URL & Scheme-Relative URL)
        test_payloads = []
        candidate_payload = finding.metadata.get("payload") or finding.metadata.get("redirect_to")
        if candidate_payload and isinstance(candidate_payload, str):
            cp = candidate_payload.strip()
            if cp.startswith(("http://", "https://", "//")):
                test_payloads.append(cp)

        param_orig = params.get(param, [""])[0]
        if param_orig and (param_orig.startswith("http://") or param_orig.startswith("https://") or param_orig.startswith("//")):
            if param_orig not in test_payloads:
                test_payloads.append(param_orig)

        for default_p in (_EXTERNAL_TARGET, _SCHEME_RELATIVE):
            if default_p not in test_payloads:
                test_payloads.append(default_p)

        origin_netloc = parsed.netloc.lower()
        for payload in test_payloads:
            probe_params = dict(params)
            probe_params[param] = [payload]
            probe_url = urllib.parse.urlunparse(parsed._replace(query=urlencode(probe_params, doseq=True)))

            probe = self.send_request(probe_url, method="GET", allow_redirects=False)
            probe_loc = probe.header("location").strip()

            # Verification check: HTTP 3xx and Location strictly redirects to external attacker domain
            if probe.status in (301, 302, 303, 307, 308) and probe_loc:
                try:
                    loc_parsed = urlparse(probe_loc)
                    loc_netloc = loc_parsed.netloc.lower()
                    target_netloc = urlparse(payload).netloc.lower()
                except ValueError:
                    continue

                is_external_target = bool(loc_netloc) and (loc_netloc != origin_netloc) and (
                    (target_netloc and (loc_netloc == target_netloc or loc_netloc.endswith(f".{target_netloc}")))
                    or loc_netloc == _EXTERNAL_HOST
                    or loc_netloc.endswith(f".{_EXTERNAL_HOST}")
                )
                location_changed = probe_loc != baseline_loc

                if is_external_target and location_changed:
                    resp_hdrs = dict(probe.raw_headers or probe.headers)
                    loc_line = ""
                    for hk, hv in resp_hdrs.items():
                        if hk.lower() == "location":
                            loc_line = f"{hk}: {hv}"
                            break
                    self.package_proof(
                        finding=finding,
                        request_info={
                            "method": "GET",
                            "url": probe_url,
                            "parameter": param,
                            "payload": payload,
                            "allow_redirects": False,
                            "verification_type": "differential_location_header",
                        },
                        response_info={
                            "status": probe.status,
                            "headers": resp_hdrs,
                            "location": probe_loc,
                            "baseline_location": baseline_loc or "<none>",
                        },
                        observed_delta=(
                            f"Location header delta strictly confirmed external redirection: "
                            f"shifted from '{baseline_loc or '<none>'}' to '{probe_loc}' "
                            f"matching external redirection target '{payload}'."
                        ),
                        extra={
                            "redirect_target": payload,
                            "external_host": target_netloc or _EXTERNAL_HOST,
                        },
                        evidence_quote=loc_line or None,
                    )
                    return finding

        finding.confidence = "POSSIBLE"
        finding.metadata["validation_note"] = (
            "Open redirect validation failed: Location header did not strictly match external redirection target."
        )
        return finding
