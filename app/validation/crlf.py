"""
CRLFValidator — Proof-based differential verification for CRLF header injection candidates.

Methodology:
  1. Sends a baseline request with allow_redirects=False and confirms the canary header
     name (X-WR-CRLF) is absent from response headers.
  2. Sends a probe request containing a CR/LF sequence injecting `X-WR-CRLF: <token>`.
  3. Confirms VERIFIED ONLY when a real HTTP response header named X-WR-CRLF contains
     the unique token (body-only reflection is rejected).
"""

from __future__ import annotations

import secrets
from typing import Any, Dict
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from ..models import Finding
from .base import BaseValidator, HTTPResponse

_CANARY_HEADER = "X-WR-CRLF"


def _inject_query_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[param] = [value]
    return urlunparse(parsed._replace(query=urlencode(params, doseq=True)))


class CRLFValidator(BaseValidator):
    """Proof-based validator for CRLF / HTTP response splitting candidates."""

    name = "crlf"

    def can_validate(self, finding: Finding) -> bool:
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        cat = (finding.category or "").lower()
        title = (finding.title or "").lower()
        vuln_type = str(meta.get("vuln_type", "") or "").lower()
        if "crlf" in vuln_type or "response splitting" in vuln_type:
            return True
        if cat == "vulns" and not vuln_type and "crlf" in title:
            return True
        return False

    def _send_probe(
        self,
        url: str,
        param: str,
        value: str,
        method: str,
        all_params: Dict[str, Any],
    ) -> HTTPResponse:
        if method == "POST":
            data = dict(all_params)
            data[param] = value
            return self.send_request(url.split("?", 1)[0], method="POST", data=data, allow_redirects=False)
        probe_url = _inject_query_param(url, param, value)
        return self.send_request(probe_url, method="GET", allow_redirects=False)

    def validate(self, finding: Finding) -> Finding:
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        target_url = finding.url or meta.get("url", "")
        param = str(meta.get("parameter", "") or "")
        if not target_url or not param:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = "Missing target URL or parameter for CRLF verification."
            return finding

        parsed = urlparse(target_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = "Invalid target URL for CRLF verification."
            return finding

        method = str(meta.get("method", "GET") or "GET").upper()
        original = str(meta.get("original", "test") or "test")
        all_params = dict(meta.get("all_params") or {})
        if not all_params:
            for k, vs in parse_qs(parsed.query, keep_blank_values=True).items():
                all_params[k] = vs[0] if vs else ""

        baseline = self._send_probe(target_url, param, original, method, all_params)
        if baseline.status == 0:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = "Baseline request failed during CRLF verification."
            return finding

        if _CANARY_HEADER.lower() in baseline.headers:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = f"Baseline already contained {_CANARY_HEADER} header."
            return finding

        tok = secrets.token_hex(6)
        payload = f"wr\r\n{_CANARY_HEADER}: {tok}"
        probe = self._send_probe(target_url, param, payload, method, all_params)
        injected_val = str(probe.header(_CANARY_HEADER, "") or "").strip()

        if probe.status != 0 and tok in injected_val:
            raw_name = next(
                (k for k in probe.raw_headers if k.lower() == _CANARY_HEADER.lower()),
                _CANARY_HEADER,
            )
            quote = f"{raw_name}: {injected_val}"
            resp_info = probe.to_dict()
            resp_info["raw_headers"] = dict(probe.raw_headers)
            finding.evidence = quote
            self.package_proof(
                finding,
                request_info={
                    "method": method,
                    "url": probe.url,
                    "parameter": param,
                    "payload": payload,
                },
                response_info=resp_info,
                observed_delta=f"baseline lacked {_CANARY_HEADER}; probe produced '{quote}'",
                extra={"negative_control": {"baseline_has_header": False}},
                evidence_quote=quote,
            )
            return finding

        finding.confidence = "POSSIBLE"
        meta["validation_note"] = "CRLF probe did not inject a response header."
        return finding
