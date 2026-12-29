"""
SSTIValidator — Proof-based differential verification for SSTI candidates.

Methodology:
  1. Sends a baseline request with the original parameter value.
  2. Sends two independent randomized arithmetic probes wrapped in unique markers
     using the candidate template syntax (e.g., {{a*b}}, ${a*b}, #{a*b}, <%=a*b%>).
  3. Confirms VERIFIED ONLY when BOTH independent random multiplications evaluate
     server-side to their exact wrapped products while absent from the baseline
     and distinct from verbatim payload reflection.
"""

from __future__ import annotations

import secrets
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from ..models import Finding
from .base import BaseValidator, HTTPResponse

_SSTI_SYNTAXES: Tuple[Tuple[str, str, str], ...] = (
    ("{{", "}}", "Jinja2/Twig/Nunjucks"),
    ("${", "}", "Freemarker/EL/Mako"),
    ("#{", "}", "Ruby/Spring-EL"),
    ("<%=", "%>", "ERB/EJS"),
)


def _inject_query_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[param] = [value]
    return urlunparse(parsed._replace(query=urlencode(params, doseq=True)))


class SSTIValidator(BaseValidator):
    """Proof-based validator for Server-Side Template Injection candidates."""

    name = "ssti"

    def can_validate(self, finding: Finding) -> bool:
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        cat = (finding.category or "").lower()
        title = (finding.title or "").lower()
        vuln_type = str(meta.get("vuln_type", "") or "").lower()
        if "ssti" in vuln_type or "template injection" in vuln_type:
            return True
        if cat == "vulns" and not vuln_type and "ssti" in title:
            return True
        return False

    def _send_param_probe(
        self,
        url: str,
        param: str,
        value: str,
        method: str,
        content_type: str,
        all_params: Dict[str, Any],
    ) -> HTTPResponse:
        if method == "POST":
            payload_dict = dict(all_params)
            payload_dict[param] = value
            if content_type == "json":
                import json
                return self.send_request(
                    url.split("?", 1)[0],
                    method="POST",
                    headers={"Content-Type": "application/json"},
                    data=json.dumps(payload_dict),
                    allow_redirects=True,
                )
            return self.send_request(
                url.split("?", 1)[0],
                method="POST",
                data=payload_dict,
                allow_redirects=True,
            )
        probe_url = _inject_query_param(url, param, value)
        return self.send_request(probe_url, method="GET", allow_redirects=True)

    def validate(self, finding: Finding) -> Finding:
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        target_url = finding.url or meta.get("url", "")
        param = str(meta.get("parameter", "") or "")
        if not target_url or not param:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = "Missing target URL or parameter for SSTI verification."
            return finding

        parsed = urlparse(target_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = "Invalid target URL for SSTI verification."
            return finding

        method = str(meta.get("method", "GET") or "GET").upper()
        content_type = str(meta.get("content_type", "query") or "query")
        original = str(meta.get("original", "test") or "test")
        all_params = dict(meta.get("all_params") or {})
        if not all_params:
            for k, vs in parse_qs(parsed.query, keep_blank_values=True).items():
                all_params[k] = vs[0] if vs else ""

        baseline = self._send_param_probe(target_url, param, original, method, content_type, all_params)
        if baseline.status == 0:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = "Baseline request failed during SSTI verification."
            return finding

        pre_hint = meta.get("ssti_prefix")
        suf_hint = meta.get("ssti_suffix")
        engine_hint = str(meta.get("engine_hint") or "")
        syntaxes: List[Tuple[str, str, str]] = []
        if pre_hint and suf_hint:
            syntaxes.append((str(pre_hint), str(suf_hint), engine_hint or "Template"))
        for syn in _SSTI_SYNTAXES:
            if not (syn[0] == pre_hint and syn[1] == suf_hint):
                syntaxes.append(syn)

        for pre, suf, hint in syntaxes:
            a1 = secrets.randbelow(700) + 300
            b1 = secrets.randbelow(700) + 300
            tok1 = secrets.token_hex(3)
            payload1 = f"wrst{tok1}{pre}{a1}*{b1}{suf}end{tok1}"
            expected1 = f"wrst{tok1}{a1 * b1}end{tok1}"
            r1 = self._send_param_probe(target_url, param, payload1, method, content_type, all_params)
            if r1.status == 0 or expected1 in baseline.body:
                continue
            if expected1 not in r1.body.replace(payload1, ""):
                continue

            a2 = secrets.randbelow(700) + 300
            b2 = secrets.randbelow(700) + 300
            tok2 = secrets.token_hex(3)
            payload2 = f"wrst{tok2}{pre}{a2}*{b2}{suf}end{tok2}"
            expected2 = f"wrst{tok2}{a2 * b2}end{tok2}"
            r2 = self._send_param_probe(target_url, param, payload2, method, content_type, all_params)
            if (
                r2.status != 0
                and expected2 not in baseline.body
                and expected2 in r2.body.replace(payload2, "")
            ):
                pos = r2.body.find(expected2)
                win_start = max(0, pos - 200)
                win_end = min(len(r2.body), pos + len(expected2) + 200)
                resp_info = r2.to_dict()
                resp_info["raw_body"] = r2.body[win_start:win_end]
                finding.evidence = expected2
                self.package_proof(
                    finding,
                    request_info={
                        "method": method,
                        "url": r2.url,
                        "parameter": param,
                        "payload_round1": payload1,
                        "payload_round2": payload2,
                        "engine_hint": hint,
                    },
                    response_info=resp_info,
                    observed_delta=(
                        f"round1 evaluated {a1}*{b1} -> {expected1}; "
                        f"round2 evaluated {a2}*{b2} -> {expected2}"
                    ),
                    extra={
                        "negative_control": {
                            "baseline_contained_product": False,
                            "confirmation_round_passed": True,
                            "round1_expected": expected1,
                            "round2_expected": expected2,
                        },
                    },
                    evidence_quote=expected2,
                )
                return finding

            # Round 1 matched but round 2 failed — keep POSSIBLE, do not verify.
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = (
                f"Initial {hint} SSTI probe evaluated ({expected1}), "
                "but independent confirmation round did not reproduce it."
            )
            return finding

        finding.confidence = "POSSIBLE"
        meta["validation_note"] = "SSTI arithmetic canary did not evaluate during validation."
        return finding
