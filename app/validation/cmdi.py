"""
CommandInjectionValidator — proof-based verification for command /
code injection candidates.

Two independent randomized arithmetic canaries (shell separators or
eval string-concat, per the candidate's style hint) must both
evaluate server-side to their wrapped products, absent from the
baseline and distinct from verbatim payload reflection.
"""

from __future__ import annotations

import json
import re
import secrets
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from ..models import Finding
from .base import BaseValidator, HTTPResponse


def _inject_query_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[param] = [value]
    return urlunparse(parsed._replace(query=urlencode(params, doseq=True)))


def _payloads(style: str, original: str, tok: str, a: int, b: int,
              ) -> List[Tuple[str, str]]:
    from ..injection_probes import cmdi_payloads
    all_payloads = [(payload, expected)
                    for _style, payload, expected
                    in cmdi_payloads(original, tok, a, b)]
    if style == "eval":
        evals = [pe for pe in all_payloads if pe[0].startswith("'wrcmd")]
        return evals + [pe for pe in all_payloads if pe not in evals]
    return all_payloads


class CommandInjectionValidator(BaseValidator):
    """Proof-based validator for command/code injection candidates."""

    name = "cmdi"

    def can_validate(self, finding: Finding) -> bool:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        vuln_type = str(meta.get("vuln_type", "") or "").lower()
        title = (finding.title or "").lower()
        if "command injection" in vuln_type or "code injection" in vuln_type:
            return True
        return (finding.category or "").lower() == "vulns" \
            and not vuln_type and "command injection" in title

    def _fresh_csrf(self, finding: Finding, all_params: Dict[str, Any],
                    ) -> Dict[str, Any]:
        """Refresh a rotating hidden CSRF field from the form page."""
        csrf_fields = [k for k in all_params
                       if any(h in k.lower() for h in
                              ("csrf", "xsrf", "authenticity_token"))]
        if not csrf_fields:
            return all_params
        meta = finding.metadata or {}
        page_url = str(meta.get("page_url") or finding.url or "")
        if not page_url:
            return all_params
        resp = self.send_request(page_url, method="GET")
        if resp.status == 0 or not resp.body:
            return all_params
        updated = dict(all_params)
        for field in csrf_fields:
            m = re.search(r'name=["\']' + re.escape(field) +
                          r'["\'][^>]*value=["\']([^"\']*)["\']', resp.body) \
                or re.search(r'value=["\']([^"\']*)["\'][^>]*name=["\']'
                             + re.escape(field) + r'["\']', resp.body)
            if m:
                updated[field] = m.group(1)
        return updated

    def _send_probe(self, url: str, param: str, value: str, method: str,
                    content_type: str, all_params: Dict[str, Any],
                    ) -> HTTPResponse:
        if method == "POST":
            payload_dict = dict(all_params)
            payload_dict[param] = value
            if content_type == "json":
                return self.send_request(
                    url.split("?", 1)[0], method="POST",
                    headers={"Content-Type": "application/json"},
                    data=json.dumps(payload_dict), allow_redirects=True)
            return self.send_request(
                url.split("?", 1)[0], method="POST", data=payload_dict,
                allow_redirects=True)
        return self.send_request(
            _inject_query_param(url, param, value), method="GET",
            allow_redirects=True)

    def validate(self, finding: Finding) -> Finding:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        target_url = finding.url or meta.get("url", "")
        param = str(meta.get("parameter", "") or "")
        if not target_url or not param:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = (
                "Missing target URL or parameter for command-injection "
                "verification.")
            return finding
        parsed = urlparse(target_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = "Invalid target URL for verification."
            return finding

        method = str(meta.get("method", "GET") or "GET").upper()
        content_type = str(meta.get("content_type", "query") or "query")
        original = str(meta.get("original", "127.0.0.1") or "127.0.0.1")
        style = str(meta.get("cmdi_style", "shell") or "shell")
        all_params = dict(meta.get("all_params") or {})
        if not all_params:
            for k, vs in parse_qs(parsed.query,
                                  keep_blank_values=True).items():
                all_params[k] = vs[0] if vs else ""
        if method == "POST":
            all_params = self._fresh_csrf(finding, all_params)

        baseline = self._send_probe(
            target_url, param, original, method, content_type, all_params)
        if baseline.status == 0:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = (
                "Baseline request failed during command-injection "
                "verification.")
            return finding

        if style == "time":
            return self._validate_time(
                finding, target_url, param, method, content_type,
                original, all_params, baseline)

        for round_no in (1, 2):
            tok = secrets.token_hex(3)
            a = secrets.randbelow(700) + 300
            b = secrets.randbelow(700) + 300
            matched = None
            for payload, expected in _payloads(style, original, tok, a, b):
                if expected in baseline.body:
                    continue
                resp = self._send_probe(
                    target_url, param, payload, method, content_type,
                    all_params)
                from ..injection_probes import cmdi_marker_present
                if resp.status != 0 and cmdi_marker_present(
                        resp.body, payload, expected):
                    matched = (payload, expected, resp)
                    break
            if matched is None:
                finding.confidence = "POSSIBLE"
                meta["validation_note"] = (
                    "Command-injection arithmetic canary did not "
                    f"evaluate in round {round_no} during validation.")
                return finding
            if round_no == 2:
                payload, expected, resp = matched
                pos = resp.body.find(expected)
                resp_info = resp.to_dict()
                resp_info["raw_body"] = resp.body[
                    max(0, pos - 200):pos + len(expected) + 200]
                finding.evidence = expected
                self.package_proof(
                    finding,
                    request_info={
                        "method": method, "url": resp.url,
                        "parameter": param, "payload": payload,
                        "style": style,
                    },
                    response_info=resp_info,
                    observed_delta=(
                        f"two independent {style} canaries evaluated "
                        f"server-side; round2 {a}*{b} -> {expected}"),
                    extra={"negative_control": {
                        "baseline_contained_product": False,
                        "confirmation_round_passed": True,
                    }},
                    evidence_quote=expected,
                )
                return finding
        return finding


    def _validate_time(self, finding, target_url, param, method,
                       content_type, original, all_params, baseline):
        """Sleep differential replay: two delayed rounds, fast control.

        Baseline must be fast; the zero-delay control keeps the same
        separator shape so a merely slow endpoint cannot verify.
        """
        from ..injection_probes import cmdi_time_payloads
        meta = finding.metadata
        baseline_s = baseline.elapsed_ms / 1000.0
        if baseline_s > 1.5:
            finding.confidence = "POSSIBLE"
            meta["validation_note"] = (
                "Baseline too slow for command-injection time "
                f"differential ({baseline_s:.2f}s).")
            return finding
        delay = 3
        for attempt, (payload, control) in enumerate(
                cmdi_time_payloads(original, delay), start=1):
            rounds = []
            ok = True
            for _round in (1, 2):
                resp = self._send_probe(
                    target_url, param, payload, method, content_type,
                    all_params)
                elapsed = resp.elapsed_ms / 1000.0
                rounds.append(elapsed)
                if resp.status == 0 or elapsed < baseline_s + delay - 0.7:
                    ok = False
                    break
            if not ok:
                continue
            c_resp = self._send_probe(
                target_url, param, control, method, content_type,
                all_params)
            c_elapsed = c_resp.elapsed_ms / 1000.0
            if c_resp.status == 0 or c_elapsed > baseline_s + 1.5:
                continue
            # The two-round gate above remains necessary; the
            # statistical differential core must additionally SUPPORT
            # the effect over interleaved control/probe rounds.
            # Stats can only abstain/downgrade: unstable controls or
            # an undecidable distribution do not verify.  Bounded at
            # 6 pairs total (gate samples included), with the
            # payload shapes tried so far counted for the
            # multiple-comparison correction.
            from ..diff_stats import (
                Decision, DiffConfig, collect_sequential)

            def _control_sample():
                resp = self._send_probe(
                    target_url, param, control, method, content_type,
                    all_params)
                if resp.status == 0:
                    return None
                return resp.elapsed_ms / 1000.0

            def _probe_sample():
                resp = self._send_probe(
                    target_url, param, payload, method, content_type,
                    all_params)
                if resp.status == 0:
                    return None
                return resp.elapsed_ms / 1000.0

            seq = collect_sequential(
                _control_sample, _probe_sample,
                DiffConfig(min_effect=1.5, min_samples_per_group=4,
                           max_samples_per_group=8),
                max_rounds=6, comparisons=attempt,
                initial_pairs=[(baseline_s, rounds[0]),
                               (c_elapsed, rounds[1])])
            meta["diff_stats_timing"] = seq.to_dict()
            if seq.decision is not Decision.SUPPORT:
                continue
            self.package_proof(
                finding,
                request_info={
                    "method": method, "url": target_url,
                    "parameter": param, "payload": payload,
                    "control": control, "style": "time",
                },
                response_info=c_resp.to_dict(),
                observed_delta=(
                    f"time differential confirmed: baseline "
                    f"{baseline_s:.2f}s, sleep payload "
                    f"{rounds[0]:.2f}s/{rounds[1]:.2f}s, zero-delay "
                    f"control {c_elapsed:.2f}s; statistical "
                    f"differential over {seq.rounds} interleaved "
                    f"rounds supports the effect (median diff "
                    f"{seq.result.median_diff:.2f}s, adjusted p "
                    f"{seq.result.adjusted_p_value:.4f}, Cliff's "
                    f"delta {seq.result.cliffs_delta:.2f})"),
                extra={"negative_control": {
                    "control_elapsed_s": round(c_elapsed, 2),
                    "confirmation_round_passed": True,
                }, "diff_stats": seq.to_dict()},
            )
            return finding
        finding.confidence = "POSSIBLE"
        meta["validation_note"] = (
            "Command-injection time differential did not reproduce "
            "during validation.")
        return finding
