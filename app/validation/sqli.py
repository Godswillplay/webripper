"""
SQLiValidator — Proof-based differential verification for SQL Injection candidates.

Methodology:
  1. Executes baseline request to establish clean response characteristics (timing, length, error state).
  2. Executes differential probes:
     a) Error signature delta: syntax breaker probe reveals authentic DB error absent in baseline.
     b) Boolean condition delta: TRUE condition matches baseline while FALSE condition differs.
     c) Timing delta: time-delay probe incurs a measurable server-side delay (> 1.8s differential),
        confirmed by the statistical differential core (app.diff_stats) over interleaved
        baseline/probe rounds; unstable controls abstain instead of verifying.
  3. Elevates finding confidence to "VERIFIED" only when a machine-checkable differential delta is confirmed.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlparse

from ..models import Finding
from .base import BaseValidator, DifferentialDelta, HTTPResponse
from .negative_control import silent_control


_KNOWN_SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql_",
    "check the manual that corresponds to your mysql server version",
    "unknown column",
    "operand should contain",
    "pg_query(): query failed",
    "syntax error at or near",
    "valid postgresql result",
    "invalid input syntax for type",
    "operator does not exist",
    "unterminated quoted string at or near",
    "sqlite3.operationalerror",
    "sqlite3.warning",
    "sqlite_error",
    "sqlite3::",
    "unrecognized token",
    "no such column",
    "incomplete input",
    "ora-00933",
    "ora-01756",
    "ora-00942",
    "unclosed quotation mark",
    "microsoft ole db provider for odbc drivers",
    "sql syntax error",
    "syntax error",
    "sqlstate[42000]",
    "sqlstate[22p02]",
    "sqlstate[42883]",
    "org.hibernate.exception",
    "system.data.sqlclient.sqlexception",
    # UNION column-count oracle (strong: only a real UNION parse emits it)
    "same number of result columns",
    "same number of columns",
    "all selects to have the same number",
    "each union query must have",
    "different number of columns",
    "ora-01789",
]

# Error signatures that alone are insufficient to confirm SQLi without a boolean differential
_REQUIRE_BOOLEAN_DIFF_ERRORS = frozenset({
    "syntax error",
    "sqlite3.operationalerror",
    "sqlite3.warning",
    "unrecognized token",
    "incomplete input",
    "no such column",
    "sqlite_error",
    "sqlite3::",
    "invalid input syntax for type",
    "operator does not exist",
    "unknown column",
    "operand should contain",
    "sqlstate[22p02]",
    "sqlstate[42883]",
})


class SQLiValidator(BaseValidator):
    """Differential validator for candidate SQL Injection findings."""

    name = "sqli"

    def can_validate(self, finding: Finding) -> bool:
        """Match SQLi candidates without hijacking unrelated vulnerability types."""
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        # Assignment-proof findings already carry a primed
        # differential proof with controls; the recorded proof is
        # authoritative (unprimed replay would 500 on stateful
        # assignment endpoints and downgrade a proven hit).
        _proof = meta.get("proof") if isinstance(meta.get("proof"), dict) else {}
        if meta.get("assignment_proof") and \
                _proof.get("validator") == "assignment_proof":
            return False
        # Completed differential proofs (identity/captcha-primed,
        # controls included) are authoritative; unprimed generic
        # replay cannot reproduce them and must not downgrade.
        if meta.get("differential_proof") and _proof.get("validator"):
            return False
        title = (finding.title or "").lower()
        desc = (finding.description or "").lower()
        cat = (finding.category or "").lower()
        vuln_type = str(meta.get("vuln_type", "") or "").lower()

        if cat == "vulns":
            if vuln_type:
                return "sql" in vuln_type
            if any(other in title for other in ("ssrf", "lfi", "xss", "redirect", "xxe", "ssti", "rce", "command injection")):
                return False
            return "sqli" in title or "sql injection" in title or "sql injection" in desc

        if cat in (
            "headers", "paths", "exposed_files", "secrets", "cookies",
            "forms", "endpoints", "javascript", "cors", "tech", "emails", "waf",
        ):
            return False

        return (
            cat == "sqli"
            or "sqli" in title
            or "sql injection" in desc
            or "sql" in vuln_type
        )

    def _validate_templated_path(self, finding: Finding, target_url: str,
                                 param: str, meta: Dict[str, Any]) -> Finding:
        proof = meta.get("proof") if isinstance(meta.get("proof"), dict) else {}
        req = proof.get("request") if isinstance(proof.get("request"), dict) else {}
        true_payload = str(req.get("payload_true") or meta.get("payload_true")
                           or "' OR 1=1--")
        false_payload = str(req.get("payload_false") or meta.get("payload_false")
                            or "' OR 1=2--")

        def _probe(value: str):
            url = re.sub(r"\{[^}]+\}", urllib.parse.quote(value, safe=""),
                         target_url, count=1)
            return url, self.send_request(url, method="GET")

        control_url, control = _probe("webripper-nonexistent-zz9")
        true_url, true_resp = _probe(true_payload)
        false_url, false_resp = _probe(false_payload)
        record = (true_resp.status == 200
                  and (true_resp.body or "").strip().startswith(("{", "[")))
        if (record and not control.error and not false_resp.error
                and not (control.status == 200 and control.body == true_resp.body)
                and not (false_resp.status == 200
                         and false_resp.body == true_resp.body)
                and not (control.status == 200 and false_resp.status == 200)):
            self.package_proof(
                finding=finding,
                request_info={
                    "method": "GET",
                    "url": true_url,
                    "parameter": param,
                    "payload_true": true_payload,
                    "payload_false": false_payload,
                    "verification_type": "templated_path_differential",
                },
                response_info={
                    "status_control": control.status,
                    "status_true": true_resp.status,
                    "status_false": false_resp.status,
                    "hash_true": true_resp.body_hash,
                    "hash_false": false_resp.body_hash,
                },
                observed_delta=(
                    f"Templated-path differential confirmed: synthetic id "
                    f"HTTP {control.status}, TRUE probe {true_payload!r} "
                    f"returned a record (HTTP 200), FALSE control "
                    f"{false_payload!r} HTTP {false_resp.status}."),
                negative_control=silent_control(
                    "nonexistent_and_false_condition",
                    control_status=control.status,
                    false_status=false_resp.status),
            )
            return finding
        finding.confidence = "POSSIBLE"
        finding.metadata["validation_note"] = (
            "Templated-path differential (control/true/false) did not "
            "reproduce a record-returning true condition.")
        return finding

    def validate(self, finding: Finding) -> Finding:
        """Perform differential baseline vs probe verification for SQLi (GET and POST)."""
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        target_url = finding.url or meta.get("url", "")
        param = meta.get("parameter") or meta.get("param") or ""
        method = str(meta.get("method", "GET") or "GET").upper()
        is_post = (method == "POST")
        content_type = str(meta.get("content_type", "") or "").lower()

        if not target_url:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "No target URL provided for SQLi differential verification."
            return finding

        parsed = urlparse(target_url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        if not param and params:
            param = list(params.keys())[0]

        # Templated path parameter (e.g. /users/v1/{username}): the
        # injectable input is the path segment itself. Replay the
        # control / true / false differential by substitution.
        template_match = re.search(r"\{([^}]+)\}", parsed.path or "")
        if template_match and not params:
            return self._validate_templated_path(
                finding, target_url, template_match.group(1), meta)

        if not param:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "No injectable parameter identified for differential analysis."
            return finding

        raw_val = params.get(param, ["1"])[0]
        injected_payload = str(meta.get("payload", "") or "")
        meta_orig = meta.get("original")

        def _has_sqli_syntax(val: str) -> bool:
            if not val:
                return False
            if injected_payload and val == injected_payload:
                return True
            if any(ch in val for ch in ("'", '"', ";", "--", "/*", "*/")):
                return True
            if re.search(r"\b(?:OR|AND|UNION|SELECT|SLEEP|WAITFOR|PG_SLEEP)\b", val, re.IGNORECASE):
                return True
            return False

        if meta_orig is not None and str(meta_orig) != "" and not _has_sqli_syntax(str(meta_orig)):
            orig_val = str(meta_orig)
        elif not _has_sqli_syntax(raw_val) and raw_val != "":
            orig_val = raw_val
        else:
            orig_val = "1"
        # Placeholder originals poison numeric contexts (id=test
        # raises a conversion error that masks the oracle).
        if orig_val in ("test", "wrcontrol123") and (
                param.lower().endswith("id")
                or re.search(r"(?:^|_)(?:uid|pid|num|number|count|"
                             r"qty|amount|price|age|year|page|limit|"
                             r"offset)$", param, re.IGNORECASE)):
            orig_val = "1"

        base_post_params: Dict[str, str] = {}
        if is_post:
            all_p = meta.get("all_params")
            if isinstance(all_p, dict):
                base_post_params = {str(k): str(v) for k, v in all_p.items()}
            else:
                base_post_params = {k: (v[0] if v else "") for k, v in params.items()}

        def build_probe_url(injected_val: str) -> str:
            probe_params = dict(params)
            probe_params[param] = [injected_val]
            new_query = urlencode(probe_params, doseq=True)
            return urllib.parse.urlunparse(parsed._replace(query=new_query))

        def _send_probe(injected_val: str, timeout: Optional[float] = None,
                        overrides: Optional[Dict[str, str]] = None,
                        probe_param: Optional[str] = None,
                        ) -> Tuple[str, HTTPResponse]:
            if is_post:
                payload_dict = dict(base_post_params)
                payload_dict[probe_param or param] = injected_val
                if overrides:
                    payload_dict.update(overrides)
                if content_type == "json":
                    resp = self.send_request(
                        target_url,
                        method="POST",
                        headers={"Content-Type": "application/json"},
                        data=json.dumps(payload_dict),
                        timeout=timeout,
                    )
                else:
                    resp = self.send_request(
                        target_url,
                        method="POST",
                        data=payload_dict,
                        timeout=timeout,
                    )
                return target_url, resp
            probe_params = dict(params)
            probe_params[probe_param or param] = [injected_val]
            if overrides:
                for k, v in overrides.items():
                    probe_params[k] = [v]
            probe_url = urllib.parse.urlunparse(
                parsed._replace(query=urlencode(probe_params, doseq=True)))
            return probe_url, self.send_request(probe_url, method="GET", timeout=timeout)

        req_method = "POST" if is_post else "GET"

        # Auth-form candidates are credential attempts: without
        # explicit authorization nothing is replayed at all.
        if meta.get("auth_form") and not bool(
                getattr(self.settings, "authorized", False)):
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                "Auth-form SQLi candidate not replayed: credential "
                "attempts require --authorized.")
            return finding

        # -------------------------------------------------------------------
        # 1. Baseline Request (clean benign parameter value, never payload)
        # -------------------------------------------------------------------
        _, baseline = _send_probe(orig_val)
        if baseline.error:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = f"Baseline request failed: {baseline.error}"
            return finding

        # -------------------------------------------------------------------
        # 1b. Auth-form bypass differential, authorized-gated.
        # Credential attempts (injection payloads against a login
        # form) only run with explicit authorization. Baseline is a
        # benign nonexistent identity -- classic form apps re-render
        # silently on empty fields, so the original empty values
        # carry no denial signal. Success is judged relative to the
        # denied baseline (final URL + markers) with a
        # false-condition control (app.injection_probes).
        # -------------------------------------------------------------------
        from ..injection_probes import (
            AUTH_BYPASS_PAIRS, AuthResponse, auth_bypass_confirmed,
            pick_auth_fields,
        )
        import secrets as _secrets
        authorized = bool(getattr(self.settings, "authorized", False))
        if meta.get("auth_form"):
            auth_fields = (str(meta.get("identity_field") or param),
                           str(meta.get("password_field") or ""))
        else:
            auth_fields = pick_auth_fields(
                param, base_post_params or {
                    k: (v[0] if v else "") for k, v in params.items()},
                parsed.path)
        if authorized and auth_fields:
            identity_field, password_field = auth_fields
            benign_user = "wr_no_such_user_" + _secrets.token_hex(4)
            benign_pass = "WrWrong!" + _secrets.token_hex(4)
            overrides = ({password_field: benign_pass}
                         if password_field else None)

            def _auth_probe(value: str):
                url, resp = _send_probe(
                    value, overrides=overrides,
                    probe_param=identity_field)
                return url, AuthResponse(resp.status, resp.url, resp.body), resp

            _b_url, auth_baseline, _b_resp = _auth_probe(benign_user)
            if auth_baseline.looks_denied():
                pairs = []
                if meta.get("payload_true") and meta.get("payload_false"):
                    pairs.append((str(meta["payload_true"]),
                                  str(meta["payload_false"])))
                pairs.extend(p for p in AUTH_BYPASS_PAIRS
                             if p not in pairs)
                for tp, fp in pairs:
                    t_url, t_resp, t_raw = _auth_probe(tp)
                    if t_raw.error or not t_resp.is_success_vs(auth_baseline):
                        continue
                    _f_url, f_resp, f_raw = _auth_probe(fp)
                    if f_raw.error or not auth_bypass_confirmed(
                            auth_baseline, t_resp, f_resp):
                        continue
                    self.package_proof(
                        finding=finding,
                        request_info={
                            "method": req_method,
                            "url": t_url,
                            "parameter": identity_field,
                            "payload_true": tp,
                            "payload_false": fp,
                            "content_type": content_type or "query",
                            "verification_type": "auth_bypass_differential",
                        },
                        response_info={
                            "status_baseline": auth_baseline.status,
                            "path_baseline": auth_baseline.path,
                            "status_true": t_resp.status,
                            "path_true": t_resp.path,
                            "status_false": f_resp.status,
                            "path_false": f_resp.path,
                            "hash_true": t_raw.body_hash,
                            "hash_false": f_raw.body_hash,
                        },
                        observed_delta=(
                            f"Auth-bypass differential confirmed: benign "
                            f"nonexistent user denied (HTTP "
                            f"{auth_baseline.status} {auth_baseline.path}), "
                            f"TRUE probe {tp!r} reached auth success "
                            f"(HTTP {t_resp.status} {t_resp.path}), "
                            f"FALSE control {fp!r} stayed denied "
                            f"(HTTP {f_resp.status} {f_resp.path})."
                        ),
                        negative_control=silent_control(
                            "benign_user_and_false_condition",
                            baseline_status=auth_baseline.status,
                            false_status=f_resp.status),
                    )
                    return finding

        # Replay the scanner's own payload: a strong SQL error absent in
        # both baseline and an escaped-quote negative control is proof.
        if injected_payload:
            p_url, p_resp = _send_probe(injected_payload)
            if not p_resp.error:
                delta = self.compare_responses(
                    baseline, p_resp, signatures=_KNOWN_SQL_ERRORS)
                strong = [sig for sig in delta.signatures_found
                          if sig.lower() not in _REQUIRE_BOOLEAN_DIFF_ERRORS]
                if strong:
                    _c_url, c_resp = _send_probe(f"{orig_val}''")
                    c_delta = self.compare_responses(
                        baseline, c_resp, signatures=_KNOWN_SQL_ERRORS)
                    if not c_delta.signatures_found:
                        matched = strong[0]
                        vm = re.search(re.escape(matched), p_resp.body,
                                       re.IGNORECASE)
                        verbatim = vm.group(0) if vm else matched
                        snippet = p_resp.body[:500]
                        if vm:
                            snippet = p_resp.body[
                                max(0, vm.start() - 200):vm.end() + 200]
                        self.package_proof(
                            finding=finding,
                            request_info={
                                "method": req_method,
                                "url": p_url,
                                "parameter": param,
                                "payload": injected_payload,
                                "content_type": content_type or "query",
                                "verification_type": "payload_error_replay",
                            },
                            response_info={
                                "status": p_resp.status,
                                "body_hash": p_resp.body_hash,
                                "body_snippet": snippet,
                                "matched_error": verbatim,
                                "control_status": c_resp.status,
                            },
                            observed_delta=(
                                f"Scanner payload replay elicited SQL error "
                                f"'{verbatim}' absent in baseline and in the "
                                f"escaped-quote negative control."
                            ),
                            evidence_quote=verbatim if verbatim in snippet else None,
                            negative_control=silent_control(
                                "escaped_quote_control",
                                control_status=c_resp.status,
                                baseline_status=baseline.status),
                        )
                        return finding

        # -------------------------------------------------------------------
        # 1c. Empty-base LIKE differential. Search endpoints embed the
        #     term in LIKE '%q%' (often twice, parenthesized); when the
        #     recorded original matches nothing, orig-based boolean
        #     pairs cannot diverge (empty vs empty). An empty base
        #     matches everything, so TRUE keeps the full record set
        #     while FALSE empties it. A parameterized LIKE treats the
        #     payload as a literal and returns nothing for TRUE, so
        #     this cannot verify on a safe endpoint. Runs before the
        #     generic families: ~4 requests instead of ~18.
        # -------------------------------------------------------------------
        def _record_count(body: str):
            try:
                data = json.loads(body or "")
            except (ValueError, TypeError):
                return None
            if isinstance(data, list):
                return len(data)
            if isinstance(data, dict):
                for key in ("data", "items", "results", "records"):
                    if isinstance(data.get(key), list):
                        return len(data[key])
            return None

        _search_like = (
            param.lower() in ("q", "query", "search", "keyword",
                              "keywords", "term", "name", "filter")
            or "search" in (parsed.path or "").lower())
        if _search_like and not is_post:
            for tp, fp in (("%' AND '%'='", "%' AND '%'='x"),
                           ("')) AND 1=1--", "')) AND 1=2--"),
                           ("') AND 1=1--", "') AND 1=2--")):
                t_url, t_resp = _send_probe(tp)
                if t_resp.error or t_resp.status != 200:
                    continue
                t_count = _record_count(t_resp.body)
                if not t_count:
                    continue
                f_url, f_resp = _send_probe(fp)
                if f_resp.error or f_resp.status != 200:
                    continue
                f_count = _record_count(f_resp.body)
                if f_count is None or f_count >= t_count:
                    continue
                # Negative control: a nonsense literal must not also
                # return the full set (ambient/wildcard behaviour).
                _c_url, c_resp = _send_probe("wrcontrolzz9nomatch")
                c_count = _record_count(c_resp.body)
                if c_count:
                    continue
                self.package_proof(
                    finding=finding,
                    request_info={
                        "method": req_method,
                        "url_true": t_url,
                        "url_false": f_url,
                        "parameter": param,
                        "payload_true": tp,
                        "payload_false": fp,
                        "verification_type": "like_empty_base_differential",
                    },
                    response_info={
                        "status_true": t_resp.status,
                        "status_false": f_resp.status,
                        "records_true": t_count,
                        "records_false": f_count,
                        "records_control": c_count,
                        "hash_true": t_resp.body_hash,
                        "hash_false": f_resp.body_hash,
                    },
                    observed_delta=(
                        f"LIKE empty-base differential confirmed: TRUE "
                        f"probe {tp!r} returned {t_count} records, FALSE "
                        f"control {fp!r} returned {f_count}, nonsense "
                        f"literal returned {c_count}."),
                    negative_control=silent_control(
                        "false_condition_and_nonsense_literal",
                        false_records=f_count, control_records=c_count),
                )
                return finding

        # -------------------------------------------------------------------
        # 2. Boolean & Arithmetic Differential Probe (TRUE vs FALSE condition)
        # -------------------------------------------------------------------
        bool_pairs: List[Tuple[str, str]] = [
            # LIKE-pattern context (name LIKE '%q%', possibly
            # double-embedded + parenthesized): '%'='%' vs '%'='x%'.
            (f"{orig_val}%' AND '%'='", f"{orig_val}%' AND '%'='x"),
            (f"{orig_val} AND 1=1", f"{orig_val} AND 1=2"),
            (f"{orig_val}' AND '1'='1", f"{orig_val}' AND '1'='2"),
            (f'{orig_val}" AND "1"="1', f'{orig_val}" AND "1"="2'),
        ]
        if re.fullmatch(r"\d+", orig_val):
            num_val = int(orig_val)
            bool_pairs.append((f"{num_val + 1}-1", f"{num_val + 1}-2"))

        for tp, fp in bool_pairs:
            true_url, true_resp = _send_probe(tp)
            false_url, false_resp = _send_probe(fp)

            true_delta = self.compare_responses(baseline, true_resp)
            false_delta = self.compare_responses(baseline, false_resp)

            # TRUE should align with baseline, FALSE should diverge significantly
            true_matches_base = (
                true_resp.status == baseline.status
                and true_delta.similarity_ratio >= 0.80
                and abs(true_delta.length_delta) < 200
            )
            # WAF blocks, rate limits, and gateway errors are not SQL boolean divergence
            non_sqli_false_statuses = (0, 403, 429, 502, 503, 504)
            false_diverges = (
                false_resp.status not in non_sqli_false_statuses
                and (
                    false_resp.status != baseline.status
                    or false_delta.similarity_ratio < 0.70
                    or abs(false_delta.length_delta) > 50
                    # Short structured bodies diverge by one token
                    # ({"present":true} vs {"present":false}):
                    # TRUE identical to baseline while FALSE differs
                    # from both is the same boolean oracle.
                    or (false_resp.body != true_resp.body
                        and false_resp.body != baseline.body
                        and true_resp.body == baseline.body)
                )
            )

            if true_matches_base and false_diverges:
                self.package_proof(
                    finding=finding,
                    request_info={
                        "method": req_method,
                        "url_true": true_url,
                        "url_false": false_url,
                        "parameter": param,
                        "payload_true": tp,
                        "payload_false": fp,
                        "verification_type": "differential_boolean",
                    },
                    response_info={
                        "status_true": true_resp.status,
                        "status_false": false_resp.status,
                        "hash_true": true_resp.body_hash,
                        "hash_false": false_resp.body_hash,
                        "length_delta_false": false_delta.length_delta,
                    },
                    observed_delta=(
                        f"Boolean differential confirmed: TRUE probe matched baseline "
                        f"(similarity {true_delta.similarity_ratio:.2f}), FALSE probe diverged "
                        f"(similarity {false_delta.similarity_ratio:.2f}, length delta {false_delta.length_delta:+d} bytes)."
                    ),
                    extra={
                        "true_delta": true_delta.to_dict(),
                        "false_delta": false_delta.to_dict(),
                    },
                    negative_control=silent_control(
                        "false_condition",
                        false_status=false_resp.status,
                        baseline_status=baseline.status),
                )
                return finding

        # -------------------------------------------------------------------
        # 3. Error-Based Differential Probe (strong syntax errors only;
        #    numeric/ambiguous errors require boolean differential above)
        # -------------------------------------------------------------------
        vuln_type_lower = str(meta.get("vuln_type", "") or "").lower()
        requires_boolean_only = any(
            kw in vuln_type_lower for kw in ("boolean", "numeric", "blind")
        )
        observed_weak_error: Optional[str] = None
        if not requires_boolean_only:
            error_probes = [
                f"{orig_val}'",
                f'{orig_val}"',
                f"{orig_val}'\"",
                f"{orig_val}'))",
                "' UNION SELECT NULL--",
                "' UNION SELECT NULL,NULL--",
                "' UNION SELECT NULL,NULL,NULL--",
                # Parenthesized LIKE search: close pattern + parens
                # before UNION or it is a syntax error, not an oracle.
                "')) UNION SELECT NULL--",
                "') UNION SELECT NULL--",
                "')) UNION SELECT NULL,NULL--",
            ]
            for ep in error_probes:
                probe_url, probe_resp = _send_probe(ep)

                delta = self.compare_responses(baseline, probe_resp, signatures=_KNOWN_SQL_ERRORS)
                if delta.signatures_found:
                    strong_matches = [
                        sig for sig in delta.signatures_found
                        if sig.lower() not in _REQUIRE_BOOLEAN_DIFF_ERRORS
                    ]
                    if not strong_matches:
                        observed_weak_error = observed_weak_error or delta.signatures_found[0]
                        continue
                    matched_sig = strong_matches[0]
                    verbatim_m = re.search(re.escape(matched_sig), probe_resp.body, re.IGNORECASE)
                    verbatim_err = verbatim_m.group(0) if verbatim_m else matched_sig
                    if verbatim_m:
                        s_start = max(0, verbatim_m.start() - 200)
                        s_end = min(len(probe_resp.body), verbatim_m.end() + 200)
                        err_snippet = probe_resp.body[s_start:s_end]
                    else:
                        err_snippet = probe_resp.body[:500]
                    self.package_proof(
                        finding=finding,
                        request_info={
                            "method": req_method,
                            "url": probe_url,
                            "parameter": param,
                            "payload": ep,
                            "verification_type": "differential_error_signature",
                        },
                        response_info={
                            "status": probe_resp.status,
                            "body_hash": probe_resp.body_hash,
                            "body_snippet": err_snippet,
                            "headers": dict(probe_resp.raw_headers or probe_resp.headers),
                            "elapsed_ms": probe_resp.elapsed_ms,
                            "matched_error": verbatim_err,
                        },
                        observed_delta=(
                            f"SQL syntax error signature detected in probe response ('{verbatim_err}') "
                            f"which was absent in baseline response."
                        ),
                        extra={"delta": delta.to_dict()},
                        evidence_quote=verbatim_err if verbatim_err in err_snippet else None,
                        negative_control=silent_control(
                            "baseline_without_error_signature",
                            baseline_status=baseline.status,
                            baseline_signature_present=False),
                    )
                    return finding

        # -------------------------------------------------------------------
        # 4. Timing Differential Probe (Blind SQLi)
        # -------------------------------------------------------------------
        # A single slow probe against a single baseline is not proof:
        # one network hiccup manufactures it.  The existing threshold
        # (>=1800ms delta, >=1900ms absolute) remains necessary, and
        # the statistical differential core (app.diff_stats) must
        # additionally SUPPORT the effect over interleaved baseline /
        # probe rounds before this can verify.  Stats can only
        # abstain/downgrade here -- unstable controls or an
        # undecidable distribution leave the finding POSSIBLE.
        if baseline.elapsed_ms < 1000.0:  # Only test timing if baseline is fast
            time_probes = [
                f"{orig_val} AND (SELECT 1 FROM (SELECT(SLEEP(2)))a)--",
                f"{orig_val}'; WAITFOR DELAY '0:0:2'--",
                f"{orig_val} AND pg_sleep(2)--",
            ]
            for attempt, time_payload in enumerate(time_probes, start=1):
                time_url, time_resp = _send_probe(time_payload, timeout=8.0)

                timing_delta = time_resp.elapsed_ms - baseline.elapsed_ms
                if timing_delta >= 1800.0 and time_resp.elapsed_ms >= 1900.0:
                    from ..diff_stats import (
                        Decision, DiffConfig, collect_sequential)

                    def _baseline_sample():
                        _u, resp = _send_probe(orig_val)
                        if resp.error or resp.status == 0:
                            return None
                        return resp.elapsed_ms

                    def _probe_sample():
                        _u, resp = _send_probe(time_payload, timeout=8.0)
                        if resp.error or resp.status == 0:
                            return None
                        return resp.elapsed_ms

                    # Bounded confirmation: at most 5 pairs total
                    # (gate pair included), early stop on support /
                    # futility / unstable controls.  ``attempt``
                    # counts the dialects tried so far for the
                    # multiple-comparison correction.
                    seq = collect_sequential(
                        _baseline_sample, _probe_sample,
                        DiffConfig(min_effect=1500.0,
                                   min_samples_per_group=4,
                                   max_samples_per_group=8),
                        max_rounds=5, comparisons=attempt,
                        initial_pairs=[(baseline.elapsed_ms,
                                        time_resp.elapsed_ms)])
                    finding.metadata["diff_stats_timing"] = seq.to_dict()
                    if seq.decision is not Decision.SUPPORT:
                        continue
                    self.package_proof(
                        finding=finding,
                        request_info={
                            "method": req_method,
                            "url": time_url,
                            "parameter": param,
                            "payload": time_payload,
                            "verification_type": "differential_timing",
                        },
                        response_info={
                            "status": time_resp.status,
                            "baseline_elapsed_ms": baseline.elapsed_ms,
                            "probe_elapsed_ms": time_resp.elapsed_ms,
                            "delta_ms": timing_delta,
                        },
                        observed_delta=(
                            f"Time-based blind SQLi confirmed: probe took {time_resp.elapsed_ms:.1f}ms "
                            f"vs baseline {baseline.elapsed_ms:.1f}ms (+{timing_delta:.1f}ms delay); "
                            f"statistical differential over {seq.rounds} interleaved rounds "
                            f"supports the effect (median diff "
                            f"{seq.result.median_diff:.1f}ms, adjusted p "
                            f"{seq.result.adjusted_p_value:.4f}, Cliff's delta "
                            f"{seq.result.cliffs_delta:.2f})."
                        ),
                        extra={"diff_stats": seq.to_dict()},
                        negative_control=silent_control(
                            "interleaved_baseline_timing",
                            baseline_elapsed_ms=round(
                                baseline.elapsed_ms, 1),
                            rounds=seq.rounds),
                    )
                    return finding

        # If none of the differential probes confirmed a meaningful delta:
        finding.confidence = "POSSIBLE"
        if observed_weak_error:
            finding.metadata["observed_sql_error"] = observed_weak_error
            finding.metadata["validation_note"] = (
                f"Observed error signature ('{observed_weak_error}') without boolean differential confirmation; "
                f"retained as POSSIBLE."
            )
        else:
            finding.metadata["validation_note"] = (
                "Differential probes (boolean, error, timing) observed no confirmed database execution delta."
            )
        return finding
