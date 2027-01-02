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

import re
import urllib.parse
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlencode, urlparse

from ..models import Finding
from .base import BaseValidator, HTTPResponse
from .negative_control import silent_control


_EXTERNAL_TARGET = "https://attacker.example.com/defense-proof"
_EXTERNAL_HOST = "attacker.example.com"
_SCHEME_RELATIVE = "//attacker.example.com/defense-proof"


def browser_redirect_host(location: str, base_scheme: str = "") -> str:
    """Host a browser navigates to for a Location value, or "".

    WHATWG URL parsing, the parts filters get wrong: leading
    C0-control/space is stripped, ASCII tab/LF/CR are removed
    anywhere, backslash counts as slash for special schemes,
    and extra slashes before the authority are skipped, so
    ``/\\evil.com``, ``\\/evil.com``, ``///evil.com``,
    ``/<TAB>/evil.com`` and `` https://evil.com`` all leave the
    origin while naive prefix checks pass them. An
    origin-prefixing server (``http://host`` + input) flips
    host on ``@evil.com`` input via userinfo, but
    ``http://host/`` + input never does: the slash terminates
    the authority, whatever follows is path. Relative
    references (``@evil.com``, ``/@evil.com``, ``/x?url=...``)
    have no host and return "".

    Scheme-colon form (``https:evil.com``, ``https:/evil.com``)
    is cross-origin only when the scheme differs from the
    page's: same-scheme it is a relative path. Pass
    ``base_scheme`` (the request URL's scheme) for proof;
    without it the form is reported as a host, matching the
    cross-scheme reading.
    """
    if not location:
        return ""
    value = location.strip(" \t\r\n\x00\x01\x02\x03\x04\x05\x06\x07"
                           "\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13"
                           "\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c"
                           "\x1d\x1e\x1f")
    value = value.replace("\t", "").replace("\r", "").replace("\n", "")
    value = value.replace("\\", "/")
    authority = ""
    scheme_match = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*):", value)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme not in ("http", "https", "ws", "wss", "ftp"):
            return ""
        rest = value[scheme_match.end():]
        if rest.startswith("//"):
            # Extra slashes are skipped: https:///evil.com and
            # https:////evil.com both navigate to evil.com.
            authority = rest[2:].lstrip("/")
        elif base_scheme and base_scheme.lower() == scheme:
            # Same-scheme "https:evil.com" / "https:/evil.com"
            # resolve as a relative path on the current origin.
            return ""
        else:
            authority = rest.lstrip("/") if rest.startswith("/") \
                else rest
    elif value.startswith("//"):
        authority = value[2:].lstrip("/")
    else:
        return ""
    authority = re.split(r"[/?#]", authority, maxsplit=1)[0]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    host = authority.split(":", 1)[0].strip().lower()
    host = urllib.parse.unquote(host).rstrip(".")
    if not host or " " in host:
        return ""
    return host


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

        # 2. Probe requests: candidate payload verbatim (a leading
        # space is the bypass, do not strip it), then the filter-
        # bypass family against the attacker host: absolute,
        # scheme-relative, backslash-authority, leading-space
        # absolute, and "@host" for origin-prefixing servers.
        test_payloads = []
        candidate_payload = finding.metadata.get("payload") or finding.metadata.get("redirect_to")
        if candidate_payload and isinstance(candidate_payload, str) \
                and candidate_payload:
            test_payloads.append(candidate_payload)

        param_orig = params.get(param, [""])[0]
        if param_orig and param_orig not in test_payloads and (
                browser_redirect_host(param_orig,
                                      base_scheme=parsed.scheme)
                or param_orig.startswith(("/", "\\", "@", " "))):
            test_payloads.append(param_orig)

        # Bypass family: absolute, scheme-relative, backslash
        # authority, leading-space absolute, "@host" against
        # origin-prefixing servers, "///host" compensating a
        # server that strips one leading slash before reflecting,
        # "/@host" against require-slash-then-strip-then-prefix,
        # tab-between-slashes and leading-C0 against blocklists
        # (WHATWG removes tab / strips C0), and scheme-colon
        # forms (cross-scheme only; proof is base-scheme aware).
        for default_p in (
                _EXTERNAL_TARGET, _SCHEME_RELATIVE,
                f"/\\{_EXTERNAL_HOST}/defense-proof",
                f"\\/{_EXTERNAL_HOST}/defense-proof",
                f" {_EXTERNAL_TARGET}",
                f"@{_EXTERNAL_HOST}",
                f"///{_EXTERNAL_HOST}/defense-proof",
                f"/@{_EXTERNAL_HOST}",
                f"/\t/{_EXTERNAL_HOST}/defense-proof",
                f"\x01//{_EXTERNAL_HOST}/defense-proof",
                f"https:{_EXTERNAL_HOST}",
                f"http:{_EXTERNAL_HOST}"):
            if default_p not in test_payloads:
                test_payloads.append(default_p)

        origin_host = (parsed.hostname or "").lower()
        for payload in test_payloads:
            probe_params = dict(params)
            probe_params[param] = [payload]
            probe_url = urllib.parse.urlunparse(parsed._replace(query=urlencode(probe_params, doseq=True)))

            probe = self.send_request(probe_url, method="GET", allow_redirects=False)
            probe_loc = probe.header("location").strip()

            # Verification: HTTP 3xx and the browser-interpreted
            # Location host is the external target host.
            if probe.status in (301, 302, 303, 307, 308) and probe_loc:
                loc_host = browser_redirect_host(
                    probe_loc, base_scheme=parsed.scheme)
                expected_host = browser_redirect_host(
                    payload, base_scheme=parsed.scheme)
                if not expected_host:
                    m = re.search(
                        r"@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", payload)
                    expected_host = m.group(1).lower() if m else ""
                target_netloc = expected_host or _EXTERNAL_HOST
                is_external_target = bool(loc_host) and \
                    loc_host != origin_host and bool(expected_host) and (
                        loc_host == expected_host
                        or loc_host.endswith(f".{expected_host}"))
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
                        negative_control=silent_control(
                            "baseline_location",
                            baseline_location=baseline_loc or "<none>"),
                    )
                    return finding

        finding.confidence = "POSSIBLE"
        finding.metadata["validation_note"] = (
            "Open redirect validation failed: Location header did not strictly match external redirection target."
        )
        return finding
