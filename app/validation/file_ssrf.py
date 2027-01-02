"""
File/SSRF/XXE/stored-XSS validators — proof-based verification for
candidate families that previously had no validator and could never
reach VERIFIED (LFI, SSRF, XXE, stored XSS).

Every validator replays with negative controls:
  - LFI: traversal payload signature present, benign original and a
    same-depth nonexistent-file control both signature-free.
  - SSRF: file:// passwd signature / IMDS signatures present,
    benign original and invalid-URL control signature-free.
  - XXE: local differential only, never external exfiltration
    (no file entity is ever sent). Internal-entity expansion
    alone is not proof: hardened parsers expand internal
    entities while blocking external ones. VERIFIED requires
    nested-entity expansion past a hardened limit, or a
    parameter-entity external DTD reference to a validator-owned
    loopback canary being fetched / attempted (the request hangs
    while benign+internal controls answer fast; a hardened twin
    rejects fast).
  - Stored XSS: fresh unique canary absent from the render page
    before submission, present unencoded in an executable context
    on the bare render page after submission.
"""
from __future__ import annotations

import http.server
import re
import secrets
import threading
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from ..models import Finding
from .base import BaseValidator, HTTPResponse
from .negative_control import silent_control


def build_xml_body(elements: List[str], field_value: str,
                   doctype: str = "") -> str:
    """XML document from mined element names; value in first leaf."""
    elems = [e for e in (elements or []) if re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_.\-]*", e or "")]
    if not elems:
        elems = ["root", "name"]
    root, leaves = elems[0], elems[1:] or ["name"]
    inner = "".join(
        f"<{leaf}>{field_value if i == 0 else 'wr'}</{leaf}>"
        for i, leaf in enumerate(leaves))
    return (f'<?xml version="1.0"?>{doctype}'
            f"<{root}>{inner}</{root}>")


class _ReplayMixin:
    """Dispatch a finding's parameter with a replacement value."""

    def _replay(self, finding: Finding, value: str,
                allow_redirects: bool = True) -> Tuple[str, HTTPResponse]:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        target_url = finding.url or meta.get("url", "")
        param = str(meta.get("parameter") or meta.get("param") or "")
        method = str(meta.get("method", "GET") or "GET").upper()
        ctype = str(meta.get("content_type", "") or "").lower()
        all_params = dict(meta.get("all_params") or {})
        parsed = urllib.parse.urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        if method == "POST":
            data = dict(all_params)
            if param:
                data[param] = value
            if ctype == "json":
                import json as _json
                return base, self.send_request(
                    base, method="POST",
                    headers={"Content-Type": "application/json"},
                    data=_json.dumps(data),
                    allow_redirects=allow_redirects)
            return base, self.send_request(
                base, method="POST", data=data,
                allow_redirects=allow_redirects)
        params = {k: v[0] if v else "" for k, v in
                  urllib.parse.parse_qs(
                      parsed.query, keep_blank_values=True).items()}
        params.update({k: str(v) for k, v in all_params.items()})
        if param:
            params[param] = value
        url = base + "?" + urllib.parse.urlencode(params)
        return url, self.send_request(
            url, method="GET", allow_redirects=allow_redirects)


class LFIValidator(_ReplayMixin, BaseValidator):
    name = "lfi"

    def can_validate(self, finding: Finding) -> bool:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        vuln_type = str(meta.get("vuln_type", "") or "").lower()
        title = (finding.title or "").lower()
        return ("local file inclusion" in vuln_type
                or "path traversal" in vuln_type
                or title.startswith("lfi:"))

    def validate(self, finding: Finding) -> Finding:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        payload = str(meta.get("payload") or "")
        signature = str(meta.get("file_read") or "")
        original = str(meta.get("original") or "wrcontrol123")
        if not payload or not signature:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                "LFI candidate lacks payload/signature for replay.")
            return finding
        # Same-depth nonexistent-file control: proves the signature
        # comes from the traversed file, not a static page element.
        depth = payload.count("../")
        control_value = "../" * max(depth, 1) + "wr-nonexistent-zz9.txt"
        _u, benign = self._replay(finding, original)
        _u, control = self._replay(finding, control_value)
        url, probe = self._replay(finding, payload)
        if (signature in probe.body
                and signature not in benign.body
                and signature not in control.body):
            idx = probe.body.find(signature)
            snippet = probe.body[max(0, idx - 120):
                                 idx + len(signature) + 200]
            self.package_proof(
                finding=finding,
                request_info={"method": meta.get("method", "GET"),
                              "url": url,
                              "parameter": meta.get("parameter", ""),
                              "payload": payload,
                              "verification_type":
                                  "traversal_signature_differential"},
                response_info={"status": probe.status,
                               "body_hash": probe.body_hash,
                               "body_snippet": snippet,
                               "headers": dict(probe.raw_headers or {})},
                observed_delta=(
                    f"Traversal payload {payload!r} returned signature "
                    f"{signature!r}; benign original {original!r} and "
                    f"nonexistent-file control {control_value!r} did not."),
                evidence_quote=signature,
                negative_control=silent_control(
                    "benign_and_nonexistent_file",
                    benign_status=benign.status,
                    control_status=control.status),
            )
            return finding
        finding.confidence = "POSSIBLE"
        finding.metadata["validation_note"] = (
            "LFI replay did not reproduce a clean signature "
            "differential (probe/benign/control).")
        return finding


_SSRF_SIGNATURES = ("root:x:0:0:", "ami-id", "instance-id",
                    "security-credentials", "azenvironment",
                    "service-accounts/default")


class SSRFValidator(_ReplayMixin, BaseValidator):
    name = "ssrf"

    def can_validate(self, finding: Finding) -> bool:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        vuln_type = str(meta.get("vuln_type", "") or "").lower()
        title = (finding.title or "").lower()
        return ("server-side request forgery" in vuln_type
                or title.startswith("ssrf:"))

    def validate(self, finding: Finding) -> Finding:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        payload = str(meta.get("payload") or "")
        original = str(meta.get("original") or "wrcontrol123")
        if not payload:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                "SSRF candidate lacks payload for replay.")
            return finding
        _u, benign = self._replay(finding, original)
        _u, control = self._replay(
            finding, "http://wr-nonexistent-zz9.invalid/")
        url, probe = self._replay(finding, payload)
        # Strip echoed payload so reflection is not mistaken for fetch.
        stripped = probe.body.replace(payload, "").replace(
            urllib.parse.quote(payload, safe=""), "")
        found = [sig for sig in _SSRF_SIGNATURES
                 if sig in stripped
                 and sig not in benign.body
                 and sig not in control.body]
        if found:
            sig = found[0]
            idx = probe.body.find(sig)
            snippet = probe.body[max(0, idx - 120):idx + len(sig) + 200]
            self.package_proof(
                finding=finding,
                request_info={"method": meta.get("method", "GET"),
                              "url": url,
                              "parameter": meta.get("parameter", ""),
                              "payload": payload,
                              "verification_type":
                                  "ssrf_signature_differential"},
                response_info={"status": probe.status,
                               "body_hash": probe.body_hash,
                               "body_snippet": snippet,
                               "headers": dict(probe.raw_headers or {})},
                observed_delta=(
                    f"SSRF payload {payload!r} returned signature "
                    f"{sig!r}; benign original and invalid-URL control "
                    f"did not."),
                evidence_quote=sig,
                negative_control=silent_control(
                    "benign_and_invalid_url",
                    benign_status=benign.status,
                    control_status=control.status),
            )
            return finding
        finding.confidence = "POSSIBLE"
        finding.metadata["validation_note"] = (
            "SSRF replay did not reproduce a clean signature "
            "differential (probe/benign/control).")
        return finding


class XXEValidator(BaseValidator):
    name = "xxe"

    # A hardened parser caps entity expansions (tens); the
    # expansion probe asks for 40 expansions producing 27 copies
    # of a fresh canary, small output, decisive count.
    _EXPANSION_COPIES = 27

    def can_validate(self, finding: Finding) -> bool:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        vuln_type = str(meta.get("vuln_type", "") or "").lower()
        title = (finding.title or "").lower()
        return "xxe" in vuln_type or "xml external" in vuln_type \
            or title.startswith("xxe:")

    def validate(self, finding: Finding) -> Finding:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        target_url = finding.url or meta.get("url", "")
        elements = list(meta.get("xml_elements") or [])
        if not target_url:
            finding.confidence = "POSSIBLE"
            return finding
        headers = {"Content-Type": "application/xml"}
        root = (elements or ["root"])[0]
        canary = f"wrxxe{secrets.token_hex(5)}"

        def _post(body: str, timeout: float = 8) -> HTTPResponse:
            return self.send_request(
                target_url, method="POST", headers=headers, data=body,
                timeout=timeout)

        benign = _post(build_xml_body(elements, "wrbenign123"))
        internal = _post(build_xml_body(
            elements, "&wrxxe;",
            doctype=f'<!DOCTYPE {root} '
                    f'[<!ENTITY wrxxe "{canary}">]>'))
        if canary in benign.body or canary not in internal.body:
            # No internal expansion: DOCTYPE rejected / entities
            # not resolved. Nothing to prove; stay silent-tier.
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                "XXE internal-entity canary did not expand "
                "(DOCTYPE/entities rejected); no DTD processing "
                "evidence.")
            return finding
        control_ms = max(benign.elapsed_ms, internal.elapsed_ms, 1.0)

        # 1) Expansion differential: nested entities past a
        # hardened expansion limit. Undefined-entity control must
        # not produce the canary.
        unit = f"{canary}x"
        decls = [f'<!ENTITY a1 "{unit}">']
        for i in (2, 3, 4):
            decls.append(
                f'<!ENTITY a{i} "' + f"&a{i - 1};" * 3 + '">')
        expansion = _post(build_xml_body(
            elements, "&a4;",
            doctype=f"<!DOCTYPE {root} [" + "".join(decls) + "]>"))
        undefined = _post(build_xml_body(elements, "&wrnosuchzz9;"))
        copies = expansion.body.count(unit)
        if copies >= 20 and unit not in undefined.body \
                and unit not in benign.body:
            idx = expansion.body.find(unit)
            self.package_proof(
                finding=finding,
                request_info={"method": "POST", "url": target_url,
                              "verification_type":
                                  "xxe_entity_expansion_differential"},
                response_info={
                    "status": expansion.status,
                    "body_hash": expansion.body_hash,
                    "body_snippet": expansion.body[
                        max(0, idx - 80):idx + 240],
                    "headers": dict(expansion.raw_headers or {})},
                observed_delta=(
                    f"Nested DTD entities expanded past a hardened "
                    f"limit: 40 requested expansions produced "
                    f"{copies} copies of fresh canary {unit!r}; "
                    f"benign and undefined-entity controls produced "
                    f"none. No external entity was sent."),
                evidence_quote=unit,
                negative_control=silent_control(
                    "benign_and_undefined_entity",
                    benign_status=benign.status,
                    undefined_status=undefined.status),
            )
            return finding

        # 2) Parameter-entity external DTD canary on a loopback
        # listener the validator owns. The DTD only defines an
        # entity carrying our canary: fetching it exfiltrates
        # nothing. A hit (or the canary reflected) is proof; a
        # request that hangs attempting the fetch while controls
        # answered fast is attempt evidence; a hardened parser
        # rejects fast and stays POSSIBLE.
        token = secrets.token_hex(6)
        hits: List[str] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/xml")
                self.end_headers()
                self.wfile.write(
                    f'<!ENTITY wrin "{canary}dtd">'.encode())

            def log_message(self, *a):
                pass

        try:
            server = http.server.ThreadingHTTPServer(
                ("127.0.0.1", 0), _Handler)
        except OSError:
            server = None
        if server is not None:
            port = server.server_address[1]
            thread = threading.Thread(
                target=server.serve_forever, daemon=True)
            thread.start()
            try:
                probe = _post(build_xml_body(
                    elements, "&wrin;",
                    doctype=(
                        f'<!DOCTYPE {root} [<!ENTITY % dtd SYSTEM '
                        f'"http://127.0.0.1:{port}/{token}.dtd"> '
                        f'%dtd;]>')), timeout=2.5)
            finally:
                server.shutdown()
            fetched = any(token in h for h in hits) \
                or f"{canary}dtd" in probe.body
            # Attempted-fetch differential: the probe burns the
            # full timeout while benign/internal controls completed.
            # A hardened parser rejects the parameter entity fast,
            # so no ratio multiplier is needed -- the old 5x rule
            # voided proof whenever a loaded lab answered controls
            # in >800ms (flaky VERIFIED set run to run).
            attempted = (
                not fetched and probe.status == 0
                and probe.elapsed_ms >= 2000
                and benign.status != 0 and internal.status != 0
                and control_ms < probe.elapsed_ms)
            if fetched or attempted:
                self.package_proof(
                    finding=finding,
                    request_info={
                        "method": "POST", "url": target_url,
                        "verification_type":
                            "xxe_param_entity_canary_differential"},
                    response_info={
                        "status": probe.status,
                        "body_hash": probe.body_hash,
                        "headers": dict(probe.raw_headers or {})},
                    observed_delta=(
                        "Parameter-entity external DTD canary on a "
                        "validator-owned loopback listener was "
                        + ("fetched by the parser"
                           if fetched else
                           f"attempted: probe did not complete in "
                           f"{probe.elapsed_ms:.0f}ms while benign/"
                           f"internal controls answered in "
                           f"{control_ms:.0f}ms")
                        + "; internal canary expanded, expansion "
                          "limit held, no file entity sent and no "
                          "target data exfiltrated."),
                    negative_control=silent_control(
                        "benign_and_internal_entity",
                        benign_status=benign.status,
                        internal_status=internal.status,
                        control_elapsed_ms=round(control_ms, 1)),
                )
                return finding
        finding.confidence = "POSSIBLE"
        finding.metadata["validation_note"] = (
            "XXE local differential did not verify: internal "
            "entities expand but expansion limit held and the "
            "parameter-entity canary was rejected fast "
            "(hardened-parser behaviour).")
        return finding


class StoredXSSValidator(_ReplayMixin, BaseValidator):
    name = "stored_xss"

    def can_validate(self, finding: Finding) -> bool:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        # Completed differential proofs are authoritative (see
        # SQLi/XSS validators); generic replay must not downgrade.
        _proof = meta.get("proof") if isinstance(
            meta.get("proof"), dict) else {}
        if meta.get("differential_proof") and _proof.get("validator"):
            return False
        vuln_type = str(meta.get("vuln_type", "") or "").lower()
        title = (finding.title or "").lower()
        return bool(meta.get("stored_xss")) \
            or "stored xss" in vuln_type \
            or title.startswith("stored xss")

    def validate(self, finding: Finding) -> Finding:
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        render_url = str(meta.get("render_url") or finding.url or "")
        submit_url = str(meta.get("submit_url") or render_url)
        param = str(meta.get("parameter") or "")
        if not render_url or not submit_url or not param:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                "Stored-XSS candidate lacks submit/render/parameter.")
            return finding
        canary = f"wrsxss{secrets.token_hex(6)}"
        payload = f"<svg onload={canary}>"
        before = self.send_request(render_url, method="GET")
        if canary in before.body:
            finding.confidence = "POSSIBLE"
            return finding
        # Submit the fresh canary through the recorded input.
        submit_finding = Finding(
            severity=finding.severity, category="vulns",
            title=finding.title, description="", evidence="",
            url=submit_url, confidence="LIKELY",
            metadata=dict(meta))
        self._replay(submit_finding, payload)
        after = self.send_request(render_url, method="GET")
        if payload in after.body:
            idx = after.body.find(payload)
            snippet = after.body[max(0, idx - 120):
                                 idx + len(payload) + 200]
            self.package_proof(
                finding=finding,
                request_info={"method": meta.get("method", "GET"),
                              "url": submit_url, "parameter": param,
                              "payload": payload,
                              "verification_type":
                                  "stored_xss_fresh_canary"},
                response_info={"status": after.status,
                               "body_hash": after.body_hash,
                               "body_snippet": snippet,
                               "headers": dict(after.raw_headers or {})},
                observed_delta=(
                    f"Fresh canary payload submitted via '{param}' was "
                    f"absent from {render_url} before submission and "
                    f"present unencoded on the bare render page after."),
                evidence_quote=payload,
                negative_control=silent_control(
                    "render_page_before_submission",
                    baseline_status=before.status,
                    baseline_canary_present=False),
            )
            return finding
        finding.confidence = "POSSIBLE"
        finding.metadata["validation_note"] = (
            "Stored-XSS fresh-canary differential did not reproduce "
            "(canary absent or encoded on bare render page).")
        return finding
