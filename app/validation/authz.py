"""Retest validators for BOLA/IDOR and access/header-trust findings.

These were the two highest-value classes retest could not replay:
IDOR findings came back ``no_matching_validator`` and a live
header-trust bypass was called "fixed" because a generic check did
not reproduce it.  The rule here is strict:

* replay the *original proof method* (same differential: baseline vs
  spoofed header, adjacent ID vs not-found baseline, identity A vs
  identity B vs anonymous);
* ``still-present`` only when that differential reproduces;
* ``fixed`` only when the differential was fully replayed and the
  bypass is now denied;
* anything else -- missing identities, baseline no longer reachable,
  unexpected status, transport error, unknown proof shape -- is
  ``inconclusive``, never ``fixed``.
"""

from __future__ import annotations

import hashlib
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from ..http_budget import BudgetExceeded, acquire_budget
from ..ledger import record_exchange, redact_url
from ..models import Finding
from .base import BaseValidator

_MAX_BODY = 512 * 1024
_DENIAL_MARKERS = ("403 forbidden", "401 unauthorized", "access denied",
                   "not authorized", "permission denied", "login required",
                   "please log in", "please sign in")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _looks_denied(status: int, body: str) -> bool:
    if status in (401, 403):
        return True
    low = (body or "").lower()
    return status == 200 and any(m in low for m in _DENIAL_MARKERS) \
        and len(low) < 2000


def _body_differs(baseline: str, retry: str) -> bool:
    if not (retry or "").strip():
        return False
    norm = lambda t: re.sub(r"\s+", " ", (t or "").strip().lower())
    if norm(baseline) == norm(retry):
        return False
    if _looks_denied(200, retry):
        return False
    return True


class _Sender:
    """Minimal state-explicit sender: headers are exactly what's passed."""

    def __init__(self, settings: Any) -> None:
        self.settings = settings
        self.requests: List[Dict[str, Any]] = []
        self._ctx = ssl.create_default_context()
        self._ctx.check_hostname = False
        self._ctx.verify_mode = ssl.CERT_NONE

    def send(self, url: str, method: str = "GET",
             headers: Optional[Dict[str, str]] = None,
             ) -> Tuple[int, str, str]:
        """Return (status, body, error). Budget denial -> error."""
        try:
            acquire_budget("retest", settings=self.settings)
        except BudgetExceeded as exc:
            return 0, "", f"budget exhausted: {exc.reason}"
        req_headers = {"User-Agent": getattr(self.settings, "user_agent", "")
                       or "WebRipper-Retest/5.0", "Accept": "*/*"}
        req_headers.update(headers or {})
        handlers: List[Any] = [urllib.request.HTTPSHandler(context=self._ctx)]

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                return None

        handlers.append(_NoRedirect())
        proxy = getattr(self.settings, "proxy", "") or ""
        handlers.append(urllib.request.ProxyHandler(
            {"http": proxy, "https": proxy} if proxy else {}))
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(url, headers=req_headers,
                                     method=method)
        timeout = float(getattr(self.settings, "timeout", 10) or 10)
        delay = float(getattr(self.settings, "delay", 0.0) or 0.0)
        if delay > 0:
            time.sleep(delay)
        started = time.perf_counter()
        status, body, error, resp_headers = 0, "", "", {}
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = resp.status
                resp_headers = dict(resp.headers.items())
                body = resp.read(_MAX_BODY).decode("utf-8", "ignore")
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_headers = dict(exc.headers.items()) if exc.headers else {}
            try:
                body = exc.read(_MAX_BODY).decode("utf-8", "ignore")
            except Exception:
                body = ""
        except Exception as exc:
            error = str(exc)[:200]
        self.requests.append({
            "method": method, "url": redact_url(url), "status": status,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "body_hash": hashlib.sha256(
                body.encode("utf-8", "ignore")).hexdigest(),
            "error": error,
        })
        record_exchange(method=method, url=url, status=status,
                        source="retest", request_headers=req_headers,
                        response_headers=resp_headers, response_body=body,
                        elapsed_ms=(time.perf_counter() - started) * 1000,
                        error=error)
        return status, body, error


def _identity_headers(settings: Any, which: str) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    if which == "A":
        cookie = getattr(settings, "identity_a_cookie", "") or \
            getattr(settings, "auth_cookie", "") or ""
        token = getattr(settings, "identity_a_token", "") or \
            getattr(settings, "auth_token", "") or ""
    elif which == "B":
        cookie = getattr(settings, "identity_b_cookie", "") or ""
        token = getattr(settings, "identity_b_token", "") or ""
    else:
        return headers
    if cookie:
        headers["Cookie"] = cookie
    if token:
        headers["Authorization"] = token if token.lower().startswith(
            ("bearer ", "basic ", "token ")) else f"Bearer {token}"
    return headers


def _proof(finding: Finding) -> Dict[str, Any]:
    meta = finding.metadata if isinstance(finding.metadata, dict) else {}
    proof = meta.get("proof")
    return proof if isinstance(proof, dict) else {}


def _classification(finding: Finding) -> str:
    meta = finding.metadata if isinstance(finding.metadata, dict) else {}
    return str(meta.get("classification")
               or _proof(finding).get("classification") or "").upper()


def authz_kind(finding: Finding) -> str:
    """Which original proof method this finding needs replayed, or ''."""
    cat = str(getattr(finding, "category", "") or "").lower()
    proof = _proof(finding)
    validator = str(proof.get("validator") or "").lower()
    title = str(getattr(finding, "title", "") or "").lower()
    cls = _classification(finding)
    if validator == "counterfactual_authz":
        return "counterfactual"
    if validator and validator not in (
            "access_forwarding_header", "access_path_normalization",
            "bola"):
        # The recorded proof method is authoritative over titles: an
        # SSRF-canary proof on an access finding is not header-trust.
        return "access_other" if cat == "access" else ""
    if validator == "access_forwarding_header" or \
            "forwarding-header" in title or "header trust" in title:
        return "header_trust"
    if validator == "access_path_normalization" or \
            "path-normalization" in title:
        return "path_normalization"
    if cat in ("bola", "bfla") or validator == "bola" or \
            "idor" in title or "bola" in title or "bfla" in title:
        if "ADJACENT" in cls or proof.get("adjacent_url"):
            return "adjacent_idor"
        return "dual_identity"
    if cat == "access":
        return "access_other"
    return ""


def _result(status: str, reason: str, sender: _Sender,
            validator: str, **extra: Any) -> Tuple[str, str, Dict[str, Any]]:
    evidence: Dict[str, Any] = {
        "validator": validator,
        "requests_sent": len(sender.requests),
        "requests": sender.requests,
        "checked_at": _now(),
        "original_proof_replayed": status != "inconclusive" or
        reason not in ("identity_unavailable",
                       "original_proof_method_not_replayed",
                       "no_replayable_proof_shape"),
    }
    evidence.update(extra)
    return status, reason, evidence


def _transport_guard(sender: _Sender, validator: str,
                     checks: List[Tuple[int, str]],
                     ) -> Optional[Tuple[str, str, Dict[str, Any]]]:
    for status, error in checks:
        if error or status == 0:
            return _result("inconclusive",
                           "target_unreachable_or_network_error",
                           sender, validator)
        if status == 429:
            return _result("inconclusive", "rate_limited_429",
                           sender, validator)
        if 500 <= status <= 599:
            return _result("inconclusive", "server_error_5xx",
                           sender, validator)
    return None


def _replay_header_trust(finding: Finding, settings: Any,
                         sender: _Sender) -> Tuple[str, str, Dict[str, Any]]:
    meta = finding.metadata if isinstance(finding.metadata, dict) else {}
    proof = _proof(finding)
    req = proof.get("request") if isinstance(proof.get("request"), dict) \
        else {}
    url = str(req.get("url") or finding.url or "")
    headers = req.get("headers") if isinstance(req.get("headers"), dict) \
        else {}
    if not headers and meta.get("header"):
        headers = {str(meta["header"]): str(meta.get("header_value", ""))}
    if not url or not headers:
        return _result("inconclusive", "no_replayable_proof_shape",
                       sender, "access_forwarding_header")
    # Baseline exactly as the scanner saw it: operator session headers,
    # minus the spoofed header under test.
    base_headers = _identity_headers(settings, "A")
    for name in headers:
        base_headers.pop(name, None)
    b_status, b_body, b_err = sender.send(url, headers=base_headers)
    guard = _transport_guard(sender, "access_forwarding_header",
                             [(b_status, b_err)])
    if guard:
        return guard
    if b_status == 200 and not _looks_denied(b_status, b_body):
        # Endpoint is now public to the baseline identity: the header
        # differential cannot be judged (not proof of a fix).
        return _result("inconclusive", "baseline_no_longer_denied",
                       sender, "access_forwarding_header",
                       baseline_status=b_status)
    retry_headers = dict(base_headers)
    retry_headers.update({str(k): str(v) for k, v in headers.items()})
    r_status, r_body, r_err = sender.send(url, headers=retry_headers)
    guard = _transport_guard(sender, "access_forwarding_header",
                             [(r_status, r_err)])
    if guard:
        return guard
    extra = {"baseline_status": b_status, "retry_status": r_status,
             "header": next(iter(headers))}
    if r_status == 200 and _body_differs(b_body, r_body):
        return _result("still-present", "header_trust_reproduced",
                       sender, "access_forwarding_header", **extra)
    if r_status in (401, 403, 404) or _looks_denied(r_status, r_body):
        return _result("fixed", "header_trust_denied_on_replay",
                       sender, "access_forwarding_header", **extra)
    return _result("inconclusive", "unexpected_retry_status",
                   sender, "access_forwarding_header", **extra)


def _replay_path_normalization(finding: Finding, settings: Any,
                               sender: _Sender,
                               ) -> Tuple[str, str, Dict[str, Any]]:
    meta = finding.metadata if isinstance(finding.metadata, dict) else {}
    proof = _proof(finding)
    req = proof.get("request") if isinstance(proof.get("request"), dict) \
        else {}
    variant_url = str(req.get("url") or finding.url or "")
    variant_path = str(meta.get("variant_path") or "")
    if not variant_url or not variant_path:
        return _result("inconclusive", "no_replayable_proof_shape",
                       sender, "access_path_normalization")
    parsed = urllib.parse.urlparse(variant_url)
    # Canonical path: strip the normalization trick back off.
    canonical_path = variant_path
    for suffix in (";.js", "/"):
        if canonical_path.endswith(suffix) and len(canonical_path) > 1:
            canonical_path = canonical_path[:-len(suffix)] or "/"
    canonical_path = canonical_path.replace("/%2e/", "/")
    canonical_url = urllib.parse.urlunparse(
        parsed._replace(path=canonical_path))
    headers = _identity_headers(settings, "A")
    b_status, b_body, b_err = sender.send(canonical_url, headers=headers)
    guard = _transport_guard(sender, "access_path_normalization",
                             [(b_status, b_err)])
    if guard:
        return guard
    if b_status == 200 and not _looks_denied(b_status, b_body):
        return _result("inconclusive", "baseline_no_longer_denied",
                       sender, "access_path_normalization",
                       baseline_status=b_status)
    r_status, r_body, r_err = sender.send(variant_url, headers=headers)
    guard = _transport_guard(sender, "access_path_normalization",
                             [(r_status, r_err)])
    if guard:
        return guard
    extra = {"baseline_status": b_status, "retry_status": r_status,
             "variant_path": variant_path}
    if r_status == 200 and _body_differs(b_body, r_body):
        return _result("still-present", "path_normalization_reproduced",
                       sender, "access_path_normalization", **extra)
    if r_status in (401, 403, 404) or _looks_denied(r_status, r_body):
        return _result("fixed", "path_normalization_denied_on_replay",
                       sender, "access_path_normalization", **extra)
    return _result("inconclusive", "unexpected_retry_status",
                   sender, "access_path_normalization", **extra)


def _another_record(orig_body: str, adj_body: str, nf_body: str,
                    orig_id: int, adj_id: int) -> bool:
    if not adj_body.strip() or adj_body == nf_body:
        return False
    # The adjacent record identifies itself with the adjacent id and
    # carries record-shaped fields, unlike the not-found baseline.
    id_re = re.compile(r'"(?:id|uid|user_id|account_id)"\s*:\s*"?%d"?\b'
                       % adj_id)
    if id_re.search(adj_body):
        return True
    fields = set(re.findall(r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:', adj_body))
    orig_fields = set(re.findall(r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:',
                                 orig_body))
    return bool(fields & orig_fields) and adj_body != orig_body


def _replay_adjacent(finding: Finding, settings: Any,
                     sender: _Sender) -> Tuple[str, str, Dict[str, Any]]:
    meta = finding.metadata if isinstance(finding.metadata, dict) else {}
    proof = _proof(finding)
    adj_url = str(proof.get("adjacent_url") or finding.url or "")
    orig_url = str(proof.get("target_url") or "")
    nf = proof.get("not_found_baseline") \
        if isinstance(proof.get("not_found_baseline"), dict) else {}
    nf_url = str(nf.get("url") or "")
    orig_id = int(meta.get("original_id") or proof.get("original_id") or 0)
    adj_id = int(meta.get("adjacent_id") or proof.get("adjacent_id") or 0)
    if not adj_url or not orig_url:
        return _result("inconclusive", "no_replayable_proof_shape",
                       sender, "bola_adjacent_idor")
    if not nf_url:
        nf_url = re.sub(r"/\d+(?=/|$)", f"/{orig_id + 999999999}",
                        orig_url, count=1)
    cls = _classification(finding)
    if "UNAUTHENTICATED" in cls:
        headers: Dict[str, str] = {}
    else:
        headers = _identity_headers(settings, "A")
        if not headers:
            return _result("inconclusive", "identity_unavailable",
                           sender, "bola_adjacent_idor",
                           note="original proof used a session; supply "
                                "--cookie/--token or identity A to replay")
    o_status, o_body, o_err = sender.send(orig_url, headers=headers)
    a_status, a_body, a_err = sender.send(adj_url, headers=headers)
    n_status, n_body, n_err = sender.send(nf_url, headers=headers)
    guard = _transport_guard(sender, "bola_adjacent_idor",
                             [(o_status, o_err), (a_status, a_err),
                              (n_status, n_err)])
    if guard:
        return guard
    extra = {"original_status": o_status, "adjacent_status": a_status,
             "not_found_status": n_status}
    if a_status == 200 and _another_record(o_body, a_body, n_body,
                                           orig_id, adj_id):
        return _result("still-present", "adjacent_idor_reproduced",
                       sender, "bola_adjacent_idor", **extra)
    if a_status in (401, 403, 404) or a_body == n_body or \
            _looks_denied(a_status, a_body):
        return _result("fixed", "adjacent_idor_denied_on_replay",
                       sender, "bola_adjacent_idor", **extra)
    return _result("inconclusive", "adjacent_response_ambiguous",
                   sender, "bola_adjacent_idor", **extra)


def _replay_dual(finding: Finding, settings: Any,
                 sender: _Sender) -> Tuple[str, str, Dict[str, Any]]:
    meta = finding.metadata if isinstance(finding.metadata, dict) else {}
    proof = _proof(finding)
    url = str(proof.get("target_url") or finding.url or "")
    method = str(meta.get("method") or proof.get("method") or "GET").upper()
    if method not in ("GET", "HEAD"):
        return _result("inconclusive", "original_proof_method_not_replayed",
                       sender, "bola_dual_identity",
                       note=f"original proof used {method}; retest only "
                            "replays read-only differentials")
    cls = _classification(finding)
    unauth = "UNAUTHENTICATED" in cls or "MISSING_AUTH" in cls
    headers_a = _identity_headers(settings, "A")
    headers_b = _identity_headers(settings, "B")
    if not headers_a or (not unauth and not headers_b):
        return _result("inconclusive", "identity_unavailable",
                       sender, "bola_dual_identity",
                       note="supply identity A"
                            + ("" if unauth else " and B")
                            + " credentials to replay the original "
                              "differential")
    if headers_b and headers_b == headers_a and not unauth:
        return _result("inconclusive", "identity_unavailable",
                       sender, "bola_dual_identity",
                       note="identity A and B are identical")
    a_status, a_body, a_err = sender.send(url, method=method,
                                          headers=headers_a)
    guard = _transport_guard(sender, "bola_dual_identity",
                             [(a_status, a_err)])
    if guard:
        return guard
    if a_status != 200:
        return _result("inconclusive", "baseline_identity_a_failed",
                       sender, "bola_dual_identity",
                       baseline_status=a_status)
    replay_headers = {} if unauth else headers_b
    r_status, r_body, r_err = sender.send(url, method=method,
                                          headers=replay_headers)
    n_status, n_body, n_err = sender.send(url, method=method, headers={})
    guard = _transport_guard(sender, "bola_dual_identity",
                             [(r_status, r_err), (n_status, n_err)])
    if guard:
        return guard
    marker = str(getattr(settings, "identity_a_tenant_marker", "") or "")
    delta = proof.get("observed_delta") \
        if isinstance(proof.get("observed_delta"), dict) else {}
    if not marker:
        marker = str(delta.get("tenant_marker") or "")
    extra = {"baseline_status": a_status, "replay_status": r_status,
             "anonymous_status": n_status,
             "replay_identity": "anonymous" if unauth else "identity_b"}
    leaked = bool(marker and marker.lower() in r_body.lower())
    similar = r_status == 200 and bool(r_body.strip()) and \
        not _looks_denied(r_status, r_body) and \
        (leaked or r_body == a_body or
         len(set(re.findall(r'"([A-Za-z_]\w*)"\s*:', r_body))
             & set(re.findall(r'"([A-Za-z_]\w*)"\s*:', a_body))) >= 2)
    if similar:
        return _result("still-present", "dual_identity_reproduced",
                       sender, "bola_dual_identity",
                       marker_leaked=leaked, **extra)
    if r_status in (401, 403, 404) or _looks_denied(r_status, r_body):
        return _result("fixed", "dual_identity_denied_on_replay",
                       sender, "bola_dual_identity", **extra)
    return _result("inconclusive", "replay_response_ambiguous",
                   sender, "bola_dual_identity", **extra)


def _replay_counterfactual(finding: Finding, settings: Any,
                           sender: _Sender) -> Tuple[str, str, Dict[str, Any]]:
    """Replay a counterfactual experiment's recorded probe sequence.

    The canary value is never stored in a report, so replay re-runs the
    exact actor/object probes (owner control, unauthorized test,
    deleted negative twin) and judges shape: still-present only when
    the unauthorized actor again receives an owner-shaped body the
    deleted twin does not share; fixed only when the owner control
    passes and the unauthorized actor is now denied; else
    inconclusive -- never fixed on a different check.
    """
    proof = _proof(finding)
    if proof.get("operation_kind") in ("write", "delete"):
        # A write/delete proof must never be replayed as a bare read
        # (that would neither reproduce nor refute it, and re-running
        # the mutation needs the disposable universe + rollback).
        return _result(
            "inconclusive",
            "counterfactual_write_proof_requires_disposable_universe",
            sender, "counterfactual_authz",
            note="re-run the multi-operation counterfactual experiment "
                 "with its disposable universe to retest")
    replay = proof.get("replay") if isinstance(proof.get("replay"), list) else []
    actor = str(proof.get("actor", "") or "")
    if not replay or not actor:
        return _result("inconclusive", "no_replayable_proof_shape",
                       sender, "counterfactual_authz")
    headers_a = _identity_headers(settings, "A")
    headers_b = _identity_headers(settings, "B")
    by_actor = {"owner": headers_a, "stranger": headers_b, "anon": {}}
    # Labels in the spec are operator-chosen; map by recorded cell:
    # positive-control probe = owner, test probe for this actor =
    # stranger/anonymous by elimination.
    bodies: Dict[str, Tuple[int, str]] = {}
    for probe in replay:
        if not isinstance(probe, dict):
            continue
        url = str(probe.get("url", "") or "")
        if not url:
            continue
        cell = str(probe.get("cell", "") or "")
        who = str(probe.get("actor", "") or "")
        if cell == "positive-control":
            headers, key = headers_a, "owner"
        elif cell == "negative-twin":
            headers, key = {}, "deleted"
        elif who == actor:
            headers = {} if actor in ("anon", "anonymous") else headers_b
            key = "test"
        else:
            continue
        if key in bodies:
            continue
        if key == "owner" and not headers:
            return _result("inconclusive", "identity_unavailable",
                           sender, "counterfactual_authz",
                           note="supply identity A to replay the owner control")
        if key == "test" and actor not in ("anon", "anonymous") \
                and not headers:
            return _result("inconclusive", "identity_unavailable",
                           sender, "counterfactual_authz",
                           note="supply identity B to replay the stranger test")
        status, body, error = sender.send(url, headers=headers)
        guard = _transport_guard(sender, "counterfactual_authz",
                                 [(status, error)])
        if guard:
            return guard
        bodies[key] = (status, body)
    if "owner" not in bodies or "test" not in bodies:
        return _result("inconclusive", "no_replayable_proof_shape",
                       sender, "counterfactual_authz")
    owner_status, owner_body = bodies["owner"]
    test_status, test_body = bodies["test"]
    extra = {"owner_status": owner_status, "test_status": test_status,
             "actor": actor}
    if owner_status != 200 or _looks_denied(owner_status, owner_body):
        return _result("inconclusive", "baseline_identity_a_failed",
                       sender, "counterfactual_authz", **extra)
    if test_status in (401, 403, 404) or _looks_denied(test_status, test_body):
        return _result("fixed", "counterfactual_denied_on_replay",
                       sender, "counterfactual_authz", **extra)
    if test_status == 200 and test_body.strip():
        deleted_body = bodies.get("deleted", (0, ""))[1]
        fields = lambda b: set(re.findall(r'"([A-Za-z_]\w*)"\s*:', b))
        similar = bool(fields(test_body) & fields(owner_body)) and \
            test_body != deleted_body
        if similar:
            return _result("still-present",
                           "counterfactual_reproduced_on_replay",
                           sender, "counterfactual_authz", **extra)
    return _result("inconclusive", "replay_response_ambiguous",
                   sender, "counterfactual_authz", **extra)


def replay_authz_finding(finding: Finding, settings: Any,
                         ) -> Optional[Tuple[str, str, Dict[str, Any]]]:
    """Replay an authz finding's original proof; None if not authz."""
    kind = authz_kind(finding)
    if not kind:
        return None
    sender = _Sender(settings)
    if kind == "header_trust":
        return _replay_header_trust(finding, settings, sender)
    if kind == "path_normalization":
        return _replay_path_normalization(finding, settings, sender)
    if kind == "adjacent_idor":
        return _replay_adjacent(finding, settings, sender)
    if kind == "dual_identity":
        return _replay_dual(finding, settings, sender)
    if kind == "counterfactual":
        return _replay_counterfactual(finding, settings, sender)
    # access_other (e.g. SSRF canary): the original proof method is a
    # local canary listener, not a plain differential -- never call
    # it fixed from a different check.
    return _result("inconclusive", "original_proof_method_not_replayed",
                   sender, "access",
                   note="original proof method (canary/other access "
                        "check) is not replayed by retest")


class AuthzValidator(BaseValidator):
    """Engine-facing validator: replays BOLA/access differentials."""

    name = "authz"

    def can_validate(self, finding: Finding) -> bool:
        return authz_kind(finding) in ("header_trust", "path_normalization",
                                       "adjacent_idor", "dual_identity",
                                       "counterfactual")

    def validate(self, finding: Finding) -> Finding:
        outcome = replay_authz_finding(finding, self.settings)
        if outcome is None:
            return finding
        status, reason, evidence = outcome
        if not isinstance(finding.metadata, dict):
            finding.metadata = {}
        if status == "still-present":
            finding.confidence = "VERIFIED"
            quote = ""
            finding.metadata["proof"] = {
                "validator": evidence.get("validator", "authz"),
                "verified_at": _now(),
                "retest_replay": evidence,
                "evidence_quote": quote,
                "captured_response": {"body": quote},
            }
            finding.metadata["proof_attached"] = True
        elif status == "fixed":
            # The differential was replayed and now denied: the
            # finding no longer reproduces.
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                f"authz differential replayed and denied ({reason}); "
                "finding does not reproduce")
        else:
            finding.metadata["validation_note"] = (
                f"authz retest inconclusive: {reason} "
                "(original proof not reproduced or not replayable)")
        return finding
