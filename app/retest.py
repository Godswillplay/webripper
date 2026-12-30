"""
Per-finding retest engine for WebRipper Recon.

Given a previous report JSON, re-runs only the checks behind VERIFIED and
LIKELY findings against the same target (respecting scope, rate limits, and
current RipperSettings) and classifies each as:
  - ``still-present``: check reproduced the vulnerability with fresh evidence
  - ``fixed``: check ran cleanly against the reachable target and did not reproduce
  - ``inconclusive``: skipped (e.g. out-of-scope, state-changing without opt-in,
    no matching validator) or target returned network error / timeout / 429 / 5xx

State-changing business-logic findings are NEVER retested unless the operator
explicitly sets ``allow_state_changing=True`` (CLI: ``--allow-state-changing``).
"""

from __future__ import annotations

import copy
import json
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .models import EventType, Finding, ProgressEvent, RipperSettings, Severity
from .validation.base import BaseValidator, HTTPResponse
from .validation.engine import ValidationEngine
from .validation.receipt import enforce_receipt_gate


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

ELIGIBLE_CONFIDENCES = frozenset({"VERIFIED", "LIKELY"})

_STATE_CHANGING_CATEGORIES = frozenset({
    "business_logic",
    "business-logic",
    "businesslogic",
    "workflow",
    "csrf",
    "race_condition",
    "race-condition",
    "race",
    "payment",
    "checkout",
    "transfer",
})

_STATE_CHANGING_KEYWORDS = (
    "business logic",
    "business-logic",
    "race condition",
    "double spend",
    "double-spend",
    "coupon",
    "refund",
    "price manipulation",
    "negative quantity",
    "mass assignment",
    "privilege escalation",
    "account takeover",
    "password reset",
    "email change",
    "role change",
    "fund transfer",
    "wire transfer",
    "transfer",
    "checkout",
    "purchase",
    "place order",
    "withdraw",
    "deposit",
    "billing",
    "subscription",
    "delete account",
    "state-changing",
    "state changing",
    "csrf",
    "cross-site request forgery",
    "stored xss",
    "persistent xss",
    "permanent xss",
)

_STATE_CHANGING_PATH_SEGMENTS = re.compile(
    r"/(?:delete|remove|transfer|checkout|pay|payment|purchase|order|refund|"
    r"withdraw|deposit|invite|register|signup|password|reset|cancel|approve|"
    r"grant|revoke|roles|permissions|billing|subscribe|unsubscribe|"
    r"comment|comments|post|posts|message|messages|review|reviews|feedback|"
    r"guestbook|ticket|tickets)(?:/|$|\?)",
    re.IGNORECASE,
)

_MUTATING_METHODS = frozenset({"PUT", "PATCH", "DELETE"})
_AUTHZ_ACTIVE_CATEGORIES = frozenset({"bola", "bfla", "graphql", "llmapp", "mcptarget"})

_INCONCLUSIVE_NOTE_MARKERS = (
    "no target url",
    "invalid or schemeless",
    "out of scope",
    "baseline request failed",
    "canary probe failed",
    "not available",
    "timed out",
    "timeout",
    "connection refused",
    "name or service not known",
    "getaddrinfo failed",
    "network is unreachable",
    "skipped verification:",
    "no redirect parameter",
    "no injectable parameter",
    "wildcard",
    "invalid match_regex",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _origin_of(url: str) -> str:
    """Return lowercase ``scheme://netloc`` for an HTTP(S) URL, else empty string."""
    if not url:
        return ""
    try:
        parsed = urlparse(url)
    except Exception:
        return ""
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        return ""
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port else host
    return f"{scheme}://{netloc}"


def _is_url_in_scope(url: str, target_url: str, settings: RipperSettings) -> bool:
    """Check whether *url* is permitted under current scope settings."""
    parsed = urlparse(url)
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.netloc:
        return False
    if getattr(settings, "include_external", False):
        return True

    allowed: List[str] = []
    if target_url:
        allowed.append(target_url)
    if getattr(settings, "url", "") and settings.url not in allowed:
        allowed.append(settings.url)
    for mt in getattr(settings, "multi_targets", []) or []:
        if mt and mt not in allowed:
            allowed.append(mt)

    if not allowed:
        return True

    same_origin = bool(getattr(settings, "same_origin_only", True))
    req_origin = _origin_of(url)
    req_host = (parsed.hostname or "").lower()

    for base in allowed:
        bp = urlparse(base)
        if not bp.netloc:
            continue
        if same_origin:
            if req_origin and req_origin == _origin_of(base):
                return True
        else:
            bh = (bp.hostname or "").lower()
            if bh and (req_host == bh or req_host.endswith("." + bh)):
                return True
    return False


def is_state_changing_finding(finding: Finding) -> Tuple[bool, str]:
    """Return ``(True, reason)`` if *finding* is a state-changing or business-logic check."""
    meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}

    # 1. Explicit metadata flags
    if meta.get("state_changing") is True:
        return True, "metadata.state_changing=True"
    if meta.get("mutating") is True:
        return True, "metadata.mutating=True"
    if meta.get("destructive") is True:
        return True, "metadata.destructive=True"
    if meta.get("business_logic") is True:
        return True, "metadata.business_logic=True"
    if meta.get("retest_safe") is False:
        return True, "metadata.retest_safe=False"
    if meta.get("stored_xss") is True:
        return True, "stored_xss_probe"

    # 2. Category check
    cat = (finding.category or "").strip().lower()
    if cat in _STATE_CHANGING_CATEGORIES:
        return True, f"category={cat}"

    # 3. Keyword check across vuln_type and title
    vuln_type = str(meta.get("vuln_type", "") or "").lower()
    title = (finding.title or "").lower()
    haystack = f"{title} {vuln_type}"
    for kw in _STATE_CHANGING_KEYWORDS:
        if kw in haystack:
            return True, f"keyword={kw}"

    # 4. HTTP method check
    method = str(meta.get("method", "") or "").strip().upper()
    if not method and isinstance(meta.get("proof"), dict):
        req = meta["proof"].get("request")
        if isinstance(req, dict):
            method = str(req.get("method", "") or "").strip().upper()

    if method in _MUTATING_METHODS:
        return True, f"method={method}"

    if method == "POST":
        if cat in _AUTHZ_ACTIVE_CATEGORIES:
            return True, f"method=POST,category={cat}"
        url_path = urlparse(finding.url or meta.get("url", "") or "").path
        if url_path and _STATE_CHANGING_PATH_SEGMENTS.search(url_path):
            return True, f"method=POST,state_changing_path={url_path}"

    return False, ""


def _dict_to_finding(raw: Dict[str, Any], default_category: str = "") -> Finding:
    """Reconstruct a Finding object from a serialized report JSON entry."""
    meta = copy.deepcopy(raw.get("metadata")) if isinstance(raw.get("metadata"), dict) else {}
    if "proof" in raw and "proof" not in meta:
        meta["proof"] = copy.deepcopy(raw["proof"])
    if "evidence_quote" in raw and "evidence_quote" not in meta:
        meta["evidence_quote"] = raw["evidence_quote"]

    sev_raw = raw.get("severity", "INFO")
    try:
        sev = sev_raw if isinstance(sev_raw, Severity) else Severity[str(sev_raw).upper()]
    except KeyError:
        sev = Severity.INFO

    return Finding(
        severity=sev,
        category=str(raw.get("category") or default_category or ""),
        title=str(raw.get("title") or ""),
        description=str(raw.get("description") or ""),
        evidence=str(raw.get("evidence") or ""),
        file_path=str(raw.get("file_path") or ""),
        line_number=int(raw.get("line_number") or 0),
        url=str(raw.get("url") or ""),
        remediation=str(raw.get("remediation") or ""),
        confidence=str(raw.get("confidence") or "POSSIBLE").upper(),
        metadata=meta,
    )


def load_report_findings(report_path: str) -> Tuple[str, List[Finding], Dict[str, Any]]:
    """Load target URL and Finding objects from a previous report JSON file.

    Supports:
      - ``generate_json_report()`` output (``url`` + ``scans[].findings``)
      - CLI ``--json`` output (``target`` + ``findings``)
      - Raw JSON list of finding dicts
    """
    if not report_path or not os.path.isfile(report_path):
        raise FileNotFoundError(f"Report file not found: {report_path}")

    with open(report_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    target = ""
    findings: List[Finding] = []
    meta_info: Dict[str, Any] = {}

    if isinstance(data, dict):
        target = str(data.get("url") or data.get("target") or "").strip()
        meta_info = {
            "report_timestamp": data.get("timestamp") or data.get("end_time") or data.get("start_time") or "",
            "original_risk_score": data.get("risk_score", ""),
        }
        top_findings = data.get("findings")
        if isinstance(top_findings, list) and top_findings:
            for item in top_findings:
                if isinstance(item, dict):
                    findings.append(_dict_to_finding(item))
        elif isinstance(data.get("scans"), list):
            for sr in data["scans"]:
                if not isinstance(sr, dict):
                    continue
                scanner_name = str(sr.get("scanner_name") or "")
                for item in sr.get("findings") or []:
                    if isinstance(item, dict):
                        findings.append(_dict_to_finding(item, default_category=scanner_name))
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                findings.append(_dict_to_finding(item))
    else:
        raise ValueError("Unsupported report JSON structure (expected object or list).")

    return target, findings, meta_info


def _sync_rate_limit_delay(settings: RipperSettings) -> None:
    """Ensure settings.delay and settings.rate_limit_delay stay aligned."""
    if not getattr(settings, "delay", 0.0) and getattr(settings, "rate_limit_delay", None):
        settings.delay = float(settings.rate_limit_delay or 0.0)


def _record_validator_requests(validator: BaseValidator) -> Tuple[List[Dict[str, Any]], Callable[[], None]]:
    """Temporarily wrap ``validator.send_request`` to record fresh HTTP evidence."""
    events: List[Dict[str, Any]] = []
    orig_send = validator.send_request

    def _wrapped_send(
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        data: Any = None,
        timeout: Optional[float] = None,
        allow_redirects: bool = True,
    ) -> HTTPResponse:
        resp = orig_send(
            url,
            method=method,
            headers=headers,
            data=data,
            timeout=timeout,
            allow_redirects=allow_redirects,
        )
        events.append({
            "method": method,
            "url": url,
            "status": resp.status,
            "elapsed_ms": round(resp.elapsed_ms, 2),
            "body_hash": resp.body_hash,
            "error": resp.error,
        })
        return resp

    validator.send_request = _wrapped_send  # type: ignore[method-assign]

    def _restore() -> None:
        validator.send_request = orig_send  # type: ignore[method-assign]

    return events, _restore


def _classify_validator_outcome(
    original: Finding,
    cloned: Finding,
    validator_name: str,
    events: List[Dict[str, Any]],
) -> Tuple[str, str, Dict[str, Any]]:
    """Classify a validator retest run into ``still-present``, ``fixed``, or ``inconclusive``."""
    fresh_evidence: Dict[str, Any] = {
        "validator": validator_name,
        "requests_sent": len(events),
        "requests": events,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }

    eff_conf, downgrade_reason, receipt_verified = enforce_receipt_gate(cloned, mutate=True)
    if eff_conf == "VERIFIED":
        proof = cloned.metadata.get("proof")
        if proof:
            fresh_evidence["proof"] = proof
        if receipt_verified:
            fresh_evidence["receipt_verified"] = True
        return "still-present", "reproduced_with_proof", fresh_evidence

    if downgrade_reason:
        fresh_evidence["downgrade_reason"] = downgrade_reason

    note = str((cloned.metadata or {}).get("validation_note") or "")
    if note:
        fresh_evidence["validation_note"] = note

    if not events:
        return "inconclusive", "no_requests_sent", fresh_evidence

    statuses = [int(ev.get("status") or 0) for ev in events]
    has_net_error = any(bool(ev.get("error")) or int(ev.get("status") or 0) == 0 for ev in events)
    has_429 = any(s == 429 for s in statuses)
    has_5xx = any(500 <= s <= 599 for s in statuses)

    if has_net_error:
        return "inconclusive", "target_unreachable_or_network_error", fresh_evidence
    if has_429:
        return "inconclusive", "rate_limited_429", fresh_evidence
    if has_5xx:
        return "inconclusive", "server_error_5xx", fresh_evidence

    note_lower = note.lower()
    if any(marker in note_lower for marker in _INCONCLUSIVE_NOTE_MARKERS):
        return "inconclusive", "validator_inconclusive", fresh_evidence
    if "inconclusive" in note_lower:
        return "inconclusive", "validator_inconclusive", fresh_evidence

    # Never call a finding fixed when the original proof method was
    # not the method just replayed (the header-trust false-fixed).
    orig_meta = original.metadata if isinstance(
        getattr(original, "metadata", None), dict) else {}
    orig_proof = orig_meta.get("proof") if isinstance(
        orig_meta.get("proof"), dict) else {}
    orig_validator = str(orig_proof.get("validator") or "").lower()
    if orig_validator:
        def _family(name: str) -> str:
            for fam in ("xss", "sqli", "ssti", "crlf", "cors", "redirect",
                        "exposed", "secret", "canary", "bola", "access",
                        "header", "chain"):
                if fam in name:
                    return fam
            return name
        if _family(orig_validator) != _family(validator_name.lower()):
            fresh_evidence["original_validator"] = orig_validator
            fresh_evidence["original_proof_replayed"] = False
            return ("inconclusive",
                    "original_proof_method_not_replayed", fresh_evidence)
    fresh_evidence["original_proof_replayed"] = True
    return "fixed", "check_did_not_reproduce", fresh_evidence


def _retest_secret_finding(
    finding: Finding,
    settings: RipperSettings,
) -> Tuple[str, str, Dict[str, Any]]:
    """Retest a secrets finding by re-fetching its live URL and checking token presence."""
    from .validation.secrets import SecretsValidator

    target_url = finding.url or (finding.metadata or {}).get("url", "")
    checked_at = datetime.now(timezone.utc).isoformat()
    if not target_url or not target_url.lower().startswith(("http://", "https://")):
        return "inconclusive", "no_live_url_for_retest", {
            "validator": "secrets_live",
            "requests_sent": 0,
            "checked_at": checked_at,
        }

    sv = SecretsValidator(settings)
    token = sv._extract_token(finding)
    if not token:
        return "inconclusive", "no_extractable_token", {
            "validator": "secrets_live",
            "requests_sent": 0,
            "checked_at": checked_at,
        }

    resp = sv.send_request(target_url, method="GET", allow_redirects=False)
    ev = {
        "method": "GET",
        "url": target_url,
        "status": resp.status,
        "elapsed_ms": round(resp.elapsed_ms, 2),
        "body_hash": resp.body_hash,
        "error": resp.error,
    }
    fresh_evidence: Dict[str, Any] = {
        "validator": "secrets_live",
        "requests_sent": 1,
        "requests": [ev],
        "checked_at": checked_at,
    }

    if resp.error or resp.status == 0:
        return "inconclusive", "target_unreachable_or_network_error", fresh_evidence
    if resp.status == 429:
        return "inconclusive", "rate_limited_429", fresh_evidence
    if 500 <= resp.status <= 599:
        return "inconclusive", "server_error_5xx", fresh_evidence
    if resp.status in (401, 403, 404, 410):
        return "fixed", f"http_{resp.status}_no_longer_exposed", fresh_evidence
    if 200 <= resp.status < 300:
        if token in resp.body:
            idx = resp.body.find(token)
            snippet = resp.body[max(0, idx - 80):min(len(resp.body), idx + len(token) + 80)]
            fresh_evidence["token_present"] = True
            fresh_evidence["body_snippet"] = snippet
            return "still-present", "secret_still_exposed_verbatim", fresh_evidence
        fresh_evidence["token_present"] = False
        return "fixed", "secret_absent_from_response", fresh_evidence

    return "inconclusive", f"unexpected_http_{resp.status}", fresh_evidence


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def retest_report(
    report_path: str,
    settings: Optional[RipperSettings] = None,
    *,
    allow_state_changing: bool = False,
    progress_callback: Optional[Callable[[ProgressEvent], None]] = None,
) -> Dict[str, Any]:
    """Re-run checks for VERIFIED/LIKELY findings from a previous report JSON.

    Raises:
        FileNotFoundError: when *report_path* does not exist.
        ValueError: when *settings.url* explicitly specifies a different origin
            than the report target (unless ``settings.include_external=True``).
    """
    report_target, all_findings, meta_info = load_report_findings(report_path)

    cfg = copy.deepcopy(settings) if settings is not None else RipperSettings()
    _sync_rate_limit_delay(cfg)

    requested_target = (cfg.url or "").strip()
    if requested_target and report_target and not getattr(cfg, "include_external", False):
        if _origin_of(requested_target) != _origin_of(report_target):
            raise ValueError(
                f"Target mismatch: report target '{report_target}' differs from "
                f"requested target '{requested_target}' (use --include-external to override)."
            )

    from .http_budget import _active_budget, budget_from_settings
    _budget = budget_from_settings(cfg)
    cfg._http_budget = _budget
    _budget_token = _active_budget.set(_budget) if _budget.enabled else None

    effective_target = requested_target or report_target
    if not cfg.url and effective_target:
        cfg.url = effective_target

    def _emit(event_type: EventType, msg: str, phase: str = "Retest") -> None:
        if progress_callback:
            try:
                progress_callback(ProgressEvent(event_type=event_type, message=msg, phase=phase))
            except Exception:
                pass

    engine = ValidationEngine(settings=cfg)
    results: List[Dict[str, Any]] = []
    skipped_low_confidence = 0
    skipped_state_changing = 0
    skipped_out_of_scope = 0
    total_requests = 0
    start_ts = time.time()

    _emit(EventType.PHASE_CHANGE, f"Retesting VERIFIED/LIKELY findings from {report_path}")

    for finding in all_findings:
        orig_conf = (str(getattr(finding, "confidence", "POSSIBLE") or "POSSIBLE")).upper()
        if orig_conf not in ELIGIBLE_CONFIDENCES:
            skipped_low_confidence += 1
            continue

        sev_val = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
        base_entry: Dict[str, Any] = {
            "title": finding.title,
            "category": finding.category,
            "severity": sev_val,
            "original_confidence": orig_conf,
            "url": finding.url,
        }

        # Safety gate: never retest state-changing / business-logic findings without opt-in
        is_sc, sc_reason = is_state_changing_finding(finding)
        if is_sc and not allow_state_changing:
            skipped_state_changing += 1
            entry = {
                **base_entry,
                "status": "inconclusive",
                "reason": "state_changing_requires_opt_in",
                "skipped": True,
                "skip_detail": sc_reason,
                "fresh_evidence": {
                    "validator": "",
                    "requests_sent": 0,
                    "checked_at": datetime.now(timezone.utc).isoformat(),
                    "note": (
                        f"Skipped state-changing/business-logic finding ({sc_reason}); "
                        "pass --allow-state-changing to opt in."
                    ),
                },
            }
            results.append(entry)
            _emit(EventType.LOG, f"[SKIP] {finding.title} (state-changing: {sc_reason})")
            continue

        # Scope gate
        finding_url = finding.url or (finding.metadata or {}).get("url", "")
        if finding_url and not _is_url_in_scope(finding_url, effective_target, cfg):
            skipped_out_of_scope += 1
            entry = {
                **base_entry,
                "status": "inconclusive",
                "reason": "out_of_scope",
                "skipped": True,
                "fresh_evidence": {
                    "validator": "",
                    "requests_sent": 0,
                    "checked_at": datetime.now(timezone.utc).isoformat(),
                    "note": f"Finding URL '{finding_url}' is outside target scope '{effective_target}'.",
                },
            }
            results.append(entry)
            _emit(EventType.LOG, f"[SKIP] {finding.title} (out of scope: {finding_url})")
            continue

        # BOLA/IDOR + access/header-trust: replay the original
        # differential proof method (needs the original proof intact).
        from .validation.authz import authz_kind, replay_authz_finding
        if authz_kind(finding):
            status, reason, fresh_ev = replay_authz_finding(finding, cfg)
            total_requests += int(fresh_ev.get("requests_sent", 0) or 0)
            results.append({
                **base_entry,
                "status": status,
                "reason": reason,
                "skipped": False,
                "fresh_evidence": fresh_ev,
            })
            _emit(EventType.LOG, f"[{status.upper()}] {finding.title} ({reason})")
            continue

        cloned = copy.deepcopy(finding)
        # Clear any stale proof / validation markers from the previous run
        cloned.metadata.pop("proof", None)
        cloned.metadata.pop("proof_attached", None)
        cloned.metadata.pop("validation_note", None)
        cloned.metadata.pop("validation_error", None)
        cloned.metadata.pop("downgraded_from", None)
        cloned.metadata.pop("downgrade_reason", None)
        cloned.metadata.pop("receipt_verified", None)

        # Secrets findings need a live HTTP check rather than local-only entropy check
        if (cloned.category or "").lower() == "secrets":
            status, reason, fresh_ev = _retest_secret_finding(cloned, cfg)
            total_requests += int(fresh_ev.get("requests_sent", 0) or 0)
            results.append({
                **base_entry,
                "status": status,
                "reason": reason,
                "skipped": False,
                "fresh_evidence": fresh_ev,
            })
            _emit(EventType.LOG, f"[{status.upper()}] {finding.title} ({reason})")
            continue

        validator = engine._select_validator(cloned)
        if validator is None:
            results.append({
                **base_entry,
                "status": "inconclusive",
                "reason": "no_matching_validator",
                "skipped": True,
                "fresh_evidence": {
                    "validator": "",
                    "requests_sent": 0,
                    "checked_at": datetime.now(timezone.utc).isoformat(),
                    "note": f"No active retest validator available for category '{finding.category}'.",
                },
            })
            _emit(EventType.LOG, f"[INCONCLUSIVE] {finding.title} (no matching validator)")
            continue

        events, restore = _record_validator_requests(validator)
        try:
            validator.validate(cloned)
        except Exception as exc:
            status = "inconclusive"
            reason = "validator_exception"
            fresh_ev = {
                "validator": validator.name,
                "requests_sent": len(events),
                "requests": events,
                "error": str(exc),
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        else:
            status, reason, fresh_ev = _classify_validator_outcome(finding, cloned, validator.name, events)
        finally:
            restore()

        total_requests += int(fresh_ev.get("requests_sent", 0) or 0)
        results.append({
            **base_entry,
            "status": status,
            "reason": reason,
            "skipped": False,
            "fresh_evidence": fresh_ev,
        })
        _emit(EventType.LOG, f"[{status.upper()}] {finding.title} ({reason})")

    elapsed = round(time.time() - start_ts, 3)
    counts = {
        "still-present": sum(1 for r in results if r["status"] == "still-present"),
        "fixed": sum(1 for r in results if r["status"] == "fixed"),
        "inconclusive": sum(1 for r in results if r["status"] == "inconclusive"),
    }

    if _budget_token is not None:
        from .http_budget import _active_budget as _ab
        _ab.reset(_budget_token)
    return {
        "http_budget": _budget.to_dict(),
        "source_report": os.path.abspath(report_path),
        "target": effective_target,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": elapsed,
        "allow_state_changing": bool(allow_state_changing),
        "report_meta": meta_info,
        "summary": {
            "total_in_report": len(all_findings),
            "eligible": len(results),
            "retested": sum(1 for r in results if not r.get("skipped")),
            "still_present": counts["still-present"],
            "fixed": counts["fixed"],
            "inconclusive": counts["inconclusive"],
            "skipped_low_confidence": skipped_low_confidence,
            "skipped_state_changing": skipped_state_changing,
            "skipped_out_of_scope": skipped_out_of_scope,
            "total_requests": total_requests,
        },
        "results": results,
    }
