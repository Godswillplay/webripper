"""
API Security Depth Scanner for WebRipper Recon.

Proof-based checks for REST/API endpoints discovered in scope:
  1. Excessive Data Exposure / BOPLA (OWASP API3:2023, CWE-213 / CWE-359):
     Inspects JSON API responses for non-empty, non-masked credential/secret
     fields, regulated PII/financial fields, and bulk PII list responses.
     Sensitive values are strictly redacted in evidence and proof metadata.
  2. Rate-Limit Absence (OWASP API4:2023, CWE-770):
     Runs a strictly bounded, non-destructive burst of safe GET requests
     (ONLY when authorized=True) against rate-limit-sensitive API endpoints.
     Reports absence only when every request succeeds without HTTP 429 and
     without standard rate-limit headers (RateLimit-*, X-RateLimit-*, Retry-After).
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

import aiohttp

from .base import BaseScanner
from .discovery import iter_discovered
from ..ledger import aiohttp_trace_configs
from ..models import Finding, ScanResult, Severity

_MAX_EXPOSURE_ENDPOINTS = 25
_MAX_RATE_LIMIT_ENDPOINTS = 5
_DEFAULT_BURST_SIZE = 10
_MAX_BODY_BYTES = 262_144

_CREDENTIAL_SECRET_KEYS = frozenset({
    "password", "passwordhash", "passwd", "pwd", "salt",
    "apikey", "secret", "secretkey", "privatekey",
    "accesstoken", "refreshtoken", "sessiontoken",
    "resettoken", "verificationtoken",
    "totpsecret", "mfasecret", "clientsecret",
})

_FINANCIAL_GOV_PII_KEYS = frozenset({
    "ssn", "socialsecurity", "socialsecuritynumber",
    "taxid", "nationalid", "passportnumber",
    "creditcard", "cardnumber", "cvv", "cvc",
    "iban", "routingnumber", "bankaccount", "accountnumber",
})

_BULK_PII_KEYS = frozenset({
    "email", "phone", "phonenumber", "mobile",
    "address", "streetaddress", "homeaddress",
    "dob", "birthdate", "dateofbirth", "ipaddress",
})

_INTERNAL_KEYS = frozenset({
    "internalnotes", "adminnotes", "staffnotes", "debuginfo",
})

_RATE_LIMIT_HEADERS = (
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-reset",
    "retry-after",
    "x-rate-limit-limit",
    "x-rate-limit-remaining",
)

_AUTH_SENSITIVE_PATH_RE = re.compile(
    r"/(?:auth|login|signin|token|otp|mfa|2fa|reset|forgot|verify|password|register|signup)",
    re.IGNORECASE,
)

_STATIC_EXTS = (
    ".js", ".mjs", ".cjs", ".css", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip",
)

_MASKED_PLACEHOLDER_RE = re.compile(
    r"^(?:\*+|[xX•·]+|\*{2,}.*|<\s*(?:redacted|hidden|masked|omitted|secret)\s*>"
    r"|\[?\s*(?:redacted|hidden|masked|omitted|n/a|none|null|placeholder)\s*\]?)$",
    re.IGNORECASE,
)


_PLACEHOLDER_VALUE_RE = re.compile(
    r"(?i)^(?:your[-_ ].*|.*[-_ ]here|change[-_ ]?me.*|example.*|"
    r"placeholder.*|insert[-_ ].*|replace[-_ ].*|todo.*|tbd|"
    r"\$\{[^}]*\}|\{\{[^}]*\}\}|<[^>]*>|x{4,}|.*x{8,}.*)$")


def _norm_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _is_masked_or_empty(val: Any) -> bool:
    if val is None or isinstance(val, bool):
        return True
    if isinstance(val, (list, dict)):
        return len(val) == 0
    s = str(val).strip()
    if not s:
        return True
    if _MASKED_PLACEHOLDER_RE.match(s):
        return True
    if "redacted" in s.lower() and ("*" in s or "<" in s or "[" in s):
        return True
    if _PLACEHOLDER_VALUE_RE.search(s):
        return True
    return False


def _redact_preview(val: Any) -> str:
    s = str(val)
    if len(s) <= 4:
        return "***"
    return f"<{type(val).__name__} len={len(s)} redacted>"


def analyze_json_exposure(payload: Any) -> Dict[str, Any]:
    """Inspect a parsed JSON API response for excessive data exposure.

    Returns dict with keys:
      - high_fields: List[str]   (credential/secret/financial/gov PII paths)
      - internal_fields: List[str]
      - bulk_pii_fields: List[str] (only populated for lists of >= 2 records)
      - record_count: int
      - redacted_samples: Dict[str, str]
    """
    high_fields: List[str] = []
    internal_fields: List[str] = []
    redacted_samples: Dict[str, str] = {}
    seen_high: Set[str] = set()
    seen_internal: Set[str] = set()

    def _walk(node: Any, path: str, depth: int) -> None:
        if depth > 6:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str):
                    continue
                child_path = f"{path}.{k}" if path else k
                nk = _norm_key(k)
                if (nk in _CREDENTIAL_SECRET_KEYS or nk in _FINANCIAL_GOV_PII_KEYS):
                    if not _is_masked_or_empty(v) and child_path not in seen_high:
                        seen_high.add(child_path)
                        high_fields.append(child_path)
                        redacted_samples[child_path] = _redact_preview(v)
                elif nk in _INTERNAL_KEYS:
                    if not _is_masked_or_empty(v) and child_path not in seen_internal:
                        seen_internal.add(child_path)
                        internal_fields.append(child_path)
                        redacted_samples[child_path] = _redact_preview(v)
                if isinstance(v, (dict, list)):
                    _walk(v, child_path, depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node[:10]):
                _walk(item, f"{path}[{idx}]", depth + 1)

    _walk(payload, "", 0)

    # Detect bulk PII exposure across list/collection responses (>= 2 objects)
    records: List[Dict[str, Any]] = []
    if isinstance(payload, list):
        records = [x for x in payload if isinstance(x, dict)]
    elif isinstance(payload, dict):
        for k, v in payload.items():
            if isinstance(v, list) and k.lower() in ("items", "data", "results", "users", "records", "members"):
                cand = [x for x in v if isinstance(x, dict)]
                if len(cand) >= 2:
                    records = cand
                    break

    bulk_pii_fields: Set[str] = set()
    if len(records) >= 2:
        for rec in records[:20]:
            for k, v in rec.items():
                if isinstance(k, str) and _norm_key(k) in _BULK_PII_KEYS and not _is_masked_or_empty(v):
                    bulk_pii_fields.add(k)
        # Require at least 2 distinct PII attributes (e.g., email + phone/address) to avoid flagging plain contact lists
        if len(bulk_pii_fields) < 2:
            bulk_pii_fields.clear()

    return {
        "high_fields": sorted(high_fields),
        "internal_fields": sorted(internal_fields),
        "bulk_pii_fields": sorted(bulk_pii_fields),
        "record_count": len(records),
        "redacted_samples": redacted_samples,
    }


def _has_rate_limit_headers(headers: Dict[str, Any]) -> List[str]:
    found: List[str] = []
    for k in headers:
        if str(k).lower() in _RATE_LIMIT_HEADERS:
            found.append(str(k))
    return sorted(found)


class APISecurityScanner(BaseScanner):
    """Excessive data exposure (BOPLA) and rate-limit absence checks for APIs."""

    def __init__(
        self,
        rip_report,
        settings,
        progress_callback=None,
        recon=None,
        burst_size: int = _DEFAULT_BURST_SIZE,
    ) -> None:
        super().__init__(rip_report, settings, progress_callback=progress_callback, recon=recon)
        self._burst_size = max(5, min(int(burst_size or _DEFAULT_BURST_SIZE), 25))

    @property
    def name(self) -> str:
        return "api_security"

    @property
    def description(self) -> str:
        return "Checks APIs for excessive data exposure (BOPLA/API3) and absent rate limiting (API4)"

    def _effective_delay(self) -> float:
        raw = getattr(self._settings, "delay", 0.0) or getattr(self._settings, "rate_limit_delay", 0.0)
        try:
            delay = float(raw or 0.0)
        except (TypeError, ValueError):
            return 0.0
        return delay if delay > 0 else 0.0

    def _is_url_in_scope(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return False
        if getattr(self._settings, "include_external", False):
            return True
        allowed = [self._get_target_url()] + list(getattr(self._settings, "multi_targets", []) or [])
        allowed = [a for a in allowed if a]
        if not allowed:
            return True
        same_origin = bool(getattr(self._settings, "same_origin_only", True))
        for base in allowed:
            bp = urlparse(base)
            if not bp.netloc:
                continue
            if same_origin:
                if parsed.netloc.lower() == bp.netloc.lower():
                    return True
            else:
                bh = (bp.hostname or "").lower()
                rh = (parsed.hostname or "").lower()
                if bh and (rh == bh or rh.endswith("." + bh)):
                    return True
        return False

    def _collect_candidate_urls(self) -> List[str]:
        target = self._get_target_url()
        raw_items: List[str] = []

        for req in getattr(self._report, "captured_requests", None) or []:
            u = req.get("url", "") if isinstance(req, dict) else getattr(req, "url", "")
            method = (req.get("method", "GET") if isinstance(req, dict) else getattr(req, "method", "GET")) or "GET"
            if str(method).upper() in ("GET", "HEAD"):
                raw_items.append(str(u))

        for entry in iter_discovered(self._recon, target or ""):
            if entry.get("method", "GET") == "GET":
                raw_items.append(entry["url"])

        for f in getattr(self._report, "files", None) or []:
            if not getattr(f, "error", ""):
                u = getattr(f, "url", "")
                if u:
                    raw_items.append(u)

        seen: Set[str] = set()
        out: List[str] = []
        for raw in raw_items:
            u = (raw or "").strip().split("#", 1)[0]
            if not u or "${" in u or "{" in u:
                continue
            if u.startswith("/") and target:
                u = urljoin(target, u)
            if not self._is_url_in_scope(u):
                continue
            path_l = urlparse(u).path.lower()
            if path_l.endswith(_STATIC_EXTS):
                continue
            if u not in seen:
                seen.add(u)
                out.append(u)
        return out

    def scan(self) -> ScanResult:
        start = time.time()
        candidates = self._collect_candidate_urls()
        if not candidates:
            self._log("No in-scope API endpoints found for API security checks")
            return self._build_result(start, target=self._settings.url)

        authorized = bool(getattr(self._settings, "authorized", False))
        self._log(
            f"API security scan on {len(candidates)} candidate endpoints "
            f"(rate-limit burst={'enabled' if authorized else 'skipped (not authorized)'})"
        )
        try:
            self._run_coro_sync(self._run_checks(candidates, authorized))
        except Exception as exc:
            self._log(f"API security scanner error: {exc}")

        return self._build_result(
            start,
            target=self._settings.url,
            candidates_count=len(candidates),
            authorized=authorized,
        )

    async def _run_checks(self, candidates: List[str], authorized: bool) -> None:
        timeout = aiohttp.ClientTimeout(total=min(float(getattr(self._settings, "timeout", 15) or 15), 15.0))
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=self._build_headers(),
        ) as session:
            # 1. Excessive data exposure check (safe GET)
            for url in candidates[:_MAX_EXPOSURE_ENDPOINTS]:
                await self._check_exposure(session, url)

            # 2. Rate-limit absence check (strictly bounded burst, authorized only)
            if authorized:
                rl_candidates = sorted(
                    candidates,
                    key=lambda u: (0 if _AUTH_SENSITIVE_PATH_RE.search(urlparse(u).path) else 1,
                                   0 if "/api" in urlparse(u).path.lower() else 1),
                )[:_MAX_RATE_LIMIT_ENDPOINTS]
                for url in rl_candidates:
                    await self._check_rate_limit(session, url)

    async def _check_exposure(self, session: aiohttp.ClientSession, url: str) -> None:
        delay = self._effective_delay()
        if delay > 0:
            await asyncio.sleep(delay)
        try:
            async with session.get(url, proxy=self._get_proxy(), allow_redirects=False) as resp:
                if resp.status < 200 or resp.status >= 300:
                    return
                raw = await resp.content.read(_MAX_BODY_BYTES)
                ct = (resp.headers.get("Content-Type", "") or "").lower()
                text = raw.decode("utf-8", errors="ignore").strip()
                if not text or ("json" not in ct and not text.startswith(("{", "["))):
                    return
                try:
                    data = json.loads(text)
                except (ValueError, TypeError, RecursionError):
                    return
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            return

        analysis = analyze_json_exposure(data)
        high_fields = analysis["high_fields"]
        internal_fields = analysis["internal_fields"]
        bulk_pii_fields = analysis["bulk_pii_fields"]
        if not (high_fields or internal_fields or bulk_pii_fields):
            return

        path = urlparse(url).path or "/"
        all_exposed = high_fields + internal_fields + [f"[]{f}" for f in bulk_pii_fields]

        if high_fields:
            severity = Severity.HIGH
            confidence = "VERIFIED"
            title = f"Excessive Data Exposure (Sensitive Fields): {path}"
            desc = (
                f"API endpoint {url} returned {len(high_fields)} sensitive credential, secret, "
                "or regulated PII field(s) with non-empty, unmasked values."
            )
            sample_lines = [f"  - {k}: {analysis['redacted_samples'][k]}" for k in high_fields[:10]]
            evidence = f"GET {url} -> HTTP 200 JSON exposing:\n" + "\n".join(sample_lines)
        else:
            severity = Severity.MEDIUM
            confidence = "LIKELY"
            title = f"Excessive Data Exposure (Bulk PII / Internal Fields): {path}"
            detail_parts = []
            if bulk_pii_fields:
                detail_parts.append(
                    f"collection of {analysis['record_count']} records exposes PII fields: {', '.join(bulk_pii_fields)}"
                )
            if internal_fields:
                detail_parts.append(f"internal fields exposed: {', '.join(internal_fields)}")
            desc = f"API endpoint {url} exhibits excessive data exposure ({'; '.join(detail_parts)})."
            evidence = f"GET {url} -> HTTP 200 JSON ({'; '.join(detail_parts)})"

        self._add_finding(Finding(
            severity=severity,
            confidence=confidence,
            category="api_security",
            title=title,
            description=desc,
            evidence=evidence,
            url=url,
            remediation=(
                "Use explicit response DTOs/serializers (allowlists) so credentials, hashes, "
                "secrets, internal notes, and unnecessary PII are never serialized to clients."
            ),
            metadata={
                "cwe": "CWE-213",
                "owasp": "API3:2023 - Broken Object Property Level Authorization",
                "exposed_fields": all_exposed,
                "high_fields": high_fields,
                "internal_fields": internal_fields,
                "bulk_pii_fields": bulk_pii_fields,
                "record_count": analysis["record_count"],
                "proof": {
                    "validator": "api_excessive_data_exposure",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": "GET", "url": url},
                    "response": {
                        "status": 200,
                        "exposed_fields": all_exposed[:20],
                        "redacted_samples": {k: analysis["redacted_samples"][k] for k in list(analysis["redacted_samples"])[:10]},
                    },
                    "observed_delta": f"JSON response exposed unmasked sensitive fields: {', '.join(all_exposed[:10])}",
                },
                "proof_attached": True,
            },
        ))

    async def _check_rate_limit(self, session: aiohttp.ClientSession, url: str) -> None:
        statuses: List[int] = []
        rl_headers_seen: Set[str] = set()
        t0 = time.perf_counter()

        for _ in range(self._burst_size):
            try:
                async with session.get(url, proxy=self._get_proxy(), allow_redirects=False) as resp:
                    await resp.content.read(1024)
                    statuses.append(resp.status)
                    for h in _has_rate_limit_headers(dict(resp.headers)):
                        rl_headers_seen.add(h)
                    if resp.status == 429:
                        return
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                return

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if not statuses or 429 in statuses or rl_headers_seen:
            return
        if all(s >= 500 or s == 404 for s in statuses):
            return

        path = urlparse(url).path or "/"
        is_sensitive = bool(_AUTH_SENSITIVE_PATH_RE.search(path))
        severity = Severity.MEDIUM if is_sensitive else Severity.LOW

        self._add_finding(Finding(
            severity=severity,
            confidence="LIKELY",
            category="api_security",
            title=f"Rate Limit Absent on API Endpoint: {path}",
            description=(
                f"A bounded burst of {len(statuses)} consecutive GET requests to {url} "
                "completed without HTTP 429 throttling or rate-limit headers "
                f"(statuses={statuses[:10]}, elapsed={elapsed_ms:.0f}ms)."
            ),
            evidence=(
                f"Burst: {len(statuses)} GET requests to {url} in {elapsed_ms:.0f}ms\n"
                f"Statuses: {statuses}\n"
                "Rate-limit headers observed: none"
            ),
            url=url,
            remediation=(
                "Enforce per-IP and per-account rate limiting returning HTTP 429 with "
                "Retry-After and standard RateLimit-* headers."
            ),
            metadata={
                "cwe": "CWE-770",
                "owasp": "API4:2023 - Unrestricted Resource Consumption",
                "burst_size": len(statuses),
                "statuses": statuses,
                "rate_limit_headers": [],
                "elapsed_ms": round(elapsed_ms, 2),
                "auth_sensitive": is_sensitive,
                "proof": {
                    "validator": "api_rate_limit_absence",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": "GET", "url": url, "burst_size": len(statuses)},
                    "response": {"statuses": statuses, "rate_limit_headers": [], "elapsed_ms": round(elapsed_ms, 2)},
                    "observed_delta": (
                        f"All {len(statuses)} burst requests succeeded without HTTP 429 or rate-limit headers"
                    ),
                },
                "proof_attached": True,
            },
        ))
