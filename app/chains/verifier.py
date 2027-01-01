"""
WebRipper Recon 6.3 — Validated Attack Chains (Phase 4).

Non-destructive read-only step verification for correlated attack chains
produced by `app/correlator.py`. Governed by the strict weakest-link rule:
    Confidence(Chain) = min_{s}(Confidence(s))

Architectural Invariants:
1. Strict Non-Destructive Operation: Probes are strictly read-only (GET/HEAD or
   read-only introspection). Never execute state changes, injections, or brute force.
2. Weakest-Link Rule:
   Chain confidence = min(step confidences).
   If all steps are VERIFIED, chain confidence is VERIFIED.
   If any step is unverified or cannot be actively proven without destructive actions,
   chain confidence stays POSSIBLE or LIKELY and is marked hypothetical:
   `chain.metadata["hypothetical"] = True`
"""

from __future__ import annotations

import base64
import difflib
import json
import math
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import urljoin, urlparse

from app import DEFAULT_USER_AGENT
from app.ledger import recorded_urlopen
from app.models import AttackChain, AttackChainStep, Confidence, Finding, Severity


# ---------------------------------------------------------------------------
# Confidence Weight Mapping (Weakest-Link Evaluation)
# ---------------------------------------------------------------------------

_CONFIDENCE_WEIGHT: Dict[Any, int] = {
    Confidence.VERIFIED: 3,
    Confidence.LIKELY: 2,
    Confidence.POSSIBLE: 1,
    Confidence.INFO: 0,
    "VERIFIED": 3,
    "LIKELY": 2,
    "POSSIBLE": 1,
    "INFO": 0,
}

_WEIGHT_TO_CONFIDENCE: Dict[int, Confidence] = {
    3: Confidence.VERIFIED,
    2: Confidence.LIKELY,
    1: Confidence.POSSIBLE,
    0: Confidence.INFO,
}

_BAIT_SUBSTRINGS = (
    "example",
    "placeholder",
    "dummy",
    "sample",
    "changeme",
    "your_token",
    "your_key",
    "your-api-key",
    "your_api_key",
    "insert_key_here",
    "secret_key_here",
    "fake",
    "xxxxxx",
)

_SERVICE_PATTERNS = {
    "aws_access_key": re.compile(r"^AKIA[0-9A-Z]{16}$"),
    "github_token": re.compile(r"^gh[pousr]_[A-Za-z0-9_]{36,}$"),
    "slack_token": re.compile(r"^xox[baprs]-[0-9A-Za-z-]{10,}$"),
}

_STATIC_EXT_SUFFIXES = (
    ".js", ".mjs", ".cjs", ".css", ".html", ".htm", ".png", ".jpg",
    ".jpeg", ".gif", ".svg", ".webp", ".ico", ".json", ".xml", ".txt",
    ".map", ".woff", ".woff2", ".ttf", ".eot", ".pdf",
)


def _is_auth_header_name(header_name: str) -> bool:
    """Return True if header name carries authentication, session, or API key material."""
    hl = (header_name or "").strip().lower()
    if hl in (
        "cookie", "authorization", "proxy-authorization",
        "x-api-key", "api-key", "apikey", "x-auth-token",
        "x-access-token", "x-session-id", "x-csrf-token",
        "x-xsrf-token", "x-user-id", "x-tenant-id", "token",
    ):
        return True
    return any(kw in hl for kw in ("auth", "token", "secret", "session", "cookie", "apikey", "api-key"))


def _is_valid_jwt(token: str) -> bool:
    """Validate structural and base64url JSON header/payload integrity of a JWT."""
    if not token or token.count(".") != 2:
        return False
    header_b64, payload_b64, sig_b64 = token.split(".")
    if not header_b64.startswith("eyJ") or len(payload_b64) < 4 or len(sig_b64) < 4:
        return False
    part_re = re.compile(r"^[A-Za-z0-9_-]+$")
    if not (part_re.match(header_b64) and part_re.match(payload_b64) and part_re.match(sig_b64)):
        return False
    try:
        def _b64json(seg: str) -> Any:
            padded = seg + "=" * (-len(seg) % 4)
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            return json.loads(raw.decode("utf-8"))

        hdr = _b64json(header_b64)
        pld = _b64json(payload_b64)
        if not isinstance(hdr, dict) or not isinstance(pld, dict):
            return False
        return bool("alg" in hdr or "typ" in hdr or "kid" in hdr)
    except Exception:
        return False


def normalize_confidence(val: Any) -> Confidence:
    """Normalize any confidence representation to a Confidence enum."""
    if isinstance(val, Confidence):
        return val
    if isinstance(val, str):
        val_upper = val.strip().upper()
        if val_upper in Confidence.__members__:
            return Confidence[val_upper]
    return Confidence.POSSIBLE


def compute_chain_confidence(chain: AttackChain) -> Tuple[Confidence, bool]:
    """
    Compute chain confidence using the weakest-link rule.
    Returns (composite_confidence, is_verified).
    """
    if not chain.steps:
        return Confidence.POSSIBLE, False

    def _step_conf(step: AttackChainStep) -> int:
        f = step.finding
        if f is not None and hasattr(f, "confidence") and f.confidence is not None:
            c = f.confidence
            return _CONFIDENCE_WEIGHT.get(c, _CONFIDENCE_WEIGHT.get(str(c).upper(), 1))
        if hasattr(step, "confidence") and step.confidence is not None:
            c = step.confidence
            return _CONFIDENCE_WEIGHT.get(c, _CONFIDENCE_WEIGHT.get(str(c).upper(), 1))
        return 1

    min_weight = min(_step_conf(step) for step in chain.steps)
    chain_confidence = _WEIGHT_TO_CONFIDENCE.get(min_weight, Confidence.POSSIBLE)
    is_fully_verified = (chain_confidence == Confidence.VERIFIED)
    return chain_confidence, is_fully_verified


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class StepVerificationResult:
    """Detailed verification outcome for an individual step."""
    step_index: int
    step_description: str
    confidence: Confidence
    is_verified: bool
    reason: str
    probe_url: str = ""
    status_code: int = 0
    probe_details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "step_index": self.step_index,
            "step_description": self.step_description,
            "confidence": self.confidence.value,
            "is_verified": self.is_verified,
            "reason": self.reason,
            "probe_url": self.probe_url,
            "status_code": self.status_code,
            "probe_details": self.probe_details,
        }


@dataclass
class ChainVerificationResult:
    """Detailed verification outcome for an entire attack chain."""
    chain_name: str
    confidence: Confidence
    is_verified: bool
    hypothetical: bool
    step_results: List[StepVerificationResult] = field(default_factory=list)
    weakest_link_index: Optional[int] = None
    summary: str = ""

    def to_dict(self) -> dict:
        return {
            "chain_name": self.chain_name,
            "confidence": self.confidence.value,
            "is_verified": self.is_verified,
            "hypothetical": self.hypothetical,
            "weakest_link_index": self.weakest_link_index,
            "summary": self.summary,
            "steps": [s.to_dict() for s in self.step_results],
        }


# ---------------------------------------------------------------------------
# HTTP Response Helper
# ---------------------------------------------------------------------------

@dataclass
class _ProbeResponse:
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    error: str = ""
    final_url: str = ""
    set_cookies: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Chain Verifier Engine
# ---------------------------------------------------------------------------

class ChainVerifier:
    """
    Non-destructive read-only step verification engine for correlated attack chains.
    Enforces the weakest-link rule to separate proven attack paths from hypothetical chains.
    """

    def __init__(
        self,
        base_url: str = "",
        timeout: float = 2.5,
        custom_headers: Optional[Dict[str, str]] = None,
        verify_ssl: bool = False,
        proxy: str = "",
        auth_cookie: str = "",
        auth_token: str = "",
        custom_cookies: str = "",
        user_agent: str = "",
    ):
        self.base_url = (base_url or "").strip().rstrip("/")
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.proxy = (proxy or "").strip()
        self.auth_cookie = (auth_cookie or "").strip()
        self.auth_token = (auth_token or "").strip()
        self.custom_cookies = (custom_cookies or "").strip()
        self.user_agent = (user_agent or "").strip()

        merged_headers: Dict[str, str] = dict(custom_headers or {})
        cookie_parts: List[str] = []
        existing_cookie_key = next((k for k in merged_headers if k.lower() == "cookie"), None)
        if existing_cookie_key and merged_headers[existing_cookie_key]:
            cookie_parts.append(merged_headers[existing_cookie_key])
        if self.custom_cookies:
            cookie_parts.append(self.custom_cookies)
        if self.auth_cookie:
            cookie_parts.append(self.auth_cookie)
        if cookie_parts:
            if existing_cookie_key and existing_cookie_key != "Cookie":
                merged_headers.pop(existing_cookie_key, None)
            merged_headers["Cookie"] = "; ".join(
                p.strip().rstrip(";") for p in cookie_parts if p and p.strip()
            )
        if self.auth_token and not any(k.lower() == "authorization" for k in merged_headers):
            tok = self.auth_token
            merged_headers["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"

        self.custom_headers = merged_headers

        self._ssl_ctx = ssl.create_default_context()
        if not self.verify_ssl:
            self._ssl_ctx.check_hostname = False
            self._ssl_ctx.verify_mode = ssl.CERT_NONE

    def _has_auth_headers(self) -> bool:
        """Return True if verifier was configured with any auth cookie, token, or auth custom header."""
        return any(
            _is_auth_header_name(k) and bool(str(v).strip())
            for k, v in self.custom_headers.items()
        )

    # -----------------------------------------------------------------------
    # Low-level Network Probing (Strictly Read-Only)
    # -----------------------------------------------------------------------

    def send_request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        data: Optional[Union[str, bytes]] = None,
        include_auth: bool = True,
    ) -> _ProbeResponse:
        """Execute a safe, non-destructive HTTP request."""
        parsed = urlparse((url or "").strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return _ProbeResponse(status=0, error=f"Invalid or unsupported URL: {url!r}")
        from ..scanners.discovery import is_destructive_path
        if is_destructive_path(url):
            # A GET on a DB-init/reset route is state-destroying, not
            # read-only, whatever the method says.
            return _ProbeResponse(status=0, error="destructive route refused")

        # Safety invariant: Only safe/read-only HTTP methods (plus POST for JSON-RPC/GraphQL introspection)
        safe_method = method.upper()
        if safe_method not in ("GET", "HEAD", "OPTIONS", "POST"):
            safe_method = "GET"

        default_ua = "WebRipper-ChainVerifier/6.0 (Security Audit Canary)"
        effective_ua = (
            self.user_agent
            if (self.user_agent and self.user_agent.lower() != DEFAULT_USER_AGENT.lower())
            else default_ua
        )
        req_headers: Dict[str, str] = {
            "User-Agent": effective_ua,
            "Accept": "*/*",
        }
        if self.custom_headers:
            for k, v in self.custom_headers.items():
                if not include_auth and _is_auth_header_name(k):
                    continue
                for existing in [ek for ek in req_headers if ek.lower() == k.lower()]:
                    req_headers.pop(existing, None)
                req_headers[k] = v
        if headers:
            for k, v in headers.items():
                for existing in [ek for ek in req_headers if ek.lower() == k.lower()]:
                    req_headers.pop(existing, None)
                req_headers[k] = v

        body_bytes: Optional[bytes] = None
        if data is not None:
            if isinstance(data, str):
                body_bytes = data.encode("utf-8")
            elif isinstance(data, bytes):
                body_bytes = data

        resp_obj = _ProbeResponse()
        try:
            handlers: List[Any] = [urllib.request.HTTPSHandler(context=self._ssl_ctx)]
            if self.proxy:
                handlers.append(urllib.request.ProxyHandler({"http": self.proxy, "https": self.proxy}))

            opener = urllib.request.build_opener(*handlers)
            req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=safe_method)

            with recorded_urlopen(req, opener=opener, timeout=self.timeout, source="chains") as resp:
                resp_obj.status = resp.status
                resp_obj.final_url = resp.geturl() or url
                resp_obj.headers = {k.lower(): v for k, v in resp.headers.items()}
                if hasattr(resp.headers, "get_all"):
                    resp_obj.set_cookies = resp.headers.get_all("Set-Cookie") or []
                raw_body = resp.read(5 * 1024 * 1024)
                resp_obj.body = raw_body.decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as he:
            resp_obj.status = he.code
            try:
                resp_obj.final_url = he.geturl() or url
                resp_obj.headers = {k.lower(): v for k, v in he.headers.items()}
                if hasattr(he.headers, "get_all"):
                    resp_obj.set_cookies = he.headers.get_all("Set-Cookie") or []
                raw_body = he.read(5 * 1024 * 1024)
                resp_obj.body = raw_body.decode("utf-8", errors="ignore")
            except Exception:
                pass
            resp_obj.error = f"HTTPError {he.code}"
        except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as ue:
            resp_obj.error = str(ue)
        except Exception as ex:
            resp_obj.error = str(ex)

        return resp_obj

    def check_port_open(self, host: str, port: int, timeout: float = 2.0) -> Tuple[bool, str]:
        """Perform a non-blocking TCP socket handshake and safe banner read (IPv4 & IPv6)."""
        if not host:
            return False, "Missing target host"
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            return False, f"Invalid port: {port}"

        clean_host = host.strip()
        if clean_host.startswith("[") and clean_host.endswith("]"):
            clean_host = clean_host[1:-1]
        try:
            sock = socket.create_connection((clean_host, port), timeout=timeout)
        except (OSError, OverflowError, ValueError) as exc:
            return False, str(exc)
        try:
            banner = ""
            sock.settimeout(min(timeout, 0.5) if timeout and timeout > 0 else 0.5)
            try:
                raw = sock.recv(1024)
                banner = raw.decode("utf-8", errors="ignore").strip()
            except (socket.timeout, OSError):
                pass
            return True, banner
        finally:
            try:
                sock.close()
            except Exception:
                pass

    # -----------------------------------------------------------------------
    # Chain Verification Pipeline
    # -----------------------------------------------------------------------

    def verify_chains(self, chains: List[AttackChain]) -> List[AttackChain]:
        """
        Verify a list of proposed attack chains.
        Mutates each chain in-place with its verified confidence and metadata,
        and returns the list of chains.
        """
        for chain in chains:
            self.verify_chain(chain)
        return chains

    def verify_chain(self, chain: AttackChain) -> ChainVerificationResult:
        """
        Perform active step verification for a single composite attack chain.
        Enforces the weakest-link rule to compute final chain confidence.
        """
        if not hasattr(chain, "metadata") or chain.metadata is None:
            chain.metadata = {}

        # 1. Build chain context by discovering endpoints and credentials across steps
        chain_context: Dict[str, Any] = {
            "base_url": self.base_url,
            "candidate_endpoints": [],
            "candidate_tokens": [],
            "verified_tokens": [],
            "step_results": [],
        }

        # Pre-scan steps to extract targets and candidate credentials
        for step in chain.steps:
            f = step.finding
            if f:
                resolved_ep = f.url or (
                    f.metadata.get("full_url") if isinstance(f.metadata, dict) else ""
                )
                if resolved_ep and self._is_candidate_auth_endpoint(resolved_ep, f):
                    if resolved_ep not in chain_context["candidate_endpoints"]:
                        chain_context["candidate_endpoints"].append(resolved_ep)
                extracted_from_step: List[str] = []
                if f.metadata and isinstance(f.metadata, dict):
                    for k in ("secret", "token", "credential", "api_key", "password"):
                        v = f.metadata.get(k)
                        if v and isinstance(v, str):
                            extracted_from_step.append(v)
                # Look for token inside evidence
                if f.evidence:
                    extracted_from_step.extend(self._extract_secrets_from_text(f.evidence))
                for tok in extracted_from_step:
                    if tok not in chain_context["candidate_tokens"]:
                        chain_context["candidate_tokens"].append(tok)
                    if (
                        normalize_confidence(f.confidence) == Confidence.VERIFIED
                        and not self._is_bait(tok)
                        and tok not in chain_context["verified_tokens"]
                    ):
                        chain_context["verified_tokens"].append(tok)

        # 2. Verify each step in order
        step_results: List[StepVerificationResult] = []
        best_finding_weight: Dict[int, int] = {}
        for idx, step in enumerate(chain.steps):
            step_res = self.verify_step(step, chain_context, step_idx=idx)
            step_results.append(step_res)

            # Update step confidence in-place
            new_conf_str = step_res.confidence.value if hasattr(step_res.confidence, "value") else str(step_res.confidence)
            step.confidence = new_conf_str
            if step.finding:
                f_id = id(step.finding)
                existing_conf = normalize_confidence(step.finding.confidence)
                existing_weight = _CONFIDENCE_WEIGHT.get(existing_conf, 1)
                new_weight = _CONFIDENCE_WEIGHT.get(step_res.confidence, 1)
                prev_best = best_finding_weight.get(f_id, -1)

                if not hasattr(step.finding, "metadata") or step.finding.metadata is None:
                    step.finding.metadata = {}

                has_existing_proof = bool(
                    step.finding.metadata.get("proof_attached") is True
                    or step.finding.metadata.get("proof")
                )

                # Never downgrade an already-VERIFIED finding (with proof) or overwrite a higher-verified
                # shared Finding instance from an earlier step.
                if existing_conf == Confidence.VERIFIED and (has_existing_proof or prev_best == 3):
                    pass
                elif prev_best >= 0 and new_weight < prev_best:
                    pass
                else:
                    if not (existing_conf == Confidence.VERIFIED and new_weight < existing_weight):
                        step.finding.confidence = new_conf_str
                    if new_weight >= prev_best:
                        step.finding.metadata["verification"] = step_res.to_dict()
                best_finding_weight[f_id] = max(prev_best, new_weight, existing_weight if existing_conf == Confidence.VERIFIED and has_existing_proof else -1)

        # 3. Apply Weakest-Link Rule:
        # Confidence(Chain) = min_{s}(Confidence(s))
        if not step_results:
            chain_confidence = Confidence.POSSIBLE
            is_verified = False
            weakest_idx: Optional[int] = None
        else:
            min_weight = 3  # Start at max weight (VERIFIED)
            weakest_idx = 0
            for idx, res in enumerate(step_results):
                w = _CONFIDENCE_WEIGHT.get(res.confidence, 1)
                if w < min_weight:
                    min_weight = w
                    weakest_idx = idx

            chain_confidence = _WEIGHT_TO_CONFIDENCE.get(min_weight, Confidence.POSSIBLE)
            is_verified = (chain_confidence == Confidence.VERIFIED)

        chain.confidence = chain_confidence.value if hasattr(chain_confidence, "value") else str(chain_confidence)

        if is_verified:
            chain.metadata["status"] = "VERIFIED"
            chain.metadata["hypothetical"] = False
            chain.metadata["weakest_link_step"] = None
            summary = f"Chain fully VERIFIED across all {len(step_results)} steps."
        else:
            chain.metadata["status"] = "HYPOTHETICAL"
            chain.metadata["hypothetical"] = True
            chain.metadata["weakest_link_step"] = weakest_idx
            weak_desc = step_results[weakest_idx].step_description if weakest_idx is not None else "unknown"
            summary = (
                f"Chain is HYPOTHETICAL ({chain_confidence.value}) due to weakest link at "
                f"step {weakest_idx}: {weak_desc}"
            )

        chain.metadata["verification"] = {
            "confidence": chain_confidence.value,
            "is_verified": is_verified,
            "hypothetical": not is_verified,
            "weakest_link_step": weakest_idx if not is_verified else None,
            "summary": summary,
            "steps": [s.to_dict() for s in step_results],
        }

        return ChainVerificationResult(
            chain_name=chain.name,
            confidence=chain_confidence,
            is_verified=is_verified,
            hypothetical=not is_verified,
            step_results=step_results,
            weakest_link_index=weakest_idx if not is_verified else None,
            summary=summary,
        )

    # -----------------------------------------------------------------------
    # Individual Step Verification Dispatcher
    # -----------------------------------------------------------------------

    def verify_step(
        self,
        step: AttackChainStep,
        chain_context: Dict[str, Any],
        step_idx: int = 0,
    ) -> StepVerificationResult:
        """
        Verify a single step non-destructively based on its characteristics.
        Preserves findings already marked VERIFIED with proof attached.
        """
        f = step.finding
        if f and normalize_confidence(f.confidence) == Confidence.VERIFIED:
            meta = f.metadata if isinstance(f.metadata, dict) else {}
            if meta.get("proof_attached") is True or bool(meta.get("proof")):
                return StepVerificationResult(
                    step_index=step_idx,
                    step_description=step.description,
                    confidence=Confidence.VERIFIED,
                    is_verified=True,
                    reason=f"Preserved pre-verified finding with proof ({f.title})",
                    probe_url=self._resolve_url(step),
                    probe_details={"preserved_pre_verified": True},
                )

        cat = (f.category if f else step.source or "").lower()
        desc = step.description or ""
        desc_lower = desc.lower()
        title_lower = (f.title if f else "").lower()
        url_lower = ((f.url or "") if f else "").lower()

        # Category-first deterministic matching
        if cat == "cors" or "cors" in desc_lower:
            return self._verify_cors(step, chain_context, step_idx)

        if cat in ("portscan", "nmap"):
            return self._verify_port(step, chain_context, step_idx)

        if cat == "secrets":
            return self._verify_credential(step, chain_context, step_idx)

        # GraphQL must be dispatched before generic endpoints/paths so correlated
        # GraphQL findings from EndpointScanner/PathScanner remain reachable.
        if (
            cat == "graphql"
            or "graphql" in desc_lower
            or "graphql" in title_lower
            or "graphql" in url_lower
            or "introspection" in desc_lower
        ):
            return self._verify_graphql(step, chain_context, step_idx)

        if cat in ("endpoints", "api"):
            return self._verify_authenticated_endpoint(step, chain_context, step_idx)

        if cat in ("paths", "exposed_files"):
            if any(k in desc_lower or k in title_lower for k in ("admin", "api route", "protected endpoint", "/api/")):
                return self._verify_authenticated_endpoint(step, chain_context, step_idx)
            return self._verify_source_leak(step, chain_context, step_idx)

        if cat in ("headers", "cookies"):
            return self._verify_headers_cookies(step, chain_context, step_idx)

        # Keyword matching fallback
        if ".git" in desc_lower or ".git" in title_lower or ".env" in desc_lower or "actuator" in desc_lower or "source map" in desc_lower:
            return self._verify_source_leak(step, chain_context, step_idx)

        if "port" in desc_lower:
            return self._verify_port(step, chain_context, step_idx)

        if any(k in desc_lower for k in ("admin", "protected", "api route", "authenticated endpoint", "endpoint")):
            return self._verify_authenticated_endpoint(step, chain_context, step_idx)

        if any(k in desc_lower for k in ("credential", "token", "secret", "password", "api key")):
            return self._verify_credential(step, chain_context, step_idx)

        # Destructive or unprovable step
        return self._verify_general_step(step, chain_context, step_idx)

    # -----------------------------------------------------------------------
    # Step-Specific Verifiers
    # -----------------------------------------------------------------------

    def _resolve_url(self, step: AttackChainStep, default_path: str = "") -> str:
        """Resolve full target URL for a step, supporting metadata full_url and title paths."""
        f = step.finding
        url = ""
        if f and f.url:
            url = f.url
        elif f and isinstance(f.metadata, dict):
            for key in ("full_url", "url", "endpoint"):
                candidate = f.metadata.get(key)
                if candidate and isinstance(candidate, str):
                    url = candidate.strip()
                    break
        if not url and f and f.title:
            path_match = re.search(r"(?:^|[\s:@(\[\"'])(/[A-Za-z0-9_.\-~/%?=&+-]+)", f.title)
            if path_match:
                url = path_match.group(1)
        if not url and default_path:
            url = default_path

        base_parsed = urlparse(self.base_url) if self.base_url else None
        has_valid_base = bool(base_parsed and base_parsed.scheme in ("http", "https") and base_parsed.netloc)

        if not url and has_valid_base and default_path:
            if default_path.startswith("/"):
                return urljoin(self.base_url, default_path)
            return urljoin(self.base_url + "/", default_path)

        if url.startswith("http://") or url.startswith("https://"):
            return url
        if has_valid_base and url:
            if url.startswith("/"):
                return urljoin(self.base_url, url)
            return urljoin(self.base_url + "/", url)
        return url

    @staticmethod
    def _looks_like_login_redirect(requested_url: str, resp: _ProbeResponse) -> bool:
        """Detect redirects or HTML responses leading to a login/auth gate."""
        req_path = urlparse(requested_url or "").path.lower()
        final_path = urlparse(resp.final_url or "").path.lower()
        login_markers = ("/login", "/signin", "/sign-in", "/log-in", "/auth/login", "/sso")
        if final_path and final_path != req_path:
            if any(m in final_path for m in login_markers) and not any(m in req_path for m in login_markers):
                return True
        return False

    def _is_soft_404(self, target_url: str, resp: _ProbeResponse) -> bool:
        """Check whether a 200 OK response is a catch-all soft-404 or HTML error page."""
        body_lower = (resp.body or "").lower()
        content_type = resp.headers.get("content-type", "").lower()
        if "text/html" in content_type or "<html" in body_lower[:500]:
            if any(marker in body_lower for marker in ("404 not found", "page not found", "not found</title>", "cannot get /")):
                return True
        parsed = urlparse(target_url)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            canary_url = f"{parsed.scheme}://{parsed.netloc}/__wr_nonexistent_canary_404_check__"
            if canary_url != target_url:
                canary_resp = self.send_request(canary_url, method="GET")
                if canary_resp.status == 200 and canary_resp.body:
                    if canary_resp.body == resp.body:
                        return True
                    ratio = difflib.SequenceMatcher(
                        None,
                        canary_resp.body[:2000],
                        (resp.body or "")[:2000],
                    ).ratio()
                    if ratio >= 0.85:
                        return True
        return False

    @staticmethod
    def _is_candidate_auth_endpoint(url: str, finding: Optional[Finding] = None) -> bool:
        """Filter URLs to identify realistic candidate authentication / API endpoints."""
        if not url:
            return False
        url_lower = url.lower()
        if any(ignore in url_lower for ignore in (".git", ".env", ".map", "health", "metrics", "favicon")):
            return False
        if finding and finding.category in ("endpoints", "api"):
            return True
        return any(p in url_lower for p in ("api", "admin", "user", "protect", "auth", "profile", "v1", "v2", "account", "dashboard"))

    def _verify_source_leak(
        self,
        step: AttackChainStep,
        chain_context: Dict[str, Any],
        step_idx: int,
    ) -> StepVerificationResult:
        """Non-destructively verify exposed repository, environment, or actuator endpoints."""
        desc_lower = (step.description or "").lower()
        title_lower = (step.finding.title if step.finding else "").lower()

        # 1. Exposed .git
        if ".git" in desc_lower or ".git" in title_lower:
            target_url = self._resolve_url(step, default_path="/.git/HEAD")
            parsed_git = urlparse(target_url)
            git_path = parsed_git.path.rstrip("/")

            if git_path.endswith("/.git/config"):
                resp = self.send_request(target_url, method="GET")
                body_clean = resp.body.strip()
                is_git_cfg = resp.status == 200 and any(
                    m in body_clean for m in ("[core]", "repositoryformatversion", "[remote ", "[branch ")
                )
                if is_git_cfg:
                    return StepVerificationResult(
                        step_index=step_idx,
                        step_description=step.description,
                        confidence=Confidence.VERIFIED,
                        is_verified=True,
                        reason="Exposed .git/config confirmed readable",
                        probe_url=target_url,
                        status_code=resp.status,
                        probe_details={"config_snippet": body_clean[:100]},
                    )
                # Fallback to sibling /.git/HEAD before failing
                head_url = target_url[: -len("config")] + "HEAD"
                head_resp = self.send_request(head_url, method="GET")
                head_clean = head_resp.body.strip()
                if head_resp.status == 200 and (
                    head_clean.startswith("ref: refs/") or bool(re.match(r"^[0-9a-f]{40}$", head_clean))
                ):
                    return StepVerificationResult(
                        step_index=step_idx,
                        step_description=step.description,
                        confidence=Confidence.VERIFIED,
                        is_verified=True,
                        reason=f"Exposed .git/HEAD confirmed readable: {head_clean[:60]}",
                        probe_url=head_url,
                        status_code=head_resp.status,
                        probe_details={"head_content": head_clean[:100]},
                    )
                return StepVerificationResult(
                    step_index=step_idx,
                    step_description=step.description,
                    confidence=Confidence.POSSIBLE,
                    is_verified=False,
                    reason=f"Exposed .git/config probe failed: HTTP {resp.status} ({resp.error or 'invalid git config signature'})",
                    probe_url=target_url,
                    status_code=resp.status,
                )

            if not git_path.endswith("/HEAD"):
                if "/.git/" in git_path:
                    prefix = git_path.split("/.git/", 1)[0] + "/.git/HEAD"
                    target_url = parsed_git._replace(path=prefix).geturl()
                else:
                    target_url = target_url.rstrip("/") + "/HEAD"

            resp = self.send_request(target_url, method="GET")
            body_clean = resp.body.strip()
            # Canonical .git/HEAD patterns
            is_git_head = body_clean.startswith("ref: refs/") or bool(re.match(r"^[0-9a-f]{40}$", body_clean))

            if resp.status == 200 and is_git_head:
                return StepVerificationResult(
                    step_index=step_idx,
                    step_description=step.description,
                    confidence=Confidence.VERIFIED,
                    is_verified=True,
                    reason=f"Exposed .git/HEAD confirmed readable: {body_clean[:60]}",
                    probe_url=target_url,
                    status_code=resp.status,
                    probe_details={"head_content": body_clean[:100]},
                )
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason=f"Exposed .git probe failed: HTTP {resp.status} ({resp.error or 'invalid git HEAD signature'})",
                probe_url=target_url,
                status_code=resp.status,
            )

        # 2. Exposed .env file
        if ".env" in desc_lower or ".env" in title_lower:
            target_url = self._resolve_url(step, default_path="/.env")
            resp = self.send_request(target_url, method="GET")
            if resp.status == 200:
                lines = [ln.strip() for ln in resp.body.splitlines() if ln.strip() and not ln.startswith("#")]
                env_keys = [ln for ln in lines if re.match(r"^[A-Za-z0-9_]+\s*=", ln)]
                if len(env_keys) >= 1:
                    # Also extract tokens into chain_context
                    extracted = self._extract_secrets_from_text(resp.body)
                    cand_list = chain_context.setdefault("candidate_tokens", [])
                    for tok in extracted:
                        if tok not in cand_list:
                            cand_list.append(tok)

                    return StepVerificationResult(
                        step_index=step_idx,
                        step_description=step.description,
                        confidence=Confidence.VERIFIED,
                        is_verified=True,
                        reason=f"Exposed .env confirmed: {len(env_keys)} environment variables found",
                        probe_url=target_url,
                        status_code=resp.status,
                        probe_details={"keys_found": len(env_keys)},
                    )
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason=f"Exposed .env probe failed: HTTP {resp.status} ({resp.error or 'no valid env keys'})",
                probe_url=target_url,
                status_code=resp.status,
            )

        # 3. Spring Boot Actuator
        if "actuator" in desc_lower or "actuator" in title_lower:
            target_url = self._resolve_url(step, default_path="/actuator/health")
            resp = self.send_request(target_url, method="GET")
            if resp.status == 200 and any(k in resp.body for k in ('"status"', '"UP"', '"propertySources"')):
                return StepVerificationResult(
                    step_index=step_idx,
                    step_description=step.description,
                    confidence=Confidence.VERIFIED,
                    is_verified=True,
                    reason="Spring Boot Actuator endpoint verified active",
                    probe_url=target_url,
                    status_code=resp.status,
                )
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason=f"Actuator probe returned HTTP {resp.status}",
                probe_url=target_url,
                status_code=resp.status,
            )

        # Generic path probe
        target_url = self._resolve_url(step)
        if target_url:
            resp = self.send_request(target_url, method="GET")
            if resp.status == 200 and resp.body.strip():
                if self._looks_like_login_redirect(target_url, resp):
                    return StepVerificationResult(
                        step_index=step_idx,
                        step_description=step.description,
                        confidence=Confidence.POSSIBLE,
                        is_verified=False,
                        reason="Path redirected to login page",
                        probe_url=target_url,
                        status_code=resp.status,
                    )
                if self._is_soft_404(target_url, resp):
                    return StepVerificationResult(
                        step_index=step_idx,
                        step_description=step.description,
                        confidence=Confidence.POSSIBLE,
                        is_verified=False,
                        reason="Path returned catch-all soft-404 response",
                        probe_url=target_url,
                        status_code=resp.status,
                    )
                return StepVerificationResult(
                    step_index=step_idx,
                    step_description=step.description,
                    confidence=Confidence.VERIFIED,
                    is_verified=True,
                    reason=f"Sensitive path accessible: HTTP 200 ({len(resp.body)} bytes)",
                    probe_url=target_url,
                    status_code=resp.status,
                )

        return StepVerificationResult(
            step_index=step_idx,
            step_description=step.description,
            confidence=Confidence.POSSIBLE,
            is_verified=False,
            reason="Path could not be confirmed accessible",
            probe_url=target_url,
        )

    def _verify_credential(
        self,
        step: AttackChainStep,
        chain_context: Dict[str, Any],
        step_idx: int,
    ) -> StepVerificationResult:
        """
        Verify discovered credentials.
        Extracts token candidates, validates format/entropy, and performs safe read-only
        canary probe against known or candidate authenticated endpoints.
        """
        f = step.finding
        extracted_tokens: List[str] = []

        # Extract from finding metadata
        if f and f.metadata and isinstance(f.metadata, dict):
            for k in ("secret", "token", "credential", "api_key", "password"):
                val = f.metadata.get(k)
                if val and isinstance(val, str):
                    extracted_tokens.append(val)

        # Extract from finding evidence
        if f and f.evidence:
            extracted_tokens.extend(self._extract_secrets_from_text(f.evidence))

        # Check candidate tokens in chain context
        extracted_tokens.extend(chain_context.get("candidate_tokens", []))

        # Filter out obvious documentation bait and duplicates
        clean_tokens = [tok for tok in dict.fromkeys(extracted_tokens) if not self._is_bait(tok)]

        if not clean_tokens:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason="No verifiable credential token found or token matches placeholder bait",
            )

        # Test token against candidate authenticated endpoints if available (require 401/403 delta)
        all_candidate_endpoints = chain_context.get("candidate_endpoints", [])
        candidate_endpoints = [
            ep for ep in all_candidate_endpoints
            if ep and not any(ext in ep.lower() for ext in (".git", ".env", ".bak", ".map", ".sql", ".dump"))
        ]
        baseline_cache: Dict[str, _ProbeResponse] = {}
        for tok in clean_tokens:
            for ep in candidate_endpoints:
                if not ep:
                    continue
                if ep not in baseline_cache:
                    baseline_cache[ep] = self.send_request(ep, method="GET", include_auth=False)
                baseline_resp = baseline_cache[ep]
                if baseline_resp.status not in (401, 403) and not self._looks_like_login_redirect(ep, baseline_resp):
                    continue

                # Safe read-only canary request
                probe_resp = self.send_request(
                    ep,
                    method="GET",
                    headers={"Authorization": f"Bearer {tok}"},
                    include_auth=False,
                )
                if probe_resp.status == 200 and not self._looks_like_login_redirect(ep, probe_resp):
                    # Confirmed functional credential!
                    verified_list = chain_context.setdefault("verified_tokens", [])
                    if tok not in verified_list:
                        verified_list.append(tok)
                    return StepVerificationResult(
                        step_index=step_idx,
                        step_description=step.description,
                        confidence=Confidence.VERIFIED,
                        is_verified=True,
                        reason=f"Credential actively verified against {ep} (unauth HTTP {baseline_resp.status} -> auth HTTP 200)",
                        probe_url=ep,
                        status_code=probe_resp.status,
                        probe_details={"token_length": len(tok), "baseline_status": baseline_resp.status},
                    )

        # If no endpoint was probeable, test against recognized service formats
        for tok in clean_tokens:
            if _is_valid_jwt(tok):
                verified_list = chain_context.setdefault("verified_tokens", [])
                if tok not in verified_list:
                    verified_list.append(tok)
                return StepVerificationResult(
                    step_index=step_idx,
                    step_description=step.description,
                    confidence=Confidence.VERIFIED,
                    is_verified=True,
                    reason="Credential matches validated JWT structure (JSON header/payload)",
                    probe_details={"service": "jwt", "token_prefix": tok[:6]},
                )
            for s_name, pat in _SERVICE_PATTERNS.items():
                if pat.search(tok):
                    verified_list = chain_context.setdefault("verified_tokens", [])
                    if tok not in verified_list:
                        verified_list.append(tok)
                    return StepVerificationResult(
                        step_index=step_idx,
                        step_description=step.description,
                        confidence=Confidence.VERIFIED,
                        is_verified=True,
                        reason=f"Credential matches recognized high-confidence format: {s_name}",
                        probe_details={"service": s_name, "token_prefix": tok[:6]},
                    )

        # If high entropy and reasonable length, classify as LIKELY but not verified without active probe
        best_entropy = max(self._compute_entropy(tok) for tok in clean_tokens)
        if best_entropy >= 3.0:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.LIKELY,
                is_verified=False,
                reason=f"Credential has high Shannon entropy ({best_entropy:.2f} bits/char) but lacked active verification endpoint",
                probe_details={"entropy": best_entropy},
            )

        return StepVerificationResult(
            step_index=step_idx,
            step_description=step.description,
            confidence=Confidence.POSSIBLE,
            is_verified=False,
            reason="Credential format could not be verified against an active service or pattern",
        )

    def _verify_authenticated_endpoint(
        self,
        step: AttackChainStep,
        chain_context: Dict[str, Any],
        step_idx: int,
    ) -> StepVerificationResult:
        """
        Non-destructively probe an authenticated endpoint using credentials from prior steps
        or configured session auth. Requires an unauthenticated 401/403 (or login gate) delta.
        """
        target_url = self._resolve_url(step)
        if not target_url:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason="No target URL found for authenticated endpoint",
            )

        # Find best credential token
        token = ""
        if chain_context.get("verified_tokens"):
            token = chain_context["verified_tokens"][0]
        elif chain_context.get("candidate_tokens"):
            clean = [t for t in chain_context["candidate_tokens"] if not self._is_bait(t)]
            if clean:
                token = clean[0]

        has_session_auth = self._has_auth_headers()
        if not token and not has_session_auth:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason="No credential or session authentication available to verify authenticated access",
                probe_url=target_url,
            )

        headers: Dict[str, str] = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        # 1. Baseline unauthenticated request
        baseline_resp = self.send_request(target_url, method="GET", include_auth=False)

        # 2. Authenticated probe request
        auth_resp = self.send_request(target_url, method="GET", headers=headers, include_auth=True)

        if self._looks_like_login_redirect(target_url, auth_resp):
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason="Authenticated probe redirected to login gate",
                probe_url=target_url,
                status_code=auth_resp.status,
                probe_details={
                    "baseline_status": baseline_resp.status,
                    "authenticated_status": auth_resp.status,
                    "final_url": auth_resp.final_url,
                },
            )

        baseline_denied = (
            baseline_resp.status in (401, 403)
            or self._looks_like_login_redirect(target_url, baseline_resp)
        )

        if auth_resp.status == 200 and baseline_denied:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.VERIFIED,
                is_verified=True,
                reason=(
                    f"Authenticated access confirmed: HTTP 200 OK "
                    f"(Unauthenticated baseline: HTTP {baseline_resp.status})"
                ),
                probe_url=target_url,
                status_code=auth_resp.status,
                probe_details={
                    "baseline_status": baseline_resp.status,
                    "authenticated_status": auth_resp.status,
                },
            )
        elif auth_resp.status == 200 and not baseline_denied:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason=(
                    f"Endpoint returned HTTP {baseline_resp.status} without authentication "
                    "(no 401/403 authentication delta observed)"
                ),
                probe_url=target_url,
                status_code=auth_resp.status,
                probe_details={
                    "baseline_status": baseline_resp.status,
                    "authenticated_status": auth_resp.status,
                },
            )
        elif auth_resp.status in (401, 403):
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason=f"Access denied: endpoint returned HTTP {auth_resp.status} with provided credentials",
                probe_url=target_url,
                status_code=auth_resp.status,
            )

        return StepVerificationResult(
            step_index=step_idx,
            step_description=step.description,
            confidence=Confidence.POSSIBLE,
            is_verified=False,
            reason=f"Endpoint probe returned HTTP {auth_resp.status} ({auth_resp.error or 'unreachable'})",
            probe_url=target_url,
            status_code=auth_resp.status,
        )

    def _verify_cors(
        self,
        step: AttackChainStep,
        chain_context: Dict[str, Any],
        step_idx: int,
    ) -> StepVerificationResult:
        """Active CORS verification with canary origin & null origin reflection + credentials check."""
        target_url = self._resolve_url(step)
        if not target_url and self.base_url:
            target_url = self.base_url

        canary_origin = "https://evil-webripper-canary.com"
        resp = self.send_request(target_url, method="GET", headers={"Origin": canary_origin})

        acao = resp.headers.get("access-control-allow-origin", "").strip()
        acac = resp.headers.get("access-control-allow-credentials", "").strip().lower() == "true"

        reflects_canary = (acao.lower() == canary_origin.lower())
        if reflects_canary and acac:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.VERIFIED,
                is_verified=True,
                reason=f"CORS arbitrary origin reflection with credentials verified: Origin={acao}",
                probe_url=target_url,
                status_code=resp.status,
                probe_details={"acao": acao, "acac": acac},
            )

        # Also test Origin: null reflection with credentials
        null_resp = self.send_request(target_url, method="GET", headers={"Origin": "null"})
        acao_null = null_resp.headers.get("access-control-allow-origin", "").strip()
        acac_null = null_resp.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        if acao_null.lower() == "null" and acac_null:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.VERIFIED,
                is_verified=True,
                reason="CORS null origin trusted with credentials verified: Origin=null",
                probe_url=target_url,
                status_code=null_resp.status,
                probe_details={"acao": acao_null, "acac": acac_null},
            )

        if reflects_canary:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.LIKELY,
                is_verified=False,
                reason=f"CORS reflects origin {acao} but Access-Control-Allow-Credentials is missing",
                probe_url=target_url,
                status_code=resp.status,
            )

        return StepVerificationResult(
            step_index=step_idx,
            step_description=step.description,
            confidence=Confidence.POSSIBLE,
            is_verified=False,
            reason="CORS arbitrary/null origin reflection with credentials not observed on target endpoint",
            probe_url=target_url,
            status_code=resp.status,
        )

    def _verify_port(
        self,
        step: AttackChainStep,
        chain_context: Dict[str, Any],
        step_idx: int,
    ) -> StepVerificationResult:
        """Non-destructive TCP socket connect to confirm open service port."""
        f = step.finding
        host = ""
        port = 0

        # 1. Try explicit metadata
        if f and f.metadata and isinstance(f.metadata, dict) and "port" in f.metadata:
            try:
                port = int(f.metadata["port"])
            except (ValueError, TypeError):
                port = 0

        # 2. Try regex extraction
        if not port:
            text = f"{step.description} {f.title if f else ''} {f.evidence if f else ''}"
            port_match = re.search(r"(?:port\s*[:=]?\s*|:\s*)(\d{2,5})\b", text, re.IGNORECASE)
            if port_match:
                candidate_port = int(port_match.group(1))
                if 1 <= candidate_port <= 65535:
                    port = candidate_port
            if not port:
                common_match = re.search(r"\b(3306|5432|27017|6379|22|21|23|8080|8443|9200)\b", text)
                if common_match:
                    port = int(common_match.group(1))

        if port and not (1 <= port <= 65535):
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason=f"Invalid TCP port number ({port}); must be between 1 and 65535",
            )

        # Extract host (fail closed when URL/base_url is given but unparseable)
        target_url = self._resolve_url(step)
        if target_url:
            parsed = urlparse(target_url)
            host = parsed.hostname or ""
            if not port and parsed.port:
                port = parsed.port
        if not host and self.base_url:
            host = urlparse(self.base_url).hostname or ""
        if not host and f and isinstance(f.metadata, dict):
            meta_host = f.metadata.get("host") or f.metadata.get("ip")
            if isinstance(meta_host, str) and meta_host.strip():
                host = meta_host.strip()
        # Only default to loopback when no URL/base_url was supplied and an explicit port metadata was provided
        if not host and not target_url and not self.base_url and f and isinstance(f.metadata, dict) and "port" in f.metadata:
            host = "127.0.0.1"

        if not host or not port:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason="Could not determine target host/port for socket verification",
            )

        is_open, banner = self.check_port_open(host, port, timeout=2.0)
        if is_open:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.VERIFIED,
                is_verified=True,
                reason=f"TCP handshake confirmed open on {host}:{port}" + (f" (Banner: {banner[:40]})" if banner else ""),
                probe_details={"host": host, "port": port, "banner": banner[:100]},
            )

        return StepVerificationResult(
            step_index=step_idx,
            step_description=step.description,
            confidence=Confidence.POSSIBLE,
            is_verified=False,
            reason=f"TCP port {port} on {host} unreachable or firewalled",
            probe_details={"host": host, "port": port, "error": banner},
        )

    def _verify_graphql(
        self,
        step: AttackChainStep,
        chain_context: Dict[str, Any],
        step_idx: int,
    ) -> StepVerificationResult:
        """Non-destructive GraphQL schema introspection verification."""
        target_url = self._resolve_url(step, default_path="/graphql")
        query_payload = json.dumps({"query": "query{__schema{queryType{name}}}"}).encode("utf-8")
        resp = self.send_request(
            target_url,
            method="POST",
            headers={"Content-Type": "application/json"},
            data=query_payload,
        )

        if resp.status == 200 and resp.body:
            try:
                parsed_json = json.loads(resp.body)
                data_obj = parsed_json.get("data") if isinstance(parsed_json, dict) else None
                schema_obj = data_obj.get("__schema") if isinstance(data_obj, dict) else None
                if isinstance(schema_obj, dict) and len(schema_obj) > 0:
                    return StepVerificationResult(
                        step_index=step_idx,
                        step_description=step.description,
                        confidence=Confidence.VERIFIED,
                        is_verified=True,
                        reason="GraphQL schema introspection query confirmed active",
                        probe_url=target_url,
                        status_code=resp.status,
                    )
            except (json.JSONDecodeError, TypeError, AttributeError):
                pass

        return StepVerificationResult(
            step_index=step_idx,
            step_description=step.description,
            confidence=Confidence.POSSIBLE,
            is_verified=False,
            reason=f"GraphQL introspection failed (HTTP {resp.status})",
            probe_url=target_url,
            status_code=resp.status,
        )

    def _verify_headers_cookies(
        self,
        step: AttackChainStep,
        chain_context: Dict[str, Any],
        step_idx: int,
    ) -> StepVerificationResult:
        """Verify missing security headers or insecure cookies (fail closed on HTTP error/timeout)."""
        target_url = self._resolve_url(step) or self.base_url
        resp = self.send_request(target_url, method="GET")

        if resp.status <= 0:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.POSSIBLE,
                is_verified=False,
                reason=f"Header / cookie check failed: {resp.error or 'no HTTP response'}",
                probe_url=target_url,
                status_code=resp.status,
            )

        desc_lower = (step.description or "").lower()
        if "content-security-policy" in desc_lower or "csp" in desc_lower:
            has_csp = "content-security-policy" in resp.headers
            if not has_csp:
                return StepVerificationResult(
                    step_index=step_idx,
                    step_description=step.description,
                    confidence=Confidence.VERIFIED,
                    is_verified=True,
                    reason="Absence of Content-Security-Policy header confirmed in live response",
                    probe_url=target_url,
                    status_code=resp.status,
                )

        if "httponly" in desc_lower or "cookie" in desc_lower:
            cookie_headers = resp.set_cookies if resp.set_cookies else (
                [resp.headers["set-cookie"]] if resp.headers.get("set-cookie") else []
            )
            for sc in cookie_headers:
                if sc and "httponly" not in sc.lower():
                    return StepVerificationResult(
                        step_index=step_idx,
                        step_description=step.description,
                        confidence=Confidence.VERIFIED,
                        is_verified=True,
                        reason="Cookie set without HttpOnly flag confirmed in live response",
                        probe_url=target_url,
                        status_code=resp.status,
                    )

        return StepVerificationResult(
            step_index=step_idx,
            step_description=step.description,
            confidence=Confidence.POSSIBLE,
            is_verified=False,
            reason="Header / cookie check unconfirmed",
            probe_url=target_url,
            status_code=resp.status,
        )

    def _verify_general_step(
        self,
        step: AttackChainStep,
        chain_context: Dict[str, Any],
        step_idx: int,
    ) -> StepVerificationResult:
        """
        Handle steps that cannot be actively tested without destructive actions,
        or steps inheriting verified findings.
        """
        f = step.finding
        if f and normalize_confidence(f.confidence) == Confidence.VERIFIED:
            return StepVerificationResult(
                step_index=step_idx,
                step_description=step.description,
                confidence=Confidence.VERIFIED,
                is_verified=True,
                reason=f"Step verified by scanner finding ({f.title})",
            )

        # Destructive action / unverified step: strictly do NOT execute.
        # Mark hypothetical to prevent false-positive panic.
        return StepVerificationResult(
            step_index=step_idx,
            step_description=step.description,
            confidence=Confidence.POSSIBLE,
            is_verified=False,
            reason="Step cannot be actively proven without destructive actions; kept as hypothetical.",
        )

    # -----------------------------------------------------------------------
    # Helper Utilities
    # -----------------------------------------------------------------------

    @staticmethod
    def _is_bait(token: str) -> bool:
        """Check if candidate token is documentation bait or placeholder."""
        tok_lower = token.lower()
        if len(token) < 8:
            return True
        if token in ("12345678", "123456789", "00000000", "abcdefgh", "password"):
            return True
        for sub in _BAIT_SUBSTRINGS:
            if sub in ("123456", "000000", "xxxxxx"):
                if tok_lower == sub or sub * 2 in tok_lower:
                    return True
            elif sub in tok_lower:
                return True
        return False

    @staticmethod
    def _compute_entropy(text: str) -> float:
        """Compute Shannon entropy in bits per character."""
        if not text:
            return 0.0
        counts: Dict[str, int] = {}
        for c in text:
            counts[c] = counts.get(c, 0) + 1
        n = len(text)
        return -sum((cnt / n) * math.log2(cnt / n) for cnt in counts.values())

    @staticmethod
    def _extract_secrets_from_text(text: str) -> List[str]:
        """Extract candidate secrets/tokens from arbitrary text."""
        candidates = []
        # Pattern 1: key/token assignment
        for m in re.finditer(r"""(?:key|secret|token|password|auth|bearer|api)\s*[:=]\s*['"]?([A-Za-z0-9_\-\.]{8,})['"]?""", text, re.IGNORECASE):
            candidates.append(m.group(1))

        # Pattern 2: quoted strings
        for m in re.finditer(r"""['"]([A-Za-z0-9_\-\.]{16,})['"]""", text):
            candidates.append(m.group(1))

        # Pattern 3: Bearer token header
        for m in re.finditer(r"""Bearer\s+([A-Za-z0-9_\-\.]{8,})""", text, re.IGNORECASE):
            candidates.append(m.group(1))

        # Pattern 4: raw token string (exclude static asset filenames like app.min.js)
        stripped = text.strip().strip("'\"")
        if (
            len(stripped) >= 8
            and " " not in stripped
            and re.match(r"^[A-Za-z0-9_\-\.]+$", stripped)
            and not stripped.lower().endswith(_STATIC_EXT_SUFFIXES)
        ):
            candidates.append(stripped)

        return list(dict.fromkeys(candidates))


# ---------------------------------------------------------------------------
# Module-level convenience function
# ---------------------------------------------------------------------------

def verify_attack_chains(
    chains: List[AttackChain],
    base_url: str = "",
    timeout: float = 2.5,
    custom_headers: Optional[Dict[str, str]] = None,
    verify_ssl: bool = False,
    proxy: str = "",
    auth_cookie: str = "",
    auth_token: str = "",
    custom_cookies: str = "",
    user_agent: str = "",
) -> List[AttackChain]:
    """
    Top-level entry point to verify correlated attack chains.
    Takes a list of AttackChain instances, validates each step non-destructively,
    and returns the chains with updated confidence and metadata.
    """
    verifier = ChainVerifier(
        base_url=base_url,
        timeout=timeout,
        custom_headers=custom_headers,
        verify_ssl=verify_ssl,
        proxy=proxy,
        auth_cookie=auth_cookie,
        auth_token=auth_token,
        custom_cookies=custom_cookies,
        user_agent=user_agent,
    )
    return verifier.verify_chains(chains)
