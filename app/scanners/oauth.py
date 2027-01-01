"""OAuth 2.0 / OIDC configuration checks.

Passive analysis reads authorization URLs already present in the crawl and,
when present, the provider discovery document. The only active probe is an
authorized, bounded redirect_uri substitution pointing at a reserved
``.invalid`` callback; no credentials are submitted and redirects are never
followed to the probe host.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import aiohttp

from ..localhost_resolver import lab_connector

from ..ledger import aiohttp_trace_configs
from ..models import Finding, ScanResult, Severity
from .base import BaseScanner, read_body_capped

_URL_RE = re.compile(r"https?://[^\s\"'<>\\]+")
_MAX_AUTHORIZE_URLS = 10
_MAX_PROBES = 3
_MAX_FILE_BYTES = 512_000
_PROBE_CALLBACK = "https://webripper-probe.invalid/callback"
_BROAD_SCOPES = frozenset({"admin", "administrator", "full_access", "all", "*"})


def _proof(request: Dict[str, Any], response: Dict[str, Any], delta: str,
           quote: str = "", captured: str = "") -> Dict[str, Any]:
    proof: Dict[str, Any] = {
        "validator": "oauth",
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "request": request,
        "response": response,
        "observed_delta": delta,
    }
    if quote:
        proof["evidence_quote"] = quote
    if captured:
        proof["captured_response"] = {"body": captured[:4000]}
    return proof


def _redact_params(params: Dict[str, str]) -> Dict[str, str]:
    out = {}
    for key, value in params.items():
        if key.lower() in ("client_secret", "code", "access_token", "id_token",
                           "refresh_token", "password"):
            out[key] = "<redacted>"
        elif key.lower() == "client_id" and value:
            out[key] = "sha256:" + hashlib.sha256(value.encode()).hexdigest()[:12]
        else:
            out[key] = value
    return out


def is_authorize_url(url: str) -> bool:
    p = urlparse(url or "")
    if p.scheme not in ("http", "https") or not p.netloc:
        return False
    params = dict(parse_qsl(p.query))
    path = p.path.lower()
    return bool(
        ("response_type" in params and "client_id" in params)
        or any(k in path for k in ("/oauth/authorize", "/oauth2/authorize",
                                   "/authorize", "/auth/realms"))
        and "client_id" in params
    )


class OAuthScanner(BaseScanner):
    """OAuth/OIDC authorize-flow and discovery-document auditor."""

    @property
    def name(self) -> str:
        return "oauth"

    @property
    def description(self) -> str:
        return "Checks OAuth/OIDC state, PKCE, implicit flow, redirect_uri validation, and discovery-document posture"

    def scan(self) -> ScanResult:
        start = time.time()
        urls = self._collect_authorize_urls()
        self._log(f"Inspecting {len(urls)} authorization URL(s)")
        for url in urls:
            self._inspect_authorize_url(url)
        try:
            self._run_coro_sync(self._async_checks(urls))
        except Exception as exc:
            self._log(f"OAuth async checks error: {exc}")
        return self._build_result(
            start, target=self._settings.url, authorize_urls=len(urls),
            authorized=bool(getattr(self._settings, "authorized", False)),
        )

    # -- collection -------------------------------------------------------
    def _collect_authorize_urls(self) -> List[str]:
        found: List[str] = []
        seen = set()

        def add(text: Any) -> None:
            if not isinstance(text, str):
                return
            for candidate in _URL_RE.findall(text.replace("&amp;", "&")):
                candidate = candidate.rstrip(").,;")
                if is_authorize_url(candidate) and candidate not in seen:
                    seen.add(candidate)
                    found.append(candidate)
                    if len(found) >= _MAX_AUTHORIZE_URLS:
                        return

        add(self._settings.url)
        for page in getattr(self._report, "pages", None) or []:
            add(page)
        for req in getattr(self._report, "captured_requests", None) or []:
            if isinstance(req, dict):
                add(str(req.get("url") or ""))
                add(str(req.get("body") or ""))
                add(str(req.get("post_data") or ""))
                add(str(req.get("response_body") or ""))
                add(str(req.get("response_preview") or ""))
        for f in getattr(self._report, "files", None) or []:
            add(getattr(f, "url", "") or "")
            path = getattr(f, "local_path", "") or ""
            if path and os.path.isfile(path):
                try:
                    with open(path, "rb") as fh:
                        add(fh.read(_MAX_FILE_BYTES).decode("utf-8", "ignore"))
                except OSError:
                    pass
            if len(found) >= _MAX_AUTHORIZE_URLS:
                break
        return found[:_MAX_AUTHORIZE_URLS]

    # -- passive authorize-URL analysis -----------------------------------
    def _inspect_authorize_url(self, url: str) -> None:
        p = urlparse(url)
        params = dict(parse_qsl(p.query))
        redacted = _redact_params(params)
        captured = json.dumps({"authorize_endpoint": f"{p.scheme}://{p.netloc}{p.path}",
                               "params": redacted}, sort_keys=True)
        response_type = (params.get("response_type") or "").lower()
        redirect_uri = params.get("redirect_uri") or ""

        def finding(sev, title, desc, confidence, quote, extra=None):
            meta: Dict[str, Any] = {"params": redacted}
            meta.update(extra or {})
            meta["proof"] = _proof(
                {"method": "GET", "url": f"{p.scheme}://{p.netloc}{p.path}",
                 "params": redacted},
                {"observed_params": sorted(params.keys())}, desc,
                quote=quote, captured=captured,
            )
            meta["proof_attached"] = True
            meta["evidence_quote"] = quote
            self._add_finding(Finding(
                severity=sev, category="oauth", title=title, description=desc,
                evidence=quote, url=url.split("?")[0], confidence=confidence,
                remediation="Require state, PKCE (S256) for public clients, exact redirect_uri matching, and authorization-code flow.",
                metadata=meta,
            ))

        if "code" in response_type.split() and not params.get("state"):
            finding(Severity.MEDIUM, "OAuth Authorization Request Missing state",
                    "Authorization-code request carries no state parameter, leaving the flow open to login CSRF.",
                    "LIKELY", '"response_type"')
        if "code" in response_type.split() and not params.get("code_challenge"):
            finding(Severity.MEDIUM, "OAuth PKCE Absent On Authorization Request",
                    "Authorization-code request has no code_challenge. If this is a public client "
                    "(browser/mobile, no client secret), intercepted codes can be redeemed by an attacker.",
                    "LIKELY", '"response_type"')
        elif params.get("code_challenge_method", "").lower() == "plain":
            finding(Severity.LOW, "OAuth PKCE Uses plain Method",
                    "code_challenge_method=plain exposes the verifier equivalent in the request; S256 should be required.",
                    "LIKELY", '"code_challenge_method": "plain"')
        if any(t in response_type.split() for t in ("token", "id_token")):
            finding(Severity.MEDIUM, "OAuth Implicit Flow In Use",
                    f"response_type={response_type} returns tokens via the browser fragment; authorization code + PKCE is the modern replacement.",
                    "LIKELY", '"response_type"')
        if "id_token" in response_type.split() and not params.get("nonce"):
            finding(Severity.MEDIUM, "OAuth/OIDC id_token Request Missing nonce",
                    "Authorization request requests an id_token without a nonce parameter, exposing the flow to ID token replay.",
                    "LIKELY", '"response_type"', {"cwe": "CWE-345"})
        if params.get("response_mode", "").lower() == "query" and any(
            t in response_type.split() for t in ("token", "id_token")
        ):
            finding(Severity.HIGH, "OAuth Uses response_mode=query With Token Response Type",
                    "Delivering access or ID tokens in query parameters leaks credentials via logs, Referer headers, and browser history.",
                    "LIKELY", '"response_mode": "query"', {"cwe": "CWE-598"})
        state_val = (params.get("state") or "").strip()
        if state_val and (
            len(state_val) < 8
            or state_val.lower() in ("state", "csrf", "test", "abc", "xyz", "1234", "123456", "0000")
        ):
            finding(Severity.LOW, "OAuth Authorization Request Uses Weak/Short state",
                    f"state parameter is only {len(state_val)} character(s) or a trivial literal, weakening CSRF protection.",
                    "LIKELY", '"state"', {"cwe": "CWE-352"})
        if redirect_uri:
            rp = urlparse(redirect_uri)
            if rp.scheme == "http" and rp.hostname not in ("localhost", "127.0.0.1", "::1"):
                finding(Severity.MEDIUM, "OAuth redirect_uri Uses Plain HTTP",
                        "Authorization codes would be delivered over unencrypted HTTP to a non-localhost callback.",
                        "LIKELY", '"redirect_uri"')
            if "*" in redirect_uri:
                finding(Severity.HIGH, "OAuth redirect_uri Contains Wildcard",
                        "Registered/used redirect_uri contains a wildcard, weakening exact-match validation.",
                        "LIKELY", '"redirect_uri"')
        scopes = set(re.split(r"[\s+]+", params.get("scope") or ""))
        broad = sorted(scopes & _BROAD_SCOPES)
        if broad:
            finding(Severity.LOW, "OAuth Broad Scope Requested",
                    "Authorization request asks for broad scope(s): " + ", ".join(broad),
                    "POSSIBLE", '"scope"')
        if "offline_access" in scopes:
            finding(Severity.LOW, "OAuth offline_access Scope Requested",
                    "offline_access yields refresh tokens; confirm long-lived access is intended for this client.",
                    "POSSIBLE", '"scope"')

    # -- async: discovery doc + redirect probe ----------------------------
    def _in_scope(self, url: str) -> bool:
        p = urlparse(url)
        target = urlparse(self._settings.url or "")
        if p.scheme not in ("http", "https") or not p.netloc:
            return False
        if getattr(self._settings, "include_external", False):
            return True
        return p.netloc.lower() == target.netloc.lower()

    async def _async_checks(self, authorize_urls: List[str]) -> None:
        delay = float(getattr(self._settings, "delay", 0) or 0)
        timeout = aiohttp.ClientTimeout(total=min(self._settings.timeout, 15))
        async with aiohttp.ClientSession(trust_env=True, 
            trace_configs=aiohttp_trace_configs(), timeout=timeout,
            connector=lab_connector(),
            cookie_jar=aiohttp.DummyCookieJar(),
            headers=self._build_headers(),
        ) as session:
            await self._check_discovery(session, delay)
            if authorize_urls and getattr(self._settings, "authorized", False):
                for url in authorize_urls[:_MAX_PROBES]:
                    if self._in_scope(url):
                        await self._probe_redirect_uri(session, url, delay)
            elif authorize_urls:
                self._log("redirect_uri probe skipped: authorized flag not set")

    async def _check_discovery(self, session, delay: float) -> None:
        target = urlparse(self._settings.url or "")
        if target.scheme not in ("http", "https") or not target.netloc:
            return
        url = f"{target.scheme}://{target.netloc}/.well-known/openid-configuration"
        try:
            if delay:
                await asyncio.sleep(delay)
            async with session.get(url, proxy=self._get_proxy(),
                                   allow_redirects=False) as resp:
                if resp.status != 200:
                    return
                body = (await read_body_capped(resp, 20000)).decode("utf-8", errors="replace")
                doc = json.loads(body)
        except Exception:
            return
        if not isinstance(doc, dict) or "issuer" not in doc:
            return
        grants = [str(g).lower() for g in doc.get("grant_types_supported") or []]
        responses = [str(r).lower() for r in doc.get("response_types_supported") or []]
        pkce = [str(m).lower() for m in doc.get("code_challenge_methods_supported") or []]

        def finding(sev, title, desc, quote):
            self._add_finding(Finding(
                severity=sev, category="oauth", title=title, description=desc,
                evidence=quote, url=url, confidence="LIKELY",
                remediation="Disable implicit/password grants and require PKCE S256 in provider configuration.",
                metadata={
                    "proof": _proof({"method": "GET", "url": url},
                                    {"status": 200, "body": body[:2000]}, desc,
                                    quote=quote, captured=body),
                    "proof_attached": True, "evidence_quote": quote,
                    "issuer": doc.get("issuer"),
                },
            ))

        if "password" in grants:
            finding(Severity.MEDIUM, "OIDC Provider Allows Password Grant",
                    "Discovery document advertises the resource-owner password grant, which trains users to hand credentials to clients.",
                    '"password"' if '"password"' in body else "password")
        if any("token" in r.split() or "id_token" in r.split() for r in responses):
            finding(Severity.LOW, "OIDC Provider Advertises Implicit Response Types",
                    "Discovery document advertises implicit response types alongside code flow.",
                    "response_types_supported")
        if not pkce:
            finding(Severity.MEDIUM, "OIDC Provider Does Not Advertise PKCE",
                    "code_challenge_methods_supported is absent, so clients cannot rely on PKCE enforcement.",
                    "issuer")
        elif pkce == ["plain"]:
            finding(Severity.LOW, "OIDC Provider Only Advertises PKCE plain",
                    "Only the plain PKCE method is advertised; S256 should be supported and required.",
                    '"plain"' if '"plain"' in body else "plain")
        for ep_key in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
            ep_val = doc.get(ep_key)
            if isinstance(ep_val, str) and ep_val.lower().startswith("http://"):
                ep_host = (urlparse(ep_val).hostname or "").lower()
                if ep_host and ep_host not in ("localhost", "127.0.0.1", "::1"):
                    finding(
                        Severity.MEDIUM,
                        "OIDC Discovery Document Uses Plain HTTP Endpoints",
                        f"Discovery field '{ep_key}' advertises an unencrypted http:// URL ({ep_val}), exposing OAuth tokens and keys to interception.",
                        ep_val if ep_val in body else ep_key,
                    )
                    break

    async def _probe_redirect_uri(self, session, authorize_url: str, delay: float) -> None:
        p = urlparse(authorize_url)
        params = dict(parse_qsl(p.query))
        orig_redirect = params.get("redirect_uri") or ""
        if not orig_redirect:
            return

        async def fetch(url: str) -> Tuple[int, str, str]:
            try:
                if delay:
                    await asyncio.sleep(delay)
                async with session.get(url, proxy=self._get_proxy(),
                                       allow_redirects=False) as resp:
                    raw = await read_body_capped(resp, 4000)
                    return resp.status, resp.headers.get("Location", ""), raw.decode("utf-8", errors="replace")
            except Exception:
                return 0, "", ""

        def _is_probe_host(host: Optional[str]) -> bool:
            h = (host or "").lower()
            return h == "webripper-probe.invalid" or h.endswith(".webripper-probe.invalid")

        candidates: List[Tuple[str, str]] = [("direct", _PROBE_CALLBACK)]
        try:
            orig_host = (urlparse(orig_redirect).hostname or "").lower()
        except ValueError:
            orig_host = ""
        if orig_host and orig_host not in ("webripper-probe.invalid",):
            candidates.append(("suffix_confusion", f"https://{orig_host}.webripper-probe.invalid/callback"))
            candidates.append(("userinfo_confusion", f"https://{orig_host}@webripper-probe.invalid/callback"))

        base_status, base_location, _ = await fetch(authorize_url)
        try:
            base_loc_host = urlparse(base_location).hostname
        except ValueError:
            base_loc_host = None

        embedded_hit: Optional[Tuple[str, Dict[str, str], int, str]] = None
        for variant, callback_url in candidates:
            probe_params = dict(params)
            probe_params["redirect_uri"] = callback_url
            probe_url = urlunparse(p._replace(query=urlencode(probe_params)))
            status, location, body = await fetch(probe_url)
            try:
                loc_host = urlparse(location).hostname
            except ValueError:
                loc_host = None
            accepted = status in (301, 302, 303, 307, 308) and _is_probe_host(loc_host)
            if accepted and not _is_probe_host(base_loc_host):
                quote = location[:200]
                self._add_finding(Finding(
                    severity=Severity.HIGH, category="oauth",
                    title="OAuth redirect_uri Not Validated",
                    description=(
                        "Substituting an attacker-controlled redirect_uri on a reserved "
                        f".invalid host (variant: {variant}) produced a redirect to that host, "
                        "so authorization codes/tokens can be delivered to an attacker callback."
                    ),
                    evidence=quote, url=authorize_url.split("?")[0],
                    confidence="VERIFIED",
                    remediation="Validate redirect_uri by exact string match against pre-registered URIs; reject unknown hosts/paths.",
                    metadata={
                        "probe_variant": variant,
                        "proof": _proof(
                            {"method": "GET", "url": probe_url.split("?")[0],
                             "params": _redact_params(probe_params)},
                            {"status": status, "headers": {"Location": location},
                             "body": body[:1000]},
                            f"variant={variant} baseline_status={base_status} probe_redirect_host={loc_host}",
                            quote=quote, captured=f"Location: {location}\n{body}",
                        ),
                        "proof_attached": True, "evidence_quote": quote,
                        "negative_control": {"baseline_status": base_status,
                                             "baseline_location_host": base_loc_host},
                    },
                ))
                return
            if embedded_hit is None and callback_url in body and status == 200:
                embedded_hit = (callback_url, probe_params, status, body)

        if embedded_hit is not None:
            callback_url, probe_params, status, body = embedded_hit
            self._add_finding(Finding(
                severity=Severity.MEDIUM, category="oauth",
                title="OAuth redirect_uri Reflected Without Validation Signal",
                description=(
                    "Authorize page embedded the substituted .invalid redirect_uri; "
                    "manual confirmation is needed to see whether codes are delivered there after login."
                ),
                evidence=callback_url, url=authorize_url.split("?")[0],
                confidence="POSSIBLE",
                remediation="Validate redirect_uri by exact string match against pre-registered URIs.",
                metadata={
                    "proof": _proof(
                        {"method": "GET", "url": authorize_url.split("?")[0],
                         "params": _redact_params(probe_params)},
                        {"status": status, "body": body[:2000]},
                        "probe callback embedded in authorize page",
                        quote=callback_url, captured=body,
                    ),
                    "proof_attached": True, "evidence_quote": callback_url,
                },
            ))
