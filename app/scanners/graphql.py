"""
GraphQL service endpoint detection, schema introspection, query depth limiting,
query batching, and object-level authorization auditor for WebRipper Recon.
"""

from __future__ import annotations

import asyncio
import base64
import http.server
import json
import re
import secrets
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

import aiohttp

from ..localhost_resolver import lab_connector
from ..ledger import aiohttp_trace_configs

from .base import BaseScanner
from ..models import Finding, ScanResult, Severity


DEFAULT_GRAPHQL_PATHS = [
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/api/v1/graphql",
    "/v2/graphql",
    "/_graphql",
    "/gql",
    "/query",
]

SUGGESTION_PATTERN = re.compile(
    r'(?:did\s+you\s+mean|perhaps\s+you\s+meant|suggestions?\s*:)\s*([^\?\n\r]+)(?:\?|$)',
    re.IGNORECASE,
)

_SUGGESTION_DISABLED_PATTERN = re.compile(
    r'(?:suggestions?\s+(?:are\s+)?disabled|suggestions?\s+not\s+enabled|hidefieldsuggestions)',
    re.IGNORECASE,
)

_SUGGESTION_STOPWORDS = frozenset({
    "are", "is", "was", "were", "disabled", "enabled", "on", "this", "that",
    "server", "the", "a", "an", "or", "and", "for", "of", "to", "in", "field",
    "fields", "type", "query", "mutation", "not", "available", "none",
})

DEPTH_ERROR_PATTERN = re.compile(
    r'(?:exceeds?\s+(?:maximum\s+)?query\s+depth|depth\s+limit|too\s+deep|max(?:imum)?\s+depth)',
    re.IGNORECASE,
)

AUTH_ERROR_PATTERN = re.compile(
    r'(?:unauthorized|not\s+authenticated|authentication\s+required|access\s+denied|forbidden|jwt)',
    re.IGNORECASE,
)

STACK_TRACE_PATTERN = re.compile(
    r'(?:traceback \(most recent call last\)|stack ?trace|'
    r'File "[^"]+", line \d+|at [\w.$]+\([^)]*:\d+:\d+\)|'
    r'"stacktrace"\s*:|exception in thread)',
    re.IGNORECASE,
)

DB_ERROR_PATTERN = re.compile(
    r'(?:sqlite3?\.|operationalerror|syntax error (?:at|near)|unrecognized token|'
    r'sqlstate|ora-\d{5}|mysql|postgresql|psycopg|odbc|'
    r'unterminated quoted string|quoted string not properly terminated)',
    re.IGNORECASE,
)

PRIVATE_FIELD_KEYS = {
    "email", "role", "username", "token", "secret", "balance",
    "ssn", "password", "phone", "credit_card", "address",
    "passwordhash", "apikey", "accesstoken", "refreshtoken",
    "creditcard", "cardnumber", "bankaccount", "iban",
    "routingnumber", "privatekey", "secretkey", "totpsecret",
    "mfasecret", "taxid", "dob", "birthdate", "nationalid",
    "sessiontoken", "resettoken", "verificationtoken",
    "internalnotes", "salt", "cvv",
}

_SENSITIVE_SCHEMA_FIELD_KEYS = frozenset({
    "password", "passwordhash", "passwd", "salt", "secret", "secretkey",
    "privatekey", "apikey", "accesstoken", "refreshtoken", "sessiontoken",
    "resettoken", "verificationtoken", "totpsecret", "mfasecret",
    "ssn", "socialsecurity", "taxid", "nationalid", "creditcard",
    "cardnumber", "cvv", "cvc", "iban", "bankaccount", "routingnumber",
    "internalnotes",
})


def _norm_field_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _is_auth_header(name: str) -> bool:
    hl = (name or "").strip().lower()
    if hl in ("authorization", "cookie", "proxy-authorization", "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token"):
        return True
    return any(kw in hl for kw in ("auth", "token", "secret", "session", "cookie", "apikey", "api-key"))


def _build_proof(
    request_info: Dict[str, Any],
    response_info: Dict[str, Any],
    observed_delta: Any,
    validator: str = "graphql",
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Package machine-checkable proof dictionary."""
    proof: Dict[str, Any] = {
        "validator": validator,
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "request": request_info,
        "response": response_info,
        "observed_delta": observed_delta if isinstance(observed_delta, (str, dict, list)) else str(observed_delta),
    }
    if extra:
        proof["extra"] = extra
        if extra.get("negative_control") is not None:
            proof["negative_control"] = extra["negative_control"]
    return proof


class GraphQLScanner(BaseScanner):
    """
    GraphQL Service & Security Auditor.

    Audits:
      1. Schema introspection query (__schema)
      2. Field suggestion heuristics when introspection is disabled
      3. Query depth limiting controls
      4. Query batching verification (JSON array batching)
      5. Object-level authorization validation (BOLA / IDOR)
    """

    @property
    def name(self) -> str:
        return "graphql"

    @property
    def description(self) -> str:
        return (
            "Audits GraphQL service endpoints: schema introspection, field suggestions, "
            "query depth limits, batching controls, and object-level authorization."
        )

    def scan(self) -> ScanResult:
        start_time = time.time()
        authorized = bool(getattr(self._settings, "authorized", False))
        if not authorized:
            self._log("GraphQL audit running without explicit authorized=True flag.")
        self._log(f"Starting GraphQL audit on {self._settings.url}")

        try:
            self._run_coro_sync(self._run_audit())
        except Exception as exc:
            self._log(f"GraphQL scanner error: {exc}")

        return self._build_result(start_time, target=self._settings.url, authorized=authorized)

    # -----------------------------------------------------------------------
    # Main Async Orchestration
    # -----------------------------------------------------------------------

    async def _pace(self) -> None:
        delay = float(getattr(self._settings, "delay", 0.0) or 0.0)
        if delay > 0:
            await asyncio.sleep(delay)

    async def _run_audit(self) -> None:
        timeout = aiohttp.ClientTimeout(total=min(self._settings.timeout, 15))
        connector = lab_connector()
        base_headers = self._build_headers()
        proxy = self._get_proxy()

        candidate_urls = self._collect_candidate_urls()
        if not candidate_urls:
            self._log("No valid HTTP/HTTPS candidate GraphQL URLs to probe")
            return
        self._log(f"Probing {len(candidate_urls)} candidate GraphQL endpoints")

        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=base_headers,
        ) as session:
            detected_endpoints: List[str] = []

            # Phase 1: Endpoint detection
            probe_tasks = [self._probe_graphql_endpoint(session, url, proxy) for url in candidate_urls]
            probe_results = await asyncio.gather(*probe_tasks, return_exceptions=True)

            for url, res in zip(candidate_urls, probe_results):
                if isinstance(res, tuple) and res[0]:
                    is_gql, proof_data = res
                    detected_endpoints.append(url)
                    self._log(f"Confirmed GraphQL service endpoint: {url}")
                    finding = Finding(
                        severity=Severity.INFO,
                        category="graphql",
                        title=f"GraphQL Service Endpoint Discovered: {urlparse(url).path or '/'}",
                        description=f"A functional GraphQL service endpoint was detected at {url}.",
                        url=url,
                        confidence="VERIFIED",
                        remediation="Ensure proper access controls, introspection hardening, and rate limiting are configured.",
                        metadata={
                            "proof": _build_proof(
                                request_info=proof_data.get("request", {}),
                                response_info=proof_data.get("response", {}),
                                observed_delta=proof_data.get("observed_delta", "GraphQL __typename probe acknowledged"),
                            ),
                            "proof_attached": True,
                        },
                    )
                    self._add_finding(finding)

            if not detected_endpoints:
                self._log("No GraphQL endpoints detected")
                return

            # Phase 2: Run Audits 1 through 5 on each confirmed endpoint
            for endpoint in detected_endpoints:
                self._log(f"Auditing GraphQL endpoint: {endpoint}")
                await self._audit_endpoint(session, endpoint, proxy)

    def _collect_candidate_urls(self) -> List[str]:
        """Aggregate candidate GraphQL URLs from settings, captured requests, and default paths."""
        candidates: List[str] = []
        seen: Set[str] = set()

        def _add(u: str) -> None:
            clean = (u or "").split("?")[0].strip().rstrip("/")
            if not clean:
                return
            p = urlparse(clean)
            if p.scheme not in ("http", "https") or not p.netloc:
                return
            # Base-path containment: root guesses (/graphql) leave
            # a declared mount; prefix guesses already added pass.
            from ..scope_path import path_in_scope, scope_prefixes
            prefixes = scope_prefixes(self._settings)
            if prefixes and p.netloc.lower() == urlparse(
                    self._settings.url or "").netloc.lower():
                if not path_in_scope(p.path or "/", prefixes):
                    return
            if clean not in seen:
                seen.add(clean)
                candidates.append(clean)

        raw_url = (self._settings.url or "").strip()
        parsed = urlparse(raw_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return candidates

        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        target_path = parsed.path.rstrip("/")

        # If user explicitly pointed to a specific GraphQL endpoint URL
        # e.g. http://example.com/hardened/graphql, http://example.com/graphql, etc.
        if any(target_path.endswith(p) for p in ("/graphql", "/gql", "/query")):
            _add(f"{base_origin}{target_path}")
            return candidates

        # Otherwise, the user provided a base app URL (e.g. http://example.com or http://example.com/app)
        prefix = target_path if target_path and target_path != "/" else ""

        if prefix:
            for path in DEFAULT_GRAPHQL_PATHS:
                _add(f"{base_origin}{prefix}{path}")

        for path in DEFAULT_GRAPHQL_PATHS:
            _add(f"{base_origin}{path}")

        # Inspect captured requests from crawler
        for req in getattr(self._report, "captured_requests", None) or []:
            if isinstance(req, dict):
                u = req.get("url", "")
            elif hasattr(req, "url"):
                u = getattr(req, "url", "")
            else:
                continue
            if any(p in u.lower() for p in ("/graphql", "/gql", "/query")):
                _add(u)

        # Inspect downloaded files for GraphQL references
        for f in getattr(self._report, "files", None) or []:
            u = getattr(f, "url", "")
            if any(p in u.lower() for p in ("/graphql", "/gql", "/query")):
                _add(u)

        return candidates

    # -----------------------------------------------------------------------
    # Probe Endpoint
    # -----------------------------------------------------------------------

    async def _probe_graphql_endpoint(
        self, session: aiohttp.ClientSession, url: str, proxy: Optional[str]
    ) -> Tuple[bool, Dict[str, Any]]:
        """Probe URL with a __typename query to confirm GraphQL functionality."""
        probe_query = {"query": "{ __typename }"}
        req_headers = {"Content-Type": "application/json"}

        try:
            await self._pace()
            async with session.post(url, json=probe_query, headers=req_headers, proxy=proxy) as resp:
                text = await resp.text()
                try:
                    data = json.loads(text)
                except Exception:
                    data = None

                is_gql = False
                observed_delta = ""
                if isinstance(data, dict):
                    data_obj = data.get("data")
                    if isinstance(data_obj, dict) and "__typename" in data_obj:
                        is_gql = True
                        observed_delta = f"Received GraphQL data envelope with __typename='{data_obj['__typename']}'"
                    elif isinstance(data.get("errors"), list) and data["errors"]:
                        # Require GraphQL-specific error shape or message (not generic REST JSON errors)
                        for err in data["errors"]:
                            if isinstance(err, dict):
                                msg = str(err.get("message", "")).lower()
                                if (
                                    "locations" in err
                                    or "path" in err
                                    or "extensions" in err
                                    or any(k in msg for k in ("graphql", "syntax error", "cannot query field", "__typename", "validation"))
                                ):
                                    is_gql = True
                                    observed_delta = f"Received GraphQL errors envelope with {len(data['errors'])} error items"
                                    break

                ct = resp.headers.get("Content-Type", "").lower()
                if not is_gql and ct.startswith(("application/graphql", "application/graphql-response+json")):
                    is_gql = True
                    observed_delta = f"GraphQL Content-Type header observed ({ct})"

                if is_gql:
                    return True, {
                        "request": {"method": "POST", "url": url, "body": probe_query},
                        "response": {"status": resp.status, "body": text[:500]},
                        "observed_delta": observed_delta,
                    }
        except Exception:
            pass

        return False, {}

    # -----------------------------------------------------------------------
    # Endpoint Auditing (Audits 1 - 5)
    # -----------------------------------------------------------------------

    async def _audit_endpoint(
        self, session: aiohttp.ClientSession, endpoint: str, proxy: Optional[str]
    ) -> None:
        """Run Audits 1 to 5 against a confirmed GraphQL endpoint."""
        # Audit 1: Introspection Query
        introspection_enabled, types_info = await self._audit_introspection(session, endpoint, proxy)

        discovered_fields: Set[str] = set()
        if types_info.get("fields"):
            discovered_fields.update(types_info["fields"])

        # Audit 2: Field suggestion heuristics (especially relevant when introspection is disabled)
        suggested_fields = await self._audit_field_suggestions(session, endpoint, proxy, introspection_enabled)
        discovered_fields.update(suggested_fields)

        # Audit 3: Query depth limiting
        await self._audit_depth_limit(session, endpoint, proxy, introspection_enabled, discovered_fields)

        # Audit 4: Query batching verification
        await self._audit_batching(session, endpoint, proxy)

        # Audit 4b: Alias amplification (bounded) with single-alias control
        await self._audit_alias_amplification(session, endpoint, proxy)

        # Audit 4c: HTTP GET query acceptance (CSRF / caching / log exposure surface)
        await self._audit_get_method_support(session, endpoint, proxy)

        # Audit 4d/4e: field duplication + directive repetition (cost abuse)
        await self._audit_field_duplication(session, endpoint, proxy)
        await self._audit_directive_repetition(session, endpoint, proxy)

        # Audit 4f/4g: verbose stack traces + GraphiQL IDE exposure
        await self._audit_stack_trace(session, endpoint, proxy)
        await self._audit_graphiql(session, endpoint, proxy)

        # Audit 4h: string-argument injection (introspection-driven, differential)
        await self._audit_argument_injection(session, endpoint, proxy, types_info)

        # Audit 4i: deep argument injection (cmdi/SSRF/stored-XSS/file/JWT/
        # weak creds). Active/state-changing: authorized-gated, disposable
        # canary data with cleanup, VERIFIED only on executed proof.
        if bool(getattr(self._settings, "authorized", False)):
            await self._audit_deep_argument_injection(session, endpoint, proxy, types_info)
        else:
            self._log("GraphQL deep argument-injection audits skipped: authorized=False")

        # Audit 5: Object-level authorization validation
        await self._audit_object_authorization(session, endpoint, proxy, types_info, discovered_fields)

    # -----------------------------------------------------------------------
    # Audit 1: Introspection Query
    # -----------------------------------------------------------------------

    async def _audit_introspection(
        self, session: aiohttp.ClientSession, endpoint: str, proxy: Optional[str]
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        Audit 1: Schema introspection query (__schema).
        If enabled, records finding with schema type list and VERIFIED confidence.
        """
        query_payload = {
            "query": (
                "query IntrospectionQuery { "
                "  __schema { "
                "    queryType { name } "
                "    mutationType { name } "
                "    subscriptionType { name } "
                "    types { name kind description fields { name "
                "args { name type { name kind ofType { name kind ofType { name kind } } } } "
                "type { name kind ofType { name kind ofType { name kind } } } } } "
                "  } "
                "}"
            )
        }
        fallback_payload = {"query": "{ __schema { types { name kind } } }"}
        req_headers = {"Content-Type": "application/json"}

        for payload in (query_payload, fallback_payload):
            try:
                await self._pace()
                async with session.post(endpoint, json=payload, headers=req_headers, proxy=proxy) as resp:
                    text = await resp.text()
                    try:
                        data = json.loads(text)
                    except Exception:
                        continue

                    if not isinstance(data, dict):
                        continue

                    data_obj = data.get("data")
                    schema = data_obj.get("__schema") if isinstance(data_obj, dict) else None
                    if isinstance(schema, dict) and "types" in schema:
                        raw_types = schema.get("types") or []
                        type_names = [t.get("name") for t in raw_types if isinstance(t, dict) and t.get("name")]
                        custom_types = [t for t in type_names if not t.startswith("__")]

                        all_fields: Set[str] = set()
                        query_fields: List[str] = []
                        sensitive_schema_fields: List[str] = []
                        query_type_name = ((schema.get("queryType") or {}).get("name")
                                           if isinstance(schema.get("queryType"), dict) else None) or "Query"
                        mutation_type_name = ((schema.get("mutationType") or {}).get("name")
                                              if isinstance(schema.get("mutationType"), dict) else None)
                        type_scalar_fields: Dict[str, List[str]] = {}
                        query_field_details: List[Dict[str, Any]] = []
                        mutation_field_details: List[Dict[str, Any]] = []
                        type_fields: Dict[str, List[Dict[str, Any]]] = {}

                        def _unwrap(tref):
                            seen = 0
                            while isinstance(tref, dict) and not tref.get("name") and seen < 6:
                                tref = tref.get("ofType")
                                seen += 1
                            return tref if isinstance(tref, dict) else {}

                        def _detail(f):
                            ftype = _unwrap(f.get("type"))
                            args = []
                            for a in f.get("args") or []:
                                if isinstance(a, dict) and a.get("name"):
                                    at = _unwrap(a.get("type"))
                                    args.append({"name": a["name"],
                                                 "type": at.get("name"),
                                                 "kind": at.get("kind"),
                                                 "required": (a.get("type") or {}).get("kind") == "NON_NULL"})
                            return {"name": f["name"], "args": args,
                                    "return_type": ftype.get("name"),
                                    "return_kind": ftype.get("kind"),
                                    "is_list": (f.get("type") or {}).get("kind") == "LIST"}

                        for t in raw_types:
                            if isinstance(t, dict):
                                t_name = t.get("name") or ""
                                fields = t.get("fields") or []
                                scalars = []
                                details = []
                                for f in fields:
                                    if isinstance(f, dict) and f.get("name"):
                                        fname = f["name"]
                                        all_fields.add(fname)
                                        ftype = _unwrap(f.get("type"))
                                        if ftype.get("kind") in ("SCALAR", "ENUM") or (
                                            ftype.get("name") in ("String", "ID", "Int", "Float", "Boolean")):
                                            scalars.append(fname)
                                        details.append(_detail(f))
                                        if t_name == query_type_name:
                                            query_fields.append(fname)
                                            query_field_details.append(_detail(f))
                                        if mutation_type_name and t_name == mutation_type_name:
                                            mutation_field_details.append(_detail(f))
                                if t_name and details:
                                    type_fields[t_name] = details
                                if t_name and scalars:
                                    type_scalar_fields[t_name] = scalars
                                for f in fields:
                                    if isinstance(f, dict) and f.get("name"):
                                        fname = f["name"]
                                        if (
                                            not t_name.startswith("__")
                                            and _norm_field_key(fname) in _SENSITIVE_SCHEMA_FIELD_KEYS
                                        ):
                                            sensitive_schema_fields.append(f"{t_name}.{fname}")

                        finding = Finding(
                            severity=Severity.MEDIUM,
                            category="graphql",
                            title="GraphQL Schema Introspection Enabled",
                            description=(
                                f"Schema introspection is enabled on {endpoint}. Attackers can extract "
                                "the complete application data model, operations, queries, and mutations."
                            ),
                            url=endpoint,
                            confidence="VERIFIED",
                            remediation="Disable schema introspection in production environments (e.g., introspection: false).",
                            metadata={
                                "types_count": len(type_names),
                                "custom_types_count": len(custom_types),
                                "types": type_names,
                                "custom_types": custom_types,
                                "query_fields": query_fields,
                                "proof": _build_proof(
                                    request_info={"method": "POST", "url": endpoint, "body": payload},
                                    response_info={
                                        "status": resp.status,
                                        "types_count": len(type_names),
                                        "sample_types": custom_types[:10],
                                    },
                                    observed_delta=(
                                        f"Introspection query succeeded returning {len(type_names)} types "
                                        f"({len(custom_types)} custom types: {', '.join(custom_types[:5]) or 'none'})"
                                    ),
                                ),
                                "proof_attached": True,
                            },
                        )
                        self._add_finding(finding)
                        if sensitive_schema_fields:
                            uniq_sens = sorted(set(sensitive_schema_fields))
                            self._add_finding(Finding(
                                severity=Severity.MEDIUM,
                                category="graphql",
                                title="GraphQL Schema Exposes Sensitive Fields",
                                description=(
                                    f"Schema introspection on {endpoint} exposes {len(uniq_sens)} "
                                    "sensitive credential, secret, or regulated PII field(s) in the API "
                                    "object model (BOPLA / excessive data exposure risk)."
                                ),
                                url=endpoint,
                                confidence="VERIFIED",
                                remediation=(
                                    "Exclude credentials, secret tokens, and internal fields from GraphQL "
                                    "output types and enforce field-level authorization."
                                ),
                                metadata={
                                    "cwe": "CWE-213",
                                    "owasp": "API3:2023 - Broken Object Property Level Authorization",
                                    "sensitive_fields": uniq_sens,
                                    "proof": _build_proof(
                                        request_info={"method": "POST", "url": endpoint, "body": payload},
                                        response_info={"status": resp.status, "sensitive_fields": uniq_sens[:20]},
                                        observed_delta=(
                                            f"Introspection schema exposed sensitive fields: {', '.join(uniq_sens[:10])}"
                                        ),
                                    ),
                                    "proof_attached": True,
                                },
                            ))
                        return True, {
                            "types": type_names,
                            "custom_types": custom_types,
                            "fields": list(all_fields),
                            "query_fields": query_fields,
                            "query_field_details": query_field_details,
                            "mutation_field_details": mutation_field_details,
                            "type_scalar_fields": type_scalar_fields,
                            "type_fields": type_fields,
                        }
            except Exception as exc:
                self._log(f"Introspection probe error: {exc}")

        return False, {}

    # -----------------------------------------------------------------------
    # Audit 2: Field Suggestion Heuristics
    # -----------------------------------------------------------------------

    async def _audit_field_suggestions(
        self,
        session: aiohttp.ClientSession,
        endpoint: str,
        proxy: Optional[str],
        introspection_enabled: bool,
    ) -> Set[str]:
        """
        Audit 2: Field suggestion heuristics.
        Analyzes query error suggestions (e.g., 'Did you mean ...?') to map available entity types.
        """
        probes = ["usr", "acc", "prof", "auth", "mem", "ord", "pay", "adm", "__schem"]
        req_headers = {"Content-Type": "application/json"}
        suggested_fields: Set[str] = set()
        triggering_probe: Optional[str] = None
        sample_error_message: str = ""
        sample_response_status: int = 200

        for probe in probes:
            query_payload = {"query": f"{{ {probe} }}"}
            try:
                await self._pace()
                async with session.post(endpoint, json=query_payload, headers=req_headers, proxy=proxy) as resp:
                    text = await resp.text()
                    try:
                        data = json.loads(text)
                    except Exception:
                        continue

                    if not isinstance(data, dict):
                        continue

                    errors = data.get("errors") or []
                    if not isinstance(errors, list):
                        continue

                    for err in errors:
                        msg = err.get("message", "") if isinstance(err, dict) else str(err)
                        if _SUGGESTION_DISABLED_PATTERN.search(msg):
                            continue
                        match = SUGGESTION_PATTERN.search(msg)
                        if match:
                            matched_prefix = match.group(0).lower()
                            suggestion_text = match.group(1)
                            # Extract quoted tokens first
                            tokens = re.findall(r'["\']([a-zA-Z0-9_]+)["\']', suggestion_text)
                            if not tokens and not matched_prefix.startswith("suggestion"):
                                raw_parts = re.split(r'[,;\s]+|\bor\b|\band\b', suggestion_text)
                                tokens = []
                                for w in raw_parts:
                                    cleaned = w.strip(".,;:!?\"'()[] ")
                                    if (
                                        cleaned
                                        and cleaned.isidentifier()
                                        and cleaned.lower() not in _SUGGESTION_STOPWORDS
                                    ):
                                        tokens.append(cleaned)
                            if tokens:
                                for t in tokens:
                                    suggested_fields.add(t)
                                if not triggering_probe:
                                    triggering_probe = probe
                                    sample_error_message = msg
                                    sample_response_status = resp.status
            except Exception as exc:
                self._log(f"Field suggestion probe '{probe}' error: {exc}")

        if suggested_fields:
            sorted_suggestions = sorted(list(suggested_fields))
            finding = Finding(
                severity=Severity.LOW,
                category="graphql",
                title="GraphQL Field Suggestions Enabled",
                description=(
                    f"Field suggestions are active on {endpoint}. Error responses include suggestions "
                    "for unrecognized fields (e.g. 'Did you mean ...?'), exposing schema entity types."
                ),
                url=endpoint,
                confidence="VERIFIED",
                remediation="Disable field suggestions in production (e.g., hideFieldSuggestions or custom error masking).",
                metadata={
                    "probed_fields": probes,
                    "suggested_fields": sorted_suggestions,
                    "proof": _build_proof(
                        request_info={"method": "POST", "url": endpoint, "body": {"query": f"{{ {triggering_probe} }}"}},
                        response_info={"status": sample_response_status, "error_message": sample_error_message},
                        observed_delta=f"Server returned field suggestions exposing valid fields: {sorted_suggestions}",
                    ),
                    "proof_attached": True,
                },
            )
            self._add_finding(finding)

        return suggested_fields

    # -----------------------------------------------------------------------
    # Audit 3: Query Depth Limiting
    # -----------------------------------------------------------------------

    async def _audit_depth_limit(
        self,
        session: aiohttp.ClientSession,
        endpoint: str,
        proxy: Optional[str],
        introspection_enabled: bool,
        discovered_fields: Set[str],
    ) -> None:
        """
        Audit 3: Query depth limiting.
        Tests queries with nested depth to verify whether depth limits are enforced.
        """
        depth_target = 12
        req_headers = {"Content-Type": "application/json"}

        queries_to_test: List[Tuple[str, int]] = []

        if introspection_enabled:
            chain = "type { " + ("ofType { " * (depth_target - 3)) + "name" + (" }" * (depth_target - 3)) + " }"
            q_intro = f"query DeepAuditIntro {{ __schema {{ types {{ fields {{ {chain} }} }} }} }}"
            queries_to_test.append((q_intro, depth_target))

        entity_root = "user"
        entity_child = "friends"
        if "user" not in discovered_fields and "profile" in discovered_fields:
            entity_root = "profile"
            entity_child = "profile"
        elif "viewer" in discovered_fields:
            entity_root = "viewer"
            entity_child = "viewer"

        chain_entity = f"{entity_root} {{ " + (f"{entity_child} {{ " * (depth_target - 2)) + "id" + (" }" * (depth_target - 2)) + " }"
        q_entity = f"query DeepAuditEntity {{ {chain_entity} }}"
        queries_to_test.append((q_entity, depth_target))

        depth_limit_enforced = False
        unlimited_proof: Optional[Dict[str, Any]] = None

        for query_str, test_depth in queries_to_test:
            payload = {"query": query_str}
            try:
                await self._pace()
                async with session.post(endpoint, json=payload, headers=req_headers, proxy=proxy) as resp:
                    text = await resp.text()
                    try:
                        data = json.loads(text)
                    except Exception:
                        continue

                    if not isinstance(data, dict):
                        continue

                    errors = data.get("errors") or []
                    has_depth_error = False
                    for err in errors:
                        msg = err.get("message", "") if isinstance(err, dict) else str(err)
                        if DEPTH_ERROR_PATTERN.search(msg):
                            has_depth_error = True
                            depth_limit_enforced = True
                            self._log(f"Query depth limiting enforced on {endpoint}: {msg}")
                            break

                    if has_depth_error:
                        break

                    # Only confirm missing depth limit when status is 200, non-empty data returned, and no GraphQL errors
                    data_obj = data.get("data")
                    if resp.status == 200 and isinstance(data_obj, dict) and bool(data_obj) and not errors:
                        unlimited_proof = {
                            "request": {"method": "POST", "url": endpoint, "body": payload},
                            "response": {"status": resp.status, "data_keys": list(data_obj.keys())},
                            "observed_delta": (
                                f"Deeply nested query with depth {test_depth} was accepted and executed "
                                "without depth limit restriction."
                            ),
                            "tested_depth": test_depth,
                        }
            except Exception as exc:
                self._log(f"Depth limit probe error: {exc}")

        if not depth_limit_enforced and unlimited_proof:
            tested_depth = unlimited_proof.get("tested_depth", depth_target)
            finding = Finding(
                severity=Severity.MEDIUM,
                category="graphql",
                title="GraphQL Query Depth Limit Missing",
                description=(
                    f"The GraphQL endpoint at {endpoint} does not enforce query depth limits. "
                    f"A nested query with depth {tested_depth} was accepted and processed without depth restrictions, "
                    "enabling resource exhaustion and Denial of Service (DoS)."
                ),
                url=endpoint,
                confidence="VERIFIED",
                remediation="Implement query depth limiting (e.g., graphql-depth-limit) to reject queries exceeding safe nesting levels.",
                metadata={
                    "tested_depth": tested_depth,
                    "depth_enforced": False,
                    "proof": _build_proof(
                        request_info=unlimited_proof["request"],
                        response_info=unlimited_proof["response"],
                        observed_delta=unlimited_proof["observed_delta"],
                    ),
                    "proof_attached": True,
                },
            )
            self._add_finding(finding)

    # -----------------------------------------------------------------------
    # Audit 4: Query Batching Verification
    # -----------------------------------------------------------------------

    async def _audit_batching(
        self, session: aiohttp.ClientSession, endpoint: str, proxy: Optional[str]
    ) -> None:
        """
        Audit 4: Query batching verification.
        Tests JSON array query batching to verify if batching controls are configured.
        """
        batch_payload = [
            {"query": "query Batch1 { __typename }"},
            {"query": "query Batch2 { __typename }"},
            {"query": "query Batch3 { __typename }"},
        ]
        req_headers = {"Content-Type": "application/json"}

        try:
            await self._pace()
            async with session.post(endpoint, json=batch_payload, headers=req_headers, proxy=proxy) as resp:
                text = await resp.text()
                try:
                    data = json.loads(text)
                except Exception:
                    return

                # Batching is supported only if at least 2 items actually resolved a non-null data object
                if isinstance(data, list) and len(data) >= 2:
                    resolved_count = sum(
                        1
                        for item in data
                        if isinstance(item, dict) and isinstance(item.get("data"), dict) and bool(item["data"])
                    )
                    if resolved_count >= 2:
                        finding = Finding(
                            severity=Severity.LOW,
                            category="graphql",
                            title="GraphQL Query Batching Enabled",
                            description=(
                                f"The GraphQL endpoint at {endpoint} supports query batching via JSON arrays. "
                                "Attackers can batch numerous queries in a single HTTP request to bypass "
                                "rate limits, brute-force credentials, or trigger DoS."
                            ),
                            url=endpoint,
                            confidence="VERIFIED",
                            remediation="Disable JSON array batching or enforce strict batch size limits and request rate limits.",
                            metadata={
                                "batch_size": len(batch_payload),
                                "batching_allowed": True,
                                "proof": _build_proof(
                                    request_info={"method": "POST", "url": endpoint, "body": batch_payload},
                                    response_info={"status": resp.status, "batch_responses_count": len(data)},
                                    observed_delta=(
                                        f"Server processed batched JSON array of {len(batch_payload)} queries "
                                        f"and returned {len(data)} responses in a single HTTP transaction."
                                    ),
                                ),
                                "proof_attached": True,
                            },
                        )
                        self._add_finding(finding)
        except Exception as exc:
            self._log(f"Batching probe error: {exc}")


    # -----------------------------------------------------------------------
    # Audit 4b: Alias Amplification
    # -----------------------------------------------------------------------

    async def _audit_alias_amplification(
        self, session: aiohttp.ClientSession, endpoint: str, proxy: Optional[str]
    ) -> None:
        """Bounded alias probe: 20 aliases of __typename in one operation.

        VERIFIED only when every alias resolves while the single-alias
        negative control returns exactly one field, proving one HTTP request
        can fan out into many resolver executions (rate-limit / cost abuse).
        """
        alias_count = 20
        req_headers = {"Content-Type": "application/json"}
        control_payload = {"query": "{ control0: __typename }"}
        aliases = " ".join(f"a{i}: __typename" for i in range(alias_count))
        probe_payload = {"query": "{ " + aliases + " }"}

        async def _post(payload):
            await self._pace()
            async with session.post(endpoint, json=payload, headers=req_headers,
                                    proxy=proxy) as resp:
                text = await resp.text()
                try:
                    return resp.status, json.loads(text), text
                except Exception:
                    return resp.status, None, text

        try:
            c_status, c_data, _c_text = await _post(control_payload)
            control_fields = 0
            if isinstance(c_data, dict) and isinstance(c_data.get("data"), dict):
                control_fields = len(c_data["data"])
            status, data, text = await _post(probe_payload)
        except Exception as exc:
            self._log(f"Alias amplification probe error: {exc}")
            return

        resolved = 0
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            resolved = sum(1 for i in range(alias_count)
                           if data["data"].get(f"a{i}"))
        if status == 200 and resolved == alias_count and control_fields == 1:
            quote = '"a0"' if '"a0"' in text else text.strip()[:120]
            finding = Finding(
                severity=Severity.LOW,
                category="graphql",
                title="GraphQL Alias Amplification Allowed",
                description=(
                    f"The GraphQL endpoint at {endpoint} resolved {alias_count} aliased "
                    "fields in a single operation with no alias/cost limit, allowing "
                    "one request to fan out into many resolver executions."
                ),
                url=endpoint,
                evidence=quote,
                confidence="VERIFIED",
                remediation="Enforce alias and query-cost limits per operation in addition to depth limits.",
                metadata={
                    "alias_count": alias_count,
                    "aliases_resolved": resolved,
                    "proof": _build_proof(
                        request_info={"method": "POST", "url": endpoint,
                                      "body": probe_payload},
                        response_info={"status": status, "body": text[:2000]},
                        observed_delta=(
                            f"control aliases resolved=1 (status {c_status}); "
                            f"probe aliases resolved={resolved}/{alias_count}"
                        ),
                        extra={"negative_control": {
                            "request": control_payload, "status": c_status,
                            "fields_resolved": control_fields}},
                    ),
                    "proof_attached": True,
                    "evidence_quote": quote,
                },
            )
            # Receipt gate: quote must be verbatim in captured material.
            finding.metadata["proof"]["evidence_quote"] = quote
            finding.metadata["proof"]["captured_response"] = {"body": text[:4000]}
            self._add_finding(finding)

    # -----------------------------------------------------------------------
    # Audit 4c: HTTP GET Query Acceptance
    # -----------------------------------------------------------------------

    async def _audit_get_method_support(
        self, session: aiohttp.ClientSession, endpoint: str, proxy: Optional[str]
    ) -> None:
        """Check whether the GraphQL endpoint accepts operations over HTTP GET."""
        try:
            await self._pace()
            async with session.get(
                endpoint,
                params={"query": "{ __typename }"},
                proxy=proxy,
            ) as resp:
                if resp.status != 200:
                    return
                text = await resp.text()
                try:
                    data = json.loads(text)
                except Exception:
                    return
                if (
                    isinstance(data, dict)
                    and isinstance(data.get("data"), dict)
                    and "__typename" in data["data"]
                ):
                    self._add_finding(Finding(
                        severity=Severity.LOW,
                        category="graphql",
                        title="GraphQL Accepts Queries Over HTTP GET",
                        description=(
                            f"The GraphQL endpoint at {endpoint} executed a query supplied via HTTP GET "
                            "query string. Accepting GraphQL operations over GET increases exposure to "
                            "CSRF (especially for mutations), URL logging of sensitive arguments, and "
                            "intermediary caching."
                        ),
                        url=endpoint,
                        confidence="VERIFIED",
                        remediation=(
                            "Restrict GraphQL mutations (and sensitive queries) to POST with "
                            "application/json Content-Type and anti-CSRF protections."
                        ),
                        metadata={
                            "cwe": "CWE-352",
                            "owasp": "API8:2023 - Security Misconfiguration",
                            "proof": _build_proof(
                                request_info={"method": "GET", "url": f"{endpoint}?query={{__typename}}"},
                                response_info={"status": resp.status, "body": text[:500]},
                                observed_delta=(
                                    f"HTTP GET query returned GraphQL data envelope with "
                                    f"__typename='{data['data']['__typename']}'"
                                ),
                            ),
                            "proof_attached": True,
                        },
                    ))
        except Exception as exc:
            self._log(f"GraphQL GET method probe error: {exc}")

    # -----------------------------------------------------------------------
    # Audits 4d-4h: duplication / directives / stack traces / GraphiQL / injection
    # -----------------------------------------------------------------------

    async def _gql_post(self, session, endpoint, proxy, payload):
        await self._pace()
        async with session.post(endpoint, json=payload,
                                headers={"Content-Type": "application/json"},
                                proxy=proxy) as resp:
            text = await resp.text()
            try:
                return resp.status, json.loads(text), text
            except Exception:
                return resp.status, None, text

    def _cost_finding(self, endpoint, title, desc, payload, status, text, delta, control):
        self._add_finding(Finding(
            severity=Severity.LOW, category="graphql", title=title,
            description=desc, url=endpoint, confidence="VERIFIED",
            remediation="Enforce per-operation cost limits counting duplicated fields and directives.",
            metadata={"proof": _build_proof(
                request_info={"method": "POST", "url": endpoint, "body": payload},
                response_info={"status": status, "body": text[:500]},
                observed_delta=delta,
                extra={"negative_control": control}),
                "proof_attached": True}))

    async def _audit_field_duplication(self, session, endpoint, proxy) -> None:
        control = {"query": "{ __typename }"}
        probe = {"query": "{ " + " ".join(["__typename"] * 50) + " }"}
        try:
            cs, cd, _ = await self._gql_post(session, endpoint, proxy, control)
            ps, pd, pt = await self._gql_post(session, endpoint, proxy, probe)
        except Exception as exc:
            self._log(f"Field duplication probe error: {exc}"); return
        ok = lambda s, d: s == 200 and isinstance(d, dict) and isinstance(d.get("data"), dict) \
            and d["data"].get("__typename") and not d.get("errors")
        if ok(cs, cd) and ok(ps, pd):
            self._cost_finding(
                endpoint, "GraphQL Field Duplication Allowed",
                f"{endpoint} executed an operation repeating one field 50 times with no "
                "duplication/cost limit (field-duplication DoS surface).",
                probe, ps, pt,
                "control 1x __typename resolved; probe 50x __typename resolved with no errors",
                {"request": control, "status": cs})

    async def _audit_directive_repetition(self, session, endpoint, proxy) -> None:
        control = {"query": "{ __typename @include(if: true) }"}
        probe = {"query": "{ __typename " + " ".join(["@include(if: true)"] * 20) + " }"}
        try:
            cs, cd, _ = await self._gql_post(session, endpoint, proxy, control)
            ps, pd, pt = await self._gql_post(session, endpoint, proxy, probe)
        except Exception as exc:
            self._log(f"Directive repetition probe error: {exc}"); return
        ok = lambda s, d: s == 200 and isinstance(d, dict) and isinstance(d.get("data"), dict) \
            and d["data"].get("__typename") and not d.get("errors")
        if ok(cs, cd) and ok(ps, pd):
            self._cost_finding(
                endpoint, "GraphQL Directive Repetition Allowed",
                f"{endpoint} executed one field carrying 20 repeated @include directives "
                "with no directive/cost limit (directive-abuse DoS surface).",
                probe, ps, pt,
                "control 1x @include resolved; probe 20x @include resolved with no errors",
                {"request": control, "status": cs})

    @staticmethod
    def _graphiql_candidates(endpoint: str) -> List[str]:
        """Endpoint plus same-mount sibling IDE paths (/app/graphql ->
        /app/graphiql). Never escapes the audited mount to the origin root."""
        parsed = urlparse(endpoint)
        directory = parsed.path.rsplit("/", 1)[0]
        out = [endpoint]
        for leaf in ("graphiql", "playground"):
            cand = f"{parsed.scheme}://{parsed.netloc}{directory}/{leaf}"
            if cand not in out:
                out.append(cand)
        return out

    async def _audit_stack_trace(self, session, endpoint, proxy) -> None:
        # Some stacks only attach stack traces on the IDE endpoint's error
        # formatter, so probe the endpoint and its same-mount IDE siblings.
        control = {"query": "{ __typename }"}
        probes = [{"query": "{ __typename @webripperUnknownDirective }"},
                  {"query": "{ __typename "}]  # syntax error variant
        for url in self._graphiql_candidates(endpoint):
            try:
                cs, cd, ct = await self._gql_post(session, url, proxy, control)
                if STACK_TRACE_PATTERN.search(ct or ""):
                    continue
                for probe in probes:
                    ps, pd, pt = await self._gql_post(session, url, proxy, probe)
                    m = STACK_TRACE_PATTERN.search(pt or "")
                    if m:
                        self._add_finding(Finding(
                            severity=Severity.MEDIUM, category="graphql",
                            title="GraphQL Verbose Stack Trace Error Disclosure",
                            description=f"{url} returned a server stack trace / internal file path "
                                        "in a GraphQL error response, disclosing implementation details.",
                            url=url, confidence="VERIFIED",
                            remediation="Mask internal errors; return generic GraphQL errors without stack traces or paths.",
                            metadata={"cwe": "CWE-209", "proof": _build_proof(
                                request_info={"method": "POST", "url": url, "body": probe},
                                response_info={"status": ps, "body": pt[:1000]},
                                observed_delta=f"control clean (status {cs}); probe leaked: {m.group(0)[:120]}",
                                extra={"negative_control": {"request": control, "status": cs}}),
                                "proof_attached": True}))
                        return
            except Exception as exc:
                self._log(f"Stack trace probe error ({url}): {exc}")

    async def _audit_graphiql(self, session, endpoint, proxy) -> None:
        for url in self._graphiql_candidates(endpoint):
            try:
                await self._pace()
                async with session.get(url, headers={"Accept": "text/html"}, proxy=proxy) as resp:
                    text = await resp.text()
                    low = text.lower()
                    if resp.status == 200 and "text/html" in resp.headers.get("Content-Type", "").lower() and \
                            ("graphiql" in low or "graphql playground" in low):
                        self._add_finding(Finding(
                            severity=Severity.LOW, category="graphql",
                            title="GraphQL GraphiQL Interface Exposed",
                            description=f"A GraphiQL IDE is served at {url}, giving unauthenticated "
                                        "visitors an interactive schema/query console.",
                            url=url, confidence="VERIFIED",
                            remediation="Disable GraphiQL/IDE endpoints in production or require authentication.",
                            metadata={"cwe": "CWE-200", "proof": _build_proof(
                                request_info={"method": "GET", "url": url},
                                response_info={"status": resp.status, "body": text[:500]},
                                observed_delta="GET returned HTML GraphiQL IDE page"),
                                "proof_attached": True}))
                        return
            except Exception as exc:
                self._log(f"GraphiQL probe error: {exc}")

    def _selection(self, detail, types_info) -> str:
        return self._deep_selection(detail, types_info)

    @staticmethod
    def _arg_literal(arg_type, value=None) -> Optional[str]:
        if arg_type in ("String", "ID"):
            return json.dumps("1" if value is None else str(value))
        if arg_type == "Int":
            try:
                return str(int(value)) if value is not None else "1"
            except (TypeError, ValueError):
                return None
        if arg_type == "Float":
            try:
                return str(float(value)) if value is not None else "1.0"
            except (TypeError, ValueError):
                return None
        if arg_type == "Boolean":
            if isinstance(value, bool):
                return "true" if value else "false"
            return "true" if value is None else str(value).lower()
        return None

    def _field_query(self, detail, types_info, overrides=None):
        return self._operation(detail, types_info, "query", overrides or {})

    async def _audit_argument_injection(self, session, endpoint, proxy, types_info) -> None:
        """Boolean/error differential SQLi on introspected String/ID query args (max 3)."""
        tested = 0
        for detail in types_info.get("query_field_details") or []:
            if tested >= 3:
                break
            for arg in detail.get("args") or []:
                if arg.get("type") not in ("String", "ID") or tested >= 3:
                    continue
                queries = {}
                for label, val in (("baseline", "1"), ("true", "1' AND '1'='1"),
                                   ("false", "1' AND '1'='2"), ("error", "1'")):
                    q = self._field_query(detail, types_info, {arg["name"]: val})
                    if q is None:
                        queries = {}
                        break
                    queries[label] = {"query": q}
                if not queries:
                    continue
                tested += 1
                try:
                    results = {}
                    for label, payload in queries.items():
                        results[label] = await self._gql_post(session, endpoint, proxy, payload)
                except Exception as exc:
                    self._log(f"GraphQL injection probe error: {exc}"); continue
                def field_val(label):
                    d = results[label][1]
                    return (d.get("data") or {}).get(detail["name"]) if isinstance(d, dict) else None
                def has_errors(label):
                    d = results[label][1]
                    return bool(isinstance(d, dict) and d.get("errors"))
                base, tru, fal = field_val("baseline"), field_val("true"), field_val("false")
                nonempty = lambda v: v not in (None, [], {}, "")
                boolean_proof = (nonempty(base) and nonempty(tru) and tru == base
                                 and not nonempty(fal) and not has_errors("true")
                                 and not has_errors("false"))
                error_proof = (bool(DB_ERROR_PATTERN.search(results["error"][2] or ""))
                               and not DB_ERROR_PATTERN.search(results["baseline"][2] or "")
                               and not has_errors("baseline"))
                if boolean_proof or error_proof:
                    kind = "boolean differential + DB error" if boolean_proof and error_proof else \
                        "boolean differential" if boolean_proof else "DB error on quote probe"
                    self._add_finding(Finding(
                        severity=Severity.HIGH, category="graphql",
                        title=f"GraphQL SQL Injection via {detail['name']}.{arg['name']}",
                        description=f"String argument '{arg['name']}' of GraphQL field "
                                    f"'{detail['name']}' on {endpoint} is injectable ({kind}): "
                                    "true/false payloads changed the result set / a quote probe "
                                    "produced a database error while the baseline was clean.",
                        url=endpoint, confidence="VERIFIED",
                        remediation="Use parameterized queries/prepared statements in resolvers; never concatenate GraphQL arguments into SQL.",
                        metadata={"cwe": "CWE-89", "field": detail["name"], "argument": arg["name"],
                                  "proof": _build_proof(
                                      request_info={"method": "POST", "url": endpoint,
                                                    "body": queries["true"]},
                                      response_info={"status": results["true"][0],
                                                     "baseline": str(base)[:300],
                                                     "true": str(tru)[:300],
                                                     "false": str(fal)[:300],
                                                     "error_body": (results["error"][2] or "")[:500]},
                                      observed_delta=f"{kind}: baseline={str(base)[:120]} "
                                                     f"true={str(tru)[:120]} false={str(fal)[:120]}",
                                      extra={"negative_control": {
                                          "request": queries["false"],
                                          "status": results["false"][0]}}),
                                  "proof_attached": True}))
                    break

    # -----------------------------------------------------------------------
    # Audit 4i: Deep argument injection (authorized-gated)
    # cmdi / SSRF-to-loopback-canary / stored-XSS / file-traversal /
    # JWT forge / weak login credentials. Introspection-driven and generic:
    # candidates are chosen by field/argument shape, never by target name.
    # VERIFIED only on executed proof (arithmetic marker, canary hit,
    # verbatim readback, file readback, forged-token identity, live token)
    # with a negative control; disposable objects are cleaned up.
    # -----------------------------------------------------------------------

    _WEAK_CREDS = [("admin", "changeme"), ("admin", "admin"),
                   ("admin", "password"), ("admin", "letmein"),
                   ("operator", "operator"), ("test", "test")]
    _SCALAR_TYPES = ("String", "ID", "Int", "Float", "Boolean")

    @staticmethod
    def _canary(prefix: str = "WR") -> str:
        return prefix + secrets.token_hex(5)

    @staticmethod
    def _norm(name: str) -> str:
        return re.sub(r"[^a-z0-9]", "", (name or "").lower())

    def _deep_selection(self, detail, types_info, depth: int = 0) -> str:
        if detail.get("return_kind") in ("SCALAR", "ENUM") or \
                detail.get("return_type") in self._SCALAR_TYPES:
            return ""
        fields = (types_info.get("type_fields") or {}).get(detail.get("return_type") or "", [])
        pref_order = ["id", "title", "content", "name", "result", "username",
                      "email", "accessToken", "refreshToken", "body", "text"]
        scalars = [f["name"] for f in fields
                   if (f.get("return_kind") in ("SCALAR", "ENUM")
                       or f.get("return_type") in self._SCALAR_TYPES)
                   and self._norm(f["name"]) not in
                   ("password", "passwordhash", "secret", "salt")]
        chosen = [s for s in pref_order if s in scalars]
        chosen += [s for s in scalars if s not in chosen]
        parts = chosen[:8]
        if depth == 0:
            for f in fields:
                if len(parts) >= 10:
                    break
                if f.get("args"):
                    continue
                if f.get("return_kind") == "OBJECT" and \
                        f.get("return_type") not in self._SCALAR_TYPES:
                    sub = self._deep_selection(f, types_info, depth + 1)
                    if sub:
                        parts.append(f"{f['name']}{sub}")
        return " { " + " ".join(parts or ["__typename"]) + " }"

    def _default_arg(self, arg):
        name, atype = self._norm(arg.get("name") or ""), arg.get("type")
        if atype == "Int":
            return {"limit": 50, "port": 80}.get(name, 1)
        if atype == "Float":
            return 1.0
        if atype == "Boolean":
            return name == "public"
        defaults = {
            "username": "admin", "user": "admin", "login": "admin",
            "email": "wr@example.local", "password": "wr-probe-pass",
            "passwd": "wr-probe-pass", "host": "example.com",
            "hostname": "example.com", "path": "/", "scheme": "http",
            "protocol": "http", "url": "http://example.com/",
            "uri": "http://example.com/", "endpoint": "http://example.com/",
            "callback": "http://example.com/", "webhook": "http://example.com/",
            "filename": "wr-probe.txt", "title": "wr-probe",
            "content": "wr-probe", "body": "wr-probe", "text": "wr-probe",
            "message": "wr-probe", "comment": "wr-probe",
            "description": "wr-probe", "name": "wr-probe",
            "cmd": "whoami", "command": "whoami",
            "token": "wr-invalid-token", "jwt": "wr-invalid-token",
            "filter": "", "keyword": "", "search": "", "query": "", "q": "",
            "id": "1",
        }
        return defaults.get(name, "1")

    def _operation(self, detail, types_info, kind: str, overrides=None):
        overrides = overrides or {}
        parts = []
        for a in detail.get("args") or []:
            if a.get("type") not in self._SCALAR_TYPES:
                return None  # input-object args are out of scope for probes
            value = overrides.get(a["name"], self._default_arg(a))
            if value == "" and not a.get("required"):
                continue
            lit = self._arg_literal(a.get("type"), value)
            if lit is None:
                return None
            parts.append(f"{a['name']}: {lit}")
        argstr = f"({', '.join(parts)})" if parts else ""
        sel = self._deep_selection(detail, types_info)
        prefix = "mutation " if kind == "mutation" else ""
        return f"{prefix}{{ {detail['name']}{argstr}{sel} }}"

    @staticmethod
    def _field_value(data, name):
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            return data["data"].get(name)
        return None

    @classmethod
    def _find_id(cls, obj, needle: str = ""):
        if isinstance(obj, dict):
            if "id" in obj and obj["id"] not in (None, "") and \
                    (not needle or needle in json.dumps(obj)):
                return obj["id"]
            for v in obj.values():
                found = cls._find_id(v, needle)
                if found is not None:
                    return found
        elif isinstance(obj, list):
            for v in obj:
                found = cls._find_id(v, needle)
                if found is not None:
                    return found
        return None

    def _delete_mutation(self, types_info):
        for d in types_info.get("mutation_field_details") or []:
            n = self._norm(d["name"])
            if any(k in n for k in ("delete", "remove", "destroy")) and \
                    any(self._norm(a["name"]) == "id" for a in d.get("args") or []):
                return d
        return None

    async def _delete_by_id(self, session, endpoint, proxy, types_info, obj_id) -> bool:
        detail = self._delete_mutation(types_info)
        if detail is None or obj_id is None:
            return False
        id_arg = next(a for a in detail["args"] if self._norm(a["name"]) == "id")
        value = obj_id
        if id_arg.get("type") == "Int":
            try:
                value = int(obj_id)
            except (TypeError, ValueError):
                return False
        q = self._operation(detail, types_info, "mutation", {id_arg["name"]: value})
        if not q:
            return False
        try:
            await self._gql_post(session, endpoint, proxy, {"query": q})
            return True
        except Exception:
            return False

    async def _list_items(self, session, endpoint, proxy, types_info):
        """(detail, items) for list-returning query fields (readback/cleanup)."""
        out = []
        for detail in (types_info.get("query_field_details") or [])[:12]:
            if not detail.get("is_list") or detail.get("return_kind") != "OBJECT":
                continue
            if any(k in self._norm(detail["name"]) for k in ("delete", "remove", "destroy")):
                continue
            variants = [{}]
            for a in detail.get("args") or []:
                if self._norm(a["name"]) == "public" and a.get("type") == "Boolean":
                    variants = [{a["name"]: True}, {a["name"]: False}]
            items = []
            for overrides in variants:
                q = self._operation(detail, types_info, "query", overrides)
                if not q:
                    continue
                try:
                    _s, data, _t = await self._gql_post(
                        session, endpoint, proxy, {"query": q})
                except Exception:
                    continue
                val = self._field_value(data, detail["name"])
                if isinstance(val, list):
                    items.extend(v for v in val if isinstance(v, dict))
            if items:
                out.append((detail, items))
            if len(out) >= 4:
                break
        return out

    async def _snapshot_ids(self, session, endpoint, proxy, types_info):
        snap = set()
        for detail, items in await self._list_items(session, endpoint, proxy, types_info):
            for item in items:
                if item.get("id") is not None:
                    snap.add((detail["name"], str(item["id"])))
        return snap

    async def _cleanup_canary(self, session, endpoint, proxy, types_info,
                              canaries, snapshot=None) -> int:
        """Delete disposable objects containing our canary, plus newly
        created import-titled objects from the probe window (snapshot diff)."""
        deleted = 0
        try:
            for detail, items in await self._list_items(session, endpoint, proxy, types_info):
                for item in items:
                    blob = json.dumps(item)
                    mine = any(c and c in blob for c in canaries)
                    imported = (snapshot is not None
                                and (detail["name"], str(item.get("id"))) not in snapshot
                                and "import" in blob.lower())
                    if (mine or imported) and item.get("id") is not None:
                        if await self._delete_by_id(session, endpoint, proxy,
                                                    types_info, item["id"]):
                            deleted += 1
        except Exception as exc:
            self._log(f"GraphQL disposable cleanup error: {exc}")
        return deleted

    def _deep_finding(self, endpoint, severity, title, desc, cwe, remediation,
                      payload, status, text, delta, control, confidence="VERIFIED",
                      extra_meta=None):
        meta = {"cwe": cwe, "proof": _build_proof(
            request_info={"method": "POST", "url": endpoint, "body": payload},
            response_info={"status": status, "body": (text or "")[:1000]},
            observed_delta=delta,
            extra={"negative_control": control}),
            "proof_attached": True}
        if extra_meta:
            meta.update(extra_meta)
        self._add_finding(Finding(
            severity=severity, category="graphql", title=title, description=desc,
            url=endpoint, confidence=confidence, remediation=remediation,
            metadata=meta))

    async def _audit_deep_argument_injection(self, session, endpoint, proxy, types_info):
        if not (types_info.get("query_field_details")
                or types_info.get("mutation_field_details")):
            self._log("GraphQL deep audits skipped: no introspected field details")
            return
        for audit in (self._audit_gql_cmdi, self._audit_gql_ssrf,
                      self._audit_gql_stored_xss, self._audit_gql_file_args,
                      self._audit_gql_jwt_forge, self._audit_gql_weak_creds):
            try:
                await audit(session, endpoint, proxy, types_info)
            except Exception as exc:
                self._log(f"GraphQL deep audit {audit.__name__} error: {exc}")

    # --- OS command injection ---------------------------------------------
    async def _audit_gql_cmdi(self, session, endpoint, proxy, types_info):
        candidates = []  # (detail, kind, arg)
        for detail in types_info.get("query_field_details") or []:
            if any(k in self._norm(detail["name"])
                   for k in ("delete", "remove", "destroy", "burn")):
                continue
            args = [a for a in detail.get("args") or []
                    if a.get("type") in ("String", "ID")
                    and self._norm(a["name"]) not in
                    ("token", "jwt", "password", "passwd", "secret", "apikey")]
            args.sort(key=lambda a: 0 if self._norm(a["name"]) in
                      ("cmd", "command", "arg", "host") else 1)
            for a in args[:2]:
                candidates.append((detail, "query", a))
        for detail in types_info.get("mutation_field_details") or []:
            fname = self._norm(detail["name"])
            for a in detail.get("args") or []:
                if a.get("type") in ("String", "ID") and (
                        self._norm(a["name"]) in ("cmd", "command", "host")
                        or any(k in fname for k in
                               ("exec", "shell", "system", "debug", "import", "fetch"))):
                    if self._norm(a["name"]) in ("cmd", "command", "host", "url", "path"):
                        candidates.append((detail, "mutation", a))
                        break
        for detail, kind, arg in candidates[:10]:
            arg_names = {self._norm(a["name"]) for a in detail.get("args") or []}
            cred_combos = [{}]
            if "username" in arg_names and "password" in arg_names:
                user_arg = next(a["name"] for a in detail["args"]
                                if self._norm(a["name"]) == "username")
                pass_arg = next(a["name"] for a in detail["args"]
                                if self._norm(a["name"]) == "password")
                cred_combos = [{user_arg: u, pass_arg: p}
                               for u, p in self._WEAK_CREDS[:4]]
            snapshot = None
            if kind == "mutation":
                snapshot = await self._snapshot_ids(session, endpoint, proxy, types_info)
            # Negative control: benign value must not contain any marker.
            base_q = self._operation(detail, types_info, kind,
                                     {**cred_combos[0], arg["name"]: "whoami"
                                      if self._norm(arg["name"]) in ("cmd", "command")
                                      else "1"})
            if not base_q:
                continue
            try:
                bs, _bd, bt = await self._gql_post(session, endpoint, proxy,
                                                   {"query": base_q})
            except Exception:
                continue
            found = None
            for creds in cred_combos:
                if found:
                    break
                for template in range(3):
                    a_num = 100 + secrets.randbelow(800)
                    b_num = 100 + secrets.randbelow(800)
                    expr = f"echo WR$(({a_num}*{b_num}))WR"
                    marker = f"WR{a_num * b_num}WR"
                    aname = self._norm(arg["name"])
                    if aname in ("cmd", "command"):
                        payload_val = [expr, f";{expr}", f"&& {expr}"][template]
                    elif aname == "host":
                        payload_val = [f"127.0.0.1;{expr} #",
                                       f"127.0.0.1&&{expr} #",
                                       f"$({expr})"][template]
                    else:
                        payload_val = [f";{expr}", f"$({expr})",
                                       f"&& {expr}"][template]
                    q = self._operation(detail, types_info, kind,
                                        {**creds, arg["name"]: payload_val})
                    if not q:
                        continue
                    try:
                        ps, _pd, pt = await self._gql_post(
                            session, endpoint, proxy, {"query": q})
                    except Exception:
                        continue
                    if marker in (pt or "") and marker not in (bt or ""):
                        found = (q, ps, pt, marker, payload_val)
                        break
            if found:
                q, ps, pt, marker, payload_val = found
                cleaned = await self._cleanup_canary(
                    session, endpoint, proxy, types_info, [marker], snapshot)
                self._deep_finding(
                    endpoint, Severity.CRITICAL,
                    f"GraphQL OS Command Injection via {detail['name']}.{arg['name']}",
                    f"Argument '{arg['name']}' of GraphQL {kind} field '{detail['name']}' "
                    f"on {endpoint} reaches a shell: an arithmetic echo payload executed "
                    "and returned the computed marker, which the benign control did not.",
                    "CWE-78",
                    "Never pass GraphQL arguments to a shell; use exec APIs without a "
                    "shell and allowlist any system operations.",
                    {"query": q}, ps, pt,
                    f"control (status {bs}) marker absent; probe payload "
                    f"{payload_val!r} executed, marker {marker} in response; "
                    f"disposable cleanup deleted={cleaned}",
                    {"request": {"query": base_q}, "status": bs},
                    extra_meta={"field": detail["name"], "argument": arg["name"]})

    # --- SSRF to a loopback canary -----------------------------------------
    async def _audit_gql_ssrf(self, session, endpoint, proxy, types_info):
        url_args = ("url", "uri", "endpoint", "callback", "webhook", "link")
        candidates = []
        for kind, details in (("mutation", types_info.get("mutation_field_details")),
                              ("query", types_info.get("query_field_details"))):
            for detail in details or []:
                names = {self._norm(a["name"]) for a in detail.get("args") or []}
                if names & set(url_args) or "host" in names or (
                        any(k in self._norm(detail["name"])
                            for k in ("import", "fetch", "proxy", "webhook"))
                        and names):
                    if not any(k in self._norm(detail["name"])
                               for k in ("delete", "remove", "destroy")):
                        candidates.append((detail, kind))
        if not candidates:
            return
        secret = self._canary("wr-ssrf-")
        hits: List[str] = []

        class _Canary(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                hits.append(self.path)
                body = secret.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Canary)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        # A closed loopback port for the negative control.
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()
        try:
            for detail, kind in candidates[:3]:
                snapshot = await self._snapshot_ids(session, endpoint, proxy, types_info) \
                    if kind == "mutation" else None

                def overrides(target_port, path):
                    ov = {}
                    for a in detail.get("args") or []:
                        n = self._norm(a["name"])
                        if n in url_args:
                            ov[a["name"]] = f"http://127.0.0.1:{target_port}{path}"
                        elif n in ("host", "hostname"):
                            ov[a["name"]] = "127.0.0.1"
                        elif n == "port":
                            ov[a["name"]] = target_port
                        elif n == "path":
                            ov[a["name"]] = path
                        elif n in ("scheme", "protocol"):
                            ov[a["name"]] = "http"
                    return ov

                control_q = self._operation(detail, types_info, kind,
                                            overrides(closed_port, "/wr-control"))
                probe_q = self._operation(detail, types_info, kind,
                                          overrides(port, f"/{secret}"))
                if not control_q or not probe_q:
                    continue
                cs, _cd, _ct = await self._gql_post(session, endpoint, proxy,
                                                    {"query": control_q})
                control_hits = len(hits)
                ps, _pd, pt = await self._gql_post(session, endpoint, proxy,
                                                   {"query": probe_q})
                for _ in range(20):
                    if any(secret in h for h in hits):
                        break
                    await asyncio.sleep(0.1)
                hit = any(secret in h for h in hits[control_hits:])
                if hit or secret in (pt or ""):
                    cleaned = await self._cleanup_canary(
                        session, endpoint, proxy, types_info, [secret], snapshot)
                    self._deep_finding(
                        endpoint, Severity.HIGH,
                        f"GraphQL Server-Side Request Forgery via {detail['name']}",
                        f"GraphQL {kind} field '{detail['name']}' on {endpoint} fetched an "
                        "attacker-chosen loopback URL server-side: the local canary "
                        "received the secret path (and/or its body was returned), while "
                        "the closed-port control produced no canary hit.",
                        "CWE-918",
                        "Allowlist fetch destinations; block private/loopback addresses "
                        "and resolve-then-validate before requesting.",
                        {"query": probe_q}, ps, pt,
                        f"control closed-port status {cs}, canary hits before probe="
                        f"{control_hits}; probe canary hit={hit}, secret in response="
                        f"{secret in (pt or '')}; disposable cleanup deleted={cleaned}",
                        {"request": {"query": control_q}, "status": cs},
                        extra_meta={"field": detail["name"]})
                    break
                await self._cleanup_canary(session, endpoint, proxy, types_info,
                                           [secret], snapshot)
        finally:
            server.shutdown()
            server.server_close()

    # --- Stored XSS via mutation + separate readback ------------------------
    async def _readback_text(self, session, endpoint, proxy, types_info,
                             target_type, created_id):
        texts, last_q = [], None
        for detail in types_info.get("query_field_details") or []:
            if target_type and detail.get("return_type") != target_type:
                continue
            if any(k in self._norm(detail["name"])
                   for k in ("delete", "remove", "destroy", "burn")):
                continue
            id_args = [a for a in detail.get("args") or []
                       if self._norm(a["name"]) == "id"]
            variants = []
            if id_args and created_id is not None and not detail.get("is_list"):
                value = created_id
                if id_args[0].get("type") == "Int":
                    try:
                        value = int(created_id)
                    except (TypeError, ValueError):
                        continue
                variants = [{id_args[0]["name"]: value}]
            elif detail.get("is_list"):
                variants = [{}]
                for a in detail.get("args") or []:
                    if self._norm(a["name"]) == "public" and a.get("type") == "Boolean":
                        variants = [{a["name"]: True}, {a["name"]: False}]
            for overrides in variants:
                q = self._operation(detail, types_info, "query", overrides)
                if not q:
                    continue
                last_q = q
                try:
                    _s, _d, t = await self._gql_post(session, endpoint, proxy,
                                                     {"query": q})
                    texts.append(t or "")
                except Exception:
                    pass
        return "\n".join(texts), last_q

    async def _audit_gql_stored_xss(self, session, endpoint, proxy, types_info):
        content_args = ("content", "body", "message", "comment", "description",
                        "text", "title", "name")
        candidates = []
        for detail in types_info.get("mutation_field_details") or []:
            fname = self._norm(detail["name"])
            if not any(k in fname for k in ("create", "add", "new", "post", "insert")):
                continue
            args = [a for a in detail.get("args") or []
                    if a.get("type") in ("String", "ID")
                    and self._norm(a["name"]) in content_args]
            args.sort(key=lambda a: content_args.index(self._norm(a["name"])))
            if args:
                candidates.append((detail, args[0]))
        for detail, arg in candidates[:2]:
            # Object type created by this mutation (payload subfield or itself).
            target_type = detail.get("return_type")
            for f in (types_info.get("type_fields") or {}).get(target_type or "", []):
                if f.get("return_kind") == "OBJECT":
                    target_type = f.get("return_type")
                    break
            canary = self._canary()
            payload = f"<svg><animate onbegin=alert({canary})></svg>"
            created_ids, results = [], {}
            for label, value in (("control", f"wr-control-{canary}"),
                                 ("probe", payload)):
                overrides = {arg["name"]: value}
                for a in detail.get("args") or []:
                    n = self._norm(a["name"])
                    if a["name"] not in overrides and n in ("title", "name"):
                        overrides[a["name"]] = f"wr-{canary}-{label}"
                    elif a["name"] not in overrides and n in content_args:
                        overrides[a["name"]] = f"wr-{canary}-{label}"
                    elif n == "public":
                        overrides[a["name"]] = True
                q = self._operation(detail, types_info, "mutation", overrides)
                if not q:
                    results = {}
                    break
                s, data, t = await self._gql_post(session, endpoint, proxy,
                                                  {"query": q})
                obj_id = self._find_id(self._field_value(data, detail["name"]),
                                       canary)
                if obj_id is None:
                    obj_id = self._find_id(self._field_value(data, detail["name"]))
                if obj_id is not None:
                    created_ids.append(obj_id)
                readback, read_q = await self._readback_text(
                    session, endpoint, proxy, types_info, target_type, obj_id)
                results[label] = (q, s, t, readback, read_q)
            if not results:
                continue
            control_read = results["control"][3]
            probe_q, ps, pt, probe_read, read_q = results["probe"]
            cleaned = 0
            for obj_id in created_ids:
                if await self._delete_by_id(session, endpoint, proxy,
                                            types_info, obj_id):
                    cleaned += 1
            cleaned += await self._cleanup_canary(
                session, endpoint, proxy, types_info, [canary])
            if payload in probe_read and "<svg" not in control_read:
                self._deep_finding(
                    endpoint, Severity.HIGH,
                    f"GraphQL Stored Cross-Site Scripting via {detail['name']}.{arg['name']}",
                    f"Markup stored through GraphQL mutation '{detail['name']}' argument "
                    f"'{arg['name']}' on {endpoint} was returned unescaped by a separate "
                    "readback query; the benign control object contained no markup.",
                    "CWE-79",
                    "Encode stored content on output in every rendering context and "
                    "sanitize rich text with an allowlist sanitizer.",
                    {"query": probe_q}, ps, probe_read[:1000],
                    f"control readback markup absent; probe payload stored and read "
                    f"back verbatim via {read_q!r}; disposable cleanup deleted={cleaned}",
                    {"request": {"query": results['control'][0]},
                     "status": results["control"][1]},
                    extra_meta={"field": detail["name"], "argument": arg["name"]})
            else:
                self._log("GraphQL stored-XSS readback did not confirm "
                          f"verbatim payload for {detail['name']}.{arg['name']}; "
                          "mutation-response echo alone is not reported")

    # --- File write / path traversal ----------------------------------------
    async def _audit_gql_file_args(self, session, endpoint, proxy, types_info):
        parsed = urlparse(endpoint)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        directory = parsed.path.rsplit("/", 1)[0]
        for kind, details in (("mutation", types_info.get("mutation_field_details")),
                              ("query", types_info.get("query_field_details"))):
            for detail in details or []:
                fname = self._norm(detail["name"])
                file_args = [a for a in detail.get("args") or []
                             if a.get("type") in ("String", "ID")
                             and self._norm(a["name"]) in
                             ("filename", "file", "path", "filepath")]
                if not file_args:
                    continue
                arg = file_args[0]
                is_write = kind == "mutation" and (
                    self._norm(arg["name"]) == "filename"
                    or any(k in fname for k in ("upload", "save", "write", "import", "file")))
                is_read = kind == "query" and any(
                    k in fname for k in ("download", "read", "file", "get", "load"))
                if is_read:
                    control_q = self._operation(
                        detail, types_info, kind, {arg["name"]: "wr-nonexistent.txt"})
                    if not control_q:
                        continue
                    cs, _cd, ct = await self._gql_post(session, endpoint, proxy,
                                                       {"query": control_q})
                    for probe_path in ("../../../../etc/passwd", "/etc/passwd"):
                        q = self._operation(detail, types_info, kind,
                                            {arg["name"]: probe_path})
                        ps, _pd, pt = await self._gql_post(
                            session, endpoint, proxy, {"query": q})
                        if re.search(r"root:[^:]*:0:0:", pt or "") and \
                                not re.search(r"root:[^:]*:0:0:", ct or ""):
                            self._deep_finding(
                                endpoint, Severity.HIGH,
                                f"GraphQL Path Traversal via {detail['name']}.{arg['name']}",
                                f"GraphQL field '{detail['name']}' argument '{arg['name']}' "
                                f"on {endpoint} read a file outside its intended "
                                "directory (/etc/passwd signature returned).",
                                "CWE-22",
                                "Confine file access to an allowlisted directory; reject "
                                "traversal sequences and absolute paths.",
                                {"query": q}, ps, pt,
                                f"control clean (status {cs}); probe {probe_path!r} "
                                "returned passwd signature",
                                {"request": {"query": control_q}, "status": cs},
                                extra_meta={"field": detail["name"],
                                            "argument": arg["name"]})
                            break
                    continue
                if not is_write:
                    continue
                canary = self._canary()
                control_canary = self._canary()
                basename = f"wr-{canary.lower()}.txt"
                snapshot = await self._snapshot_ids(session, endpoint, proxy, types_info)
                outcomes = {}
                for label, filename, content in (
                        ("control", f"wr-control-{control_canary.lower()}.txt",
                         control_canary),
                        ("probe", f"../{basename}", canary)):
                    overrides = {arg["name"]: filename}
                    for a in detail.get("args") or []:
                        if self._norm(a["name"]) in ("content", "body", "text", "data"):
                            overrides[a["name"]] = content
                    q = self._operation(detail, types_info, kind, overrides)
                    if not q:
                        outcomes = {}
                        break
                    s, data, t = await self._gql_post(session, endpoint, proxy,
                                                      {"query": q})
                    errors = data.get("errors") if isinstance(data, dict) else None
                    accepted = (not errors and content in (t or "")
                                and not re.search(r"reject|denied|invalid|forbidden",
                                                  t or "", re.IGNORECASE))
                    outcomes[label] = (q, s, t, accepted, filename)
                if not outcomes:
                    continue
                # HTTP readback of the traversed location (proof upgrade).
                readback_url, readback_body = None, ""
                if outcomes["probe"][3]:
                    for url in (f"{origin}/{basename}",
                                f"{origin}{directory}/{basename}"):
                        try:
                            await self._pace()
                            async with session.get(url, proxy=proxy) as resp:
                                body = await resp.text()
                            if resp.status == 200 and canary in body:
                                readback_url, readback_body = url, body
                                break
                        except Exception:
                            pass
                # Cleanup: empty both files via the same mutation, delete any
                # disposable objects the upload created (canary content).
                for label in ("control", "probe"):
                    overrides = {arg["name"]: outcomes[label][4]}
                    for a in detail.get("args") or []:
                        if self._norm(a["name"]) in ("content", "body", "text", "data"):
                            overrides[a["name"]] = ""
                    q = self._operation(detail, types_info, kind, overrides)
                    if q:
                        try:
                            await self._gql_post(session, endpoint, proxy,
                                                 {"query": q})
                        except Exception:
                            pass
                cleaned = await self._cleanup_canary(
                    session, endpoint, proxy, types_info,
                    [canary, control_canary], snapshot)
                probe_q, ps, pt, probe_ok, _fn = outcomes["probe"]
                control_ok = outcomes["control"][3]
                if readback_url:
                    self._deep_finding(
                        endpoint, Severity.HIGH,
                        f"GraphQL Path Traversal / Arbitrary File Write via "
                        f"{detail['name']}.{arg['name']}",
                        f"GraphQL mutation '{detail['name']}' argument '{arg['name']}' on "
                        f"{endpoint} accepted a ../ filename and the canary content was "
                        f"read back over HTTP from {readback_url}, outside the upload "
                        "directory. The file was emptied during cleanup.",
                        "CWE-22",
                        "Strip directory components from filenames and confine writes "
                        "to the upload directory (realpath prefix check).",
                        {"query": probe_q}, ps, readback_body,
                        f"control plain filename accepted={control_ok}; traversal "
                        f"filename accepted and canary read back at {readback_url}; "
                        f"cleanup emptied file, deleted objects={cleaned}",
                        {"request": {"query": outcomes['control'][0]},
                         "status": outcomes["control"][1]},
                        extra_meta={"field": detail["name"], "argument": arg["name"]})
                elif probe_ok and control_ok:
                    self._deep_finding(
                        endpoint, Severity.HIGH,
                        f"GraphQL Path Traversal / Arbitrary File Write via "
                        f"{detail['name']}.{arg['name']}",
                        f"GraphQL mutation '{detail['name']}' argument '{arg['name']}' on "
                        f"{endpoint} accepted a ../ traversal filename with the same "
                        "success response as a plain filename; HTTP readback of the "
                        "traversed location was not possible, so confinement failure "
                        "is LIKELY, not VERIFIED. The file was emptied during cleanup.",
                        "CWE-22",
                        "Strip directory components from filenames and confine writes "
                        "to the upload directory (realpath prefix check).",
                        {"query": probe_q}, ps, pt,
                        f"control plain filename accepted; traversal filename "
                        f"accepted identically; readback unconfirmed; cleanup emptied "
                        f"file, deleted objects={cleaned}",
                        {"request": {"query": outcomes['control'][0]},
                         "status": outcomes["control"][1]},
                        confidence="LIKELY",
                        extra_meta={"field": detail["name"], "argument": arg["name"]})
                return  # one write candidate is enough

    # --- JWT forgery ---------------------------------------------------------
    async def _audit_gql_jwt_forge(self, session, endpoint, proxy, types_info):
        def b64(obj):
            raw = json.dumps(obj, separators=(",", ":")).encode()
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

        claims = {"identity": "admin", "username": "admin", "sub": "admin",
                  "role": "admin", "id": 1}
        forged = [f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(claims)}.",
                  f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64(claims)}."
                  f"{b64({'sig': 'wr-forged'})}"]
        for detail in types_info.get("query_field_details") or []:
            token_args = [a for a in detail.get("args") or []
                          if self._norm(a["name"]) in
                          ("token", "jwt", "accesstoken", "authtoken")]
            if not token_args or detail.get("return_kind") != "OBJECT":
                continue
            arg = token_args[0]
            control_q = self._operation(detail, types_info, "query",
                                        {arg["name"]: "wr-invalid-token"})
            if not control_q:
                continue
            cs, cdata, _ct = await self._gql_post(session, endpoint, proxy,
                                                  {"query": control_q})
            if self._field_value(cdata, detail["name"]):
                continue  # control already returns a record; cannot attribute
            for token in forged:
                q = self._operation(detail, types_info, "query",
                                    {arg["name"]: token})
                ps, pdata, pt = await self._gql_post(session, endpoint, proxy,
                                                     {"query": q})
                val = self._field_value(pdata, detail["name"])
                if isinstance(val, dict) and val and (
                        "admin" in json.dumps(val).lower()
                        or val.get("id") is not None):
                    self._deep_finding(
                        endpoint, Severity.CRITICAL,
                        f"GraphQL JWT Forgery / Authentication Bypass via "
                        f"{detail['name']}.{arg['name']}",
                        f"GraphQL field '{detail['name']}' on {endpoint} accepted a "
                        "self-minted unsigned/forged JWT claiming the admin identity "
                        "and returned that account record; a garbage token control "
                        "returned nothing. Token signature is not verified.",
                        "CWE-347",
                        "Verify JWT signatures with a strong key, pin the algorithm, "
                        "and validate expiry/issuer/audience.",
                        {"query": q}, ps, pt,
                        f"control garbage token status {cs} returned no record; "
                        f"forged token returned {json.dumps(val)[:200]}",
                        {"request": {"query": control_q}, "status": cs},
                        extra_meta={"field": detail["name"], "argument": arg["name"]})
                    break

    # --- Weak / default login credentials ------------------------------------
    async def _audit_gql_weak_creds(self, session, endpoint, proxy, types_info):
        for detail in types_info.get("mutation_field_details") or []:
            fname = self._norm(detail["name"])
            if not any(k in fname for k in ("login", "signin", "auth", "token")):
                continue
            user_args = [a for a in detail.get("args") or []
                         if self._norm(a["name"]) in ("username", "user", "login", "email")]
            pass_args = [a for a in detail.get("args") or []
                         if self._norm(a["name"]) in ("password", "passwd")]
            if not user_args or not pass_args:
                continue
            user_arg, pass_arg = user_args[0]["name"], pass_args[0]["name"]

            def has_token(data):
                blob = json.dumps(data or {})
                return bool(re.search(r'"[^"]*(?:token|jwt)[^"]*"\s*:\s*"[^"]{8,}"',
                                      blob, re.IGNORECASE))

            control_q = self._operation(
                detail, types_info, "mutation",
                {user_arg: "admin", pass_arg: f"wr-wrong-{self._canary()}"})
            if not control_q:
                continue
            cs, cdata, _ct = await self._gql_post(session, endpoint, proxy,
                                                  {"query": control_q})
            if has_token(cdata):
                continue
            for username, password in self._WEAK_CREDS:
                q = self._operation(detail, types_info, "mutation",
                                    {user_arg: username, pass_arg: password})
                ps, pdata, pt = await self._gql_post(session, endpoint, proxy,
                                                     {"query": q})
                if has_token(pdata):
                    self._deep_finding(
                        endpoint, Severity.HIGH,
                        f"GraphQL Weak / Default Login Credentials via {detail['name']}",
                        f"GraphQL login mutation '{detail['name']}' on {endpoint} "
                        f"issued an access token for the weak/default credential "
                        f"pair {username}/{password}; a wrong-password control was "
                        "rejected.",
                        "CWE-798",
                        "Force strong unique passwords, remove default credentials, "
                        "and rate-limit login attempts.",
                        {"query": q}, ps, pt,
                        f"control wrong password status {cs} issued no token; "
                        f"{username}/{password} issued a token",
                        {"request": {"query": control_q}, "status": cs},
                        extra_meta={"field": detail["name"]})
                    break


    # -----------------------------------------------------------------------
    # Audit 5: Object-Level Authorization Validation
    # -----------------------------------------------------------------------

    def _resolve_dual_identities(self) -> Tuple[Dict[str, str], Dict[str, str], str]:
        """Resolve Identity A and B header dicts and tenant marker from settings."""
        s = self._settings

        def _hdrs(cookie: str, token: str) -> Dict[str, str]:
            h: Dict[str, str] = {"Content-Type": "application/json"}
            if cookie:
                h["Cookie"] = cookie
            if token:
                auth_val = token if token.lower().startswith(("bearer ", "basic ", "token ")) else f"Bearer {token}"
                h["Authorization"] = auth_val
            return h

        a_cookie = getattr(s, "identity_a_cookie", "") or getattr(s, "auth_cookie", "") or ""
        a_token = getattr(s, "identity_a_token", "") or getattr(s, "auth_token", "") or ""
        b_cookie = getattr(s, "identity_b_cookie", "") or ""
        b_token = getattr(s, "identity_b_token", "") or ""
        marker_a = getattr(s, "identity_a_tenant_marker", "") or getattr(s, "identity_a_marker", "") or ""

        has_a = bool(a_cookie or a_token)
        has_distinct_b = bool(b_cookie or b_token) and (b_cookie != a_cookie or b_token != a_token)
        if not (has_a and has_distinct_b):
            return {}, {}, marker_a
        return _hdrs(a_cookie, a_token), _hdrs(b_cookie, b_token), marker_a

    async def _audit_object_authorization(
        self,
        session: aiohttp.ClientSession,
        endpoint: str,
        proxy: Optional[str],
        types_info: Dict[str, Any],
        discovered_fields: Set[str],
    ) -> None:
        """
        Audit 5: Object-level authorization validation (BOLA / IDOR).
        Tests query fields representing user-owned resources in an isolated unauthenticated
        session (no default auth headers or cookies) to verify proper authorization checks.
        """
        candidate_queries: List[Tuple[str, str]] = []

        query_fields = types_info.get("query_fields", [])
        known_sensitive_fields = ["user", "users", "account", "profile", "order", "orders", "me", "viewer"]

        for field in known_sensitive_fields:
            if field in query_fields or field in discovered_fields:
                if field in ("me", "viewer"):
                    candidate_queries.append((field, f"query {{ {field} {{ id email username role }} }}"))
                elif field in ("users", "orders"):
                    candidate_queries.append((field, f"query {{ {field} {{ id email role }} }}"))
                else:
                    candidate_queries.append((field, f"query {{ {field}(id: \"1\") {{ id email username role name }} }}"))

        # Generic introspection-driven candidates: any object-returning query
        # field (notes/pastes/documents/...), not just hardcoded user fields.
        # These require a sensitive key in the response (see loop) so public
        # catalogue-style fields do not become BOLA false positives.
        generic_fields: Set[str] = set()
        for detail in types_info.get("query_field_details") or []:
            fname = detail.get("name") or ""
            if not fname or fname.startswith("__") or fname in known_sensitive_fields:
                continue
            if detail.get("return_kind") in ("SCALAR", "ENUM") or \
                    detail.get("return_type") in ("String", "ID", "Int", "Float", "Boolean"):
                continue
            q = self._field_query(detail, types_info)
            if q and len(generic_fields) < 8:
                generic_fields.add(fname)
                candidate_queries.append((fname, q))

        if not candidate_queries:
            candidate_queries = [
                ("user", 'query { user(id: "1") { id email username role name } }'),
                ("profile", 'query { profile(id: "1") { id email name } }'),
                ("me", 'query { me { id email username role } }'),
                ("account", 'query { account(id: "1") { id balance email name } }'),
                ("users", 'query { users { id email username role } }'),
            ]

        # Prepare strictly unauthenticated headers (strip ALL auth tokens, API keys, and cookies)
        clean_headers = {
            k: v for k, v in self._build_headers().items()
            if not _is_auth_header(k)
        }
        clean_headers["Content-Type"] = "application/json"

        # Use an isolated ClientSession + DummyCookieJar so parent session._default_headers/cookies NEVER leak!
        iso_timeout = aiohttp.ClientTimeout(total=min(self._settings.timeout, 15))
        iso_connector = lab_connector()
        async with aiohttp.ClientSession(trust_env=True, 
            trace_configs=aiohttp_trace_configs(),
            timeout=iso_timeout,
            connector=iso_connector,
            headers=clean_headers,
            cookie_jar=aiohttp.DummyCookieJar(),
        ) as unauth_session:
            bola_found = 0
            for resource_name, query_str in candidate_queries:
                if bola_found >= 3:
                    break
                payload = {"query": query_str}
                try:
                    await self._pace()
                    async with unauth_session.post(endpoint, json=payload, headers=clean_headers, proxy=proxy) as resp:
                        text = await resp.text()
                        try:
                            data = json.loads(text)
                        except Exception:
                            continue

                        if not isinstance(data, dict):
                            continue

                        errors = data.get("errors") or []
                        has_auth_error = any(
                            AUTH_ERROR_PATTERN.search(err.get("message", "") if isinstance(err, dict) else str(err))
                            for err in errors
                        )
                        if has_auth_error or resp.status in (401, 403):
                            continue

                        data_obj = data.get("data")
                        if isinstance(data_obj, dict):
                            resource_data = data_obj.get(resource_name)
                            if self._contains_private_records(
                                    resource_data,
                                    require_sensitive=resource_name in generic_fields):
                                finding = Finding(
                                    severity=Severity.HIGH,
                                    category="graphql",
                                    title=f"GraphQL Broken Object-Level Authorization: {resource_name}",
                                    description=(
                                        f"Unauthenticated request to user-owned resource field '{resource_name}' on "
                                        f"{endpoint} returned private record data without authorization verification."
                                    ),
                                    url=endpoint,
                                    confidence="VERIFIED",
                                    remediation=(
                                        f"Enforce object-level authorization checks on the '{resource_name}' resolver "
                                        "to verify caller authentication and ownership before returning private data."
                                    ),
                                    metadata={
                                        "field": resource_name,
                                        "exposed_data": resource_data,
                                        "proof": _build_proof(
                                            request_info={"method": "POST", "url": endpoint, "headers": clean_headers, "body": payload},
                                            response_info={"status": resp.status, "body": resource_data},
                                            observed_delta=(
                                                f"Unauthenticated query returned private user record for '{resource_name}': "
                                                f"{json.dumps(resource_data)[:300]}"
                                            ),
                                        ),
                                        "proof_attached": True,
                                    },
                                )
                                self._add_finding(finding)
                                bola_found += 1
                except Exception as exc:
                    self._log(f"Object-level authorization probe '{resource_name}' error: {exc}")

        # Dual-identity cross-tenant GraphQL BOLA check (when distinct A and B credentials exist)
        hdrs_a, hdrs_b, marker_a = self._resolve_dual_identities()
        if hdrs_a and hdrs_b:
            await self._audit_dual_identity_bola(
                endpoint, proxy, candidate_queries, hdrs_a, hdrs_b, marker_a
            )

    async def _audit_dual_identity_bola(
        self,
        endpoint: str,
        proxy: Optional[str],
        candidate_queries: List[Tuple[str, str]],
        hdrs_a: Dict[str, str],
        hdrs_b: Dict[str, str],
        marker_a: str,
    ) -> None:
        """Replay GraphQL object queries across Identity A and Identity B isolated sessions."""
        iso_timeout = aiohttp.ClientTimeout(total=min(self._settings.timeout, 15))
        async with (
            aiohttp.ClientSession(trust_env=True, 
                trace_configs=aiohttp_trace_configs(),
                timeout=iso_timeout,
                connector=lab_connector(),
                headers=hdrs_a,
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as sess_a,
            aiohttp.ClientSession(trust_env=True, 
                trace_configs=aiohttp_trace_configs(),
                timeout=iso_timeout,
                connector=lab_connector(),
                headers=hdrs_b,
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as sess_b,
        ):
            for resource_name, query_str in candidate_queries:
                if resource_name in ("me", "viewer"):
                    continue
                payload = {"query": query_str}
                try:
                    await self._pace()
                    async with sess_a.post(endpoint, json=payload, headers=hdrs_a, proxy=proxy) as ra:
                        text_a = await ra.text()
                        status_a = ra.status
                    if status_a != 200:
                        continue
                    data_a = json.loads(text_a)
                    res_a = (data_a.get("data") or {}).get(resource_name) if isinstance(data_a, dict) else None
                    if not self._contains_private_records(res_a):
                        continue

                    await self._pace()
                    async with sess_b.post(endpoint, json=payload, headers=hdrs_b, proxy=proxy) as rb:
                        text_b = await rb.text()
                        status_b = rb.status
                    if status_b != 200:
                        continue
                    data_b = json.loads(text_b)
                    if not isinstance(data_b, dict):
                        continue
                    errors_b = data_b.get("errors") or []
                    if any(
                        AUTH_ERROR_PATTERN.search(e.get("message", "") if isinstance(e, dict) else str(e))
                        for e in errors_b
                    ):
                        continue
                    res_b = (data_b.get("data") or {}).get(resource_name)
                    if not self._contains_private_records(res_b):
                        continue

                    marker_leaked = bool(marker_a and marker_a.lower() in json.dumps(res_b).lower())
                    same_record = (res_a == res_b)
                    if not (marker_leaked or same_record):
                        continue

                    self._add_finding(Finding(
                        severity=Severity.CRITICAL if marker_leaked else Severity.HIGH,
                        category="graphql",
                        title=f"GraphQL Cross-Tenant BOLA: {resource_name}",
                        description=(
                            f"Dual-identity replay on {endpoint} confirmed Identity B could read "
                            f"Identity A's private record via GraphQL field '{resource_name}'."
                        ),
                        url=endpoint,
                        confidence="VERIFIED",
                        remediation=(
                            f"Enforce object-level ownership checks in the '{resource_name}' resolver "
                            "for authenticated callers."
                        ),
                        metadata={
                            "cwe": "CWE-639",
                            "owasp": "API1:2023 - Broken Object Level Authorization",
                            "field": resource_name,
                            "proof": _build_proof(
                                request_info={"method": "POST", "url": endpoint, "body": payload, "identity": "Identity B"},
                                response_info={"status": status_b, "identity_a_status": status_a, "marker_leaked": marker_leaked},
                                observed_delta=(
                                    f"Identity B received Identity A's record for '{resource_name}'"
                                    + (f" including tenant marker '{marker_a}'" if marker_leaked else " (identical payload)")
                                ),
                            ),
                            "proof_attached": True,
                        },
                    ))
                    break
                except Exception as exc:
                    self._log(f"GraphQL dual-identity BOLA probe '{resource_name}' error: {exc}")

    def _contains_private_records(self, data: Any, _depth: int = 0,
                                  require_sensitive: bool = False) -> bool:
        """Check if returned data contains private user records (including Relay connections)."""
        if not data or _depth > 6:
            return False

        if isinstance(data, list):
            return any(self._contains_private_records(item, _depth + 1, require_sensitive)
                       for item in data)

        if isinstance(data, dict):
            # Sensitive key (exact or embedded, e.g. ownerEmail) with a real value
            _sens_sub = ("email", "password", "token", "secret", "ssn", "phone",
                         "creditcard", "apikey", "privatekey", "balance")
            has_sensitive_key = any(
                (_norm_field_key(k) in PRIVATE_FIELD_KEYS
                 or any(s in _norm_field_key(k) for s in _sens_sub))
                and data[k] is not None and data[k] != ""
                for k in data
            )
            # Or if id is present along with at least two other attributes
            has_id_and_attrs = "id" in data and len([k for k in data if data[k] is not None]) >= 3
            if has_sensitive_key or (has_id_and_attrs and not require_sensitive):
                return True
            # Recurse into Relay/Apollo/paginated wrapper objects (edges -> node, nodes, items, etc.)
            for k, v in data.items():
                if isinstance(v, (dict, list)) and k.lower() in (
                    "edges", "node", "nodes", "items", "results", "records", "data",
                ):
                    if self._contains_private_records(v, _depth + 1, require_sensitive):
                        return True

        return False
