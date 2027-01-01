"""
GraphQL service endpoint detection, schema introspection, query depth limiting,
query batching, and object-level authorization auditor for WebRipper Recon.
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

        async with aiohttp.ClientSession(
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
                        type_scalar_fields: Dict[str, List[str]] = {}
                        query_field_details: List[Dict[str, Any]] = []

                        def _unwrap(tref):
                            seen = 0
                            while isinstance(tref, dict) and not tref.get("name") and seen < 6:
                                tref = tref.get("ofType")
                                seen += 1
                            return tref if isinstance(tref, dict) else {}

                        for t in raw_types:
                            if isinstance(t, dict):
                                t_name = t.get("name") or ""
                                fields = t.get("fields") or []
                                scalars = []
                                for f in fields:
                                    if isinstance(f, dict) and f.get("name"):
                                        fname = f["name"]
                                        all_fields.add(fname)
                                        ftype = _unwrap(f.get("type"))
                                        if ftype.get("kind") in ("SCALAR", "ENUM") or (
                                            ftype.get("name") in ("String", "ID", "Int", "Float", "Boolean")):
                                            scalars.append(fname)
                                        if t_name == query_type_name:
                                            query_fields.append(fname)
                                            args = []
                                            for a in f.get("args") or []:
                                                if isinstance(a, dict) and a.get("name"):
                                                    at = _unwrap(a.get("type"))
                                                    args.append({"name": a["name"],
                                                                 "type": at.get("name"),
                                                                 "kind": at.get("kind")})
                                            query_field_details.append({
                                                "name": fname, "args": args,
                                                "return_type": ftype.get("name"),
                                                "return_kind": ftype.get("kind"),
                                            })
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
                            "type_scalar_fields": type_scalar_fields,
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

    async def _audit_stack_trace(self, session, endpoint, proxy) -> None:
        control = {"query": "{ __typename }"}
        probe = {"query": "{ __typename @webripperUnknownDirective }"}
        try:
            cs, cd, ct = await self._gql_post(session, endpoint, proxy, control)
            ps, pd, pt = await self._gql_post(session, endpoint, proxy, probe)
        except Exception as exc:
            self._log(f"Stack trace probe error: {exc}"); return
        m = STACK_TRACE_PATTERN.search(pt or "")
        if m and not STACK_TRACE_PATTERN.search(ct or ""):
            self._add_finding(Finding(
                severity=Severity.MEDIUM, category="graphql",
                title="GraphQL Verbose Stack Trace Error Disclosure",
                description=f"{endpoint} returned a server stack trace / internal file path "
                            "in a GraphQL error response, disclosing implementation details.",
                url=endpoint, confidence="VERIFIED",
                remediation="Mask internal errors; return generic GraphQL errors without stack traces or paths.",
                metadata={"cwe": "CWE-209", "proof": _build_proof(
                    request_info={"method": "POST", "url": endpoint, "body": probe},
                    response_info={"status": ps, "body": pt[:1000]},
                    observed_delta=f"control clean (status {cs}); probe leaked: {m.group(0)[:120]}",
                    extra={"negative_control": {"request": control, "status": cs}}),
                    "proof_attached": True}))

    async def _audit_graphiql(self, session, endpoint, proxy) -> None:
        # Endpoint only: probing sibling paths would escape the audited
        # application's mount point and attribute another app's IDE to it.
        for url in [endpoint]:
            try:
                await self._pace()
                async with session.get(url, headers={"Accept": "text/html"}, proxy=proxy) as resp:
                    text = await resp.text()
                    if resp.status == 200 and "graphiql" in text.lower() and \
                            "text/html" in resp.headers.get("Content-Type", "").lower():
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

    @staticmethod
    def _selection(detail, types_info) -> str:
        if detail.get("return_kind") in ("SCALAR", "ENUM") or \
                detail.get("return_type") in ("String", "ID", "Int", "Float", "Boolean"):
            return ""
        scalars = (types_info.get("type_scalar_fields") or {}).get(detail.get("return_type") or "", [])
        pref = [s for s in scalars if s in ("id", "name", "title", "email", "username")]
        chosen = (pref + [s for s in scalars if s not in pref])[:6]
        return " { " + " ".join(chosen or ["__typename"]) + " }"

    @staticmethod
    def _arg_literal(arg_type, value=None) -> Optional[str]:
        if arg_type in ("String", "ID"):
            return json.dumps("1" if value is None else value)
        if arg_type == "Int":
            return "1"
        if arg_type == "Float":
            return "1.0"
        if arg_type == "Boolean":
            return "true"
        return None

    def _field_query(self, detail, types_info, overrides=None):
        overrides = overrides or {}
        parts = []
        for a in detail.get("args") or []:
            lit = self._arg_literal(a.get("type"), overrides.get(a["name"]))
            if lit is None:
                return None
            parts.append(f"{a['name']}: {lit}")
        argstr = f"({', '.join(parts)})" if parts else ""
        return f"{{ {detail['name']}{argstr}{self._selection(detail, types_info)} }}"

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
        async with aiohttp.ClientSession(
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
            aiohttp.ClientSession(
                trace_configs=aiohttp_trace_configs(),
                timeout=iso_timeout,
                connector=lab_connector(),
                headers=hdrs_a,
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as sess_a,
            aiohttp.ClientSession(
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
