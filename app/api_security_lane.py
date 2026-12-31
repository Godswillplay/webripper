"""api_security specialist lane (Wave 1 promotion of the web scanner).

Provided-data analysis of API contracts and configuration: OpenAPI /
AsyncAPI / WSDL / gRPC proto, schema-vs-live endpoint lists (shadow /
zombie), an auth matrix (role x endpoint, expected vs observed), API
key lifecycle, webhook signature, rate-limit, GraphQL/gRPC/WebSocket,
CORS, error-handling, pagination and upload configuration.

The offline analysis connects to nothing; the optional live
discovery mode at the end of this module performs bounded read-only
GETs of conventional schema/shadow locations behind the shared
live-specialist rails (allowlist, authorized + approval, dry-run
default, kill switch, audit; no credentials ever sent, no schema
operation invoked).  Findings are tier ``observed`` (seen
in provided contract/config), except auth-matrix differentials which
are tier ``simulated`` (modelled from the supplied matrix).  Provided
data never earns VERIFIED.  Sample-response exposure reuses
:func:`app.scanners.api_security.analyze_json_exposure` -- the live
scanner keeps owning live probing; this lane owns contracts/config.
Secret-looking values are never copied into evidence or metadata.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .models import Finding, ScanResult, Severity
from .scanners.api_security import analyze_json_exposure

_MAX_ITEMS = 5000
_MAX_FILES = 200
_MAX_FILE_BYTES = 2 * 1024 * 1024
_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_WRITE_METHODS = {"post", "put", "patch", "delete"}
_AUTH_PATH = re.compile(
    r"/(?:auth|login|signin|signup|register|token|oauth|otp|mfa|"
    r"password[-_/]?(?:reset|forgot)|forgot|verify|callback)(?:/|$)",
    re.IGNORECASE)
_SENSITIVE_PATH = re.compile(
    r"(?:admin|internal|debug|export|billing|payment|invoice|payroll|"
    r"users?|accounts?|customers?|orders?|settings|config|secrets?|"
    r"keys?|tokens?|reports?|audit|impersonat)", re.IGNORECASE)
_PRIVILEGED_FIELDS = {
    "role", "roles", "isadmin", "admin", "isstaff", "staff",
    "issuperuser", "superuser", "permissions", "permission",
    "accountbalance", "balance", "creditlimit", "verified",
    "isverified", "emailverified", "ownerid", "userid", "tenantid",
    "organizationid", "orgid", "plan", "subscriptiontier", "discount",
    "price", "total", "approved", "status",
}
# status/price/total are only mass-assignment risks with write semantics
# on a user-ish resource; handled by caller context below.
_STRONG_PRIVILEGED = _PRIVILEGED_FIELDS - {"status", "price", "total"}
_EXPOSURE_FIELD = re.compile(
    r"(?i)^(password|passwd|pwd|password_?hash|hash|salt|secret|"
    r"api_?key|private_?key|access_?token|refresh_?token|"
    r"session_?token|reset_?token|totp_?secret|mfa_?secret|"
    r"client_?secret|ssn|social_?security|tax_?id|national_?id|"
    r"passport|credit_?card|card_?number|cvv|cvc|iban|"
    r"bank_?account|routing_?number|internal_?notes|admin_?notes)$")
_SECRET_VALUE = re.compile(
    r"(?i)([\w-]*(?:password|secret|token|api[_-]?key|private[_-]?key|"
    r"credential)[\w-]*\s*[:=]\s*)(\S+)")


def _redact(text: Any, limit: int = 500) -> str:
    clean = _SECRET_VALUE.sub(
        lambda m: m.group(1) + "[redacted sha256:"
        + hashlib.sha256(m.group(2).encode()).hexdigest()[:8]
        + f" len={len(m.group(2))}]", str(text or ""))
    return clean[:limit]


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)[:_MAX_ITEMS]
    return [value]


def _dicts(value: Any) -> List[Dict[str, Any]]:
    return [v for v in _as_list(value) if isinstance(v, dict)]


def _first(data: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]
    return None


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes", "enabled", "required", "on",
                   "allow", "allowed"):
            return True
        if low in ("false", "0", "no", "disabled", "off", "deny",
                   "denied", "none"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _norm_field(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


# check_id -> (cwe, owasp api top10)
_CATALOG: Dict[str, Tuple[str, str]] = {
    "unauthenticated_sensitive_operation": ("CWE-306", "API2:2023"),
    "unauthenticated_write_operation": ("CWE-306", "API2:2023"),
    "bola_differential": ("CWE-639", "API1:2023"),
    "bfla_differential": ("CWE-862", "API5:2023"),
    "auth_matrix_anonymous_access": ("CWE-862", "API2:2023"),
    "mass_assignment_privileged_field": ("CWE-915", "API3:2023"),
    "excessive_data_exposure_field": ("CWE-213", "API3:2023"),
    "bulk_pii_exposure": ("CWE-359", "API3:2023"),
    "no_rate_limit_auth": ("CWE-307", "API4:2023"),
    "no_rate_limit_expensive": ("CWE-770", "API4:2023"),
    "api_key_in_url": ("CWE-598", "API2:2023"),
    "api_key_no_expiry": ("CWE-613", "API2:2023"),
    "api_key_broad_scope": ("CWE-862", "API5:2023"),
    "api_key_low_entropy": ("CWE-338", "API2:2023"),
    "webhook_no_signature": ("CWE-347", "API8:2023"),
    "webhook_no_timestamp": ("CWE-294", "API8:2023"),
    "webhook_weak_signature": ("CWE-327", "API8:2023"),
    "shadow_endpoint": ("CWE-1059", "API9:2023"),
    "zombie_version": ("CWE-1059", "API9:2023"),
    "graphql_introspection_enabled": ("CWE-200", "API8:2023"),
    "graphql_batching_enabled": ("CWE-770", "API4:2023"),
    "graphql_unbounded_query": ("CWE-770", "API4:2023"),
    "grpc_reflection_enabled": ("CWE-200", "API8:2023"),
    "grpc_plaintext": ("CWE-319", "API8:2023"),
    "grpc_unauthenticated_method": ("CWE-306", "API2:2023"),
    "websocket_no_auth": ("CWE-306", "API2:2023"),
    "websocket_origin_not_validated": ("CWE-1385", "API8:2023"),
    "cors_wildcard_credentials": ("CWE-942", "API8:2023"),
    "verbose_errors": ("CWE-209", "API8:2023"),
    "missing_pagination_limit": ("CWE-770", "API4:2023"),
    "file_upload_unrestricted": ("CWE-434", "API4:2023"),
    "plaintext_http_server": ("CWE-319", "API8:2023"),
    "basic_auth_weak": ("CWE-522", "API2:2023"),
    "asyncapi_unauthenticated_channel": ("CWE-306", "API2:2023"),
    "wsdl_no_security": ("CWE-306", "API2:2023"),
    "proto_sensitive_field": ("CWE-213", "API3:2023"),
    "token_excessive_lifetime": ("CWE-613", "API2:2023"),
    "jwt_none_algorithm": ("CWE-347", "API2:2023"),
    "no_request_size_limit": ("CWE-770", "API4:2023"),
}


class _Collector:
    def __init__(self, source: str) -> None:
        self.source = source
        self.findings: List[Finding] = []
        self._seen = set()

    def add(self, check: str, severity: Severity, title: str,
            description: str, *, subject: str = "",
            tier: str = "observed", confidence: str = "LIKELY",
            remediation: str = "", evidence: str = "") -> None:
        check_id = f"api_security.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        cwe, owasp = _CATALOG.get(check, ("", ""))
        self.findings.append(Finding(
            severity=severity, category="api_security", title=title,
            description=description,
            evidence=_redact(evidence or f"{subject} ({self.source})"),
            remediation=remediation, confidence=confidence, tier=tier,
            metadata={"check_id": check_id, "kind": check_id,
                      "lane": "api_security", "tier": tier,
                      "source": self.source, "subject": subject,
                      "cwe": cwe, "owasp": owasp}))


# ---------------------------------------------------------------------------
# Contract parsing
# ---------------------------------------------------------------------------

@dataclass
class _Operation:
    method: str
    path: str
    security: Optional[list]      # None = inherit/absent, [] = explicit none
    deprecated: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)
    parameters: List[Dict[str, Any]] = field(default_factory=list)


def _parse_text(text: str) -> Optional[Any]:
    stripped = text.strip()
    if not stripped:
        return None
    if stripped.startswith(("{", "[")):
        try:
            return json.loads(stripped)
        except (ValueError, RecursionError):
            return None
    try:
        from .templates.yaml_loader import load_yaml
        parsed = load_yaml(text)
        return parsed if isinstance(parsed, (dict, list)) else None
    except Exception:
        return None


def _resolve_ref(spec: Any, node: Any,
                 seen: Tuple[str, ...] = ()) -> Any:
    """Resolve a local ``#/`` JSON-pointer $ref (cycle-safe).

    External refs are never fetched (offline lane); they stay
    unresolved and simply contribute no fields.
    """
    if not isinstance(node, dict) or not isinstance(spec, dict):
        return node
    ref = node.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/") \
            or ref in seen or len(seen) > 8:
        return node
    target: Any = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(target, dict) and part in target:
            target = target[part]
        else:
            return node
    if not isinstance(target, dict):
        return node
    merged = dict(target)
    # sibling keys (readOnly, description, ...) override the target
    for key, value in node.items():
        if key != "$ref":
            merged[key] = value
    return _resolve_ref(spec, merged, seen + (ref,))


def _schema_properties(schema: Any, depth: int = 0,
                       spec: Any = None,
                       seen: Tuple[str, ...] = ()) -> List[Tuple[str, Dict]]:
    """(field, subschema) pairs, following $ref/items/allOf/oneOf/anyOf."""
    if depth > 8 or not isinstance(schema, dict):
        return []
    if isinstance(schema.get("$ref"), str):
        ref = schema["$ref"]
        if ref in seen:
            return []
        schema = _resolve_ref(spec, schema)
        if not isinstance(schema, dict):
            return []
        seen = seen + (ref,)
    out: List[Tuple[str, Dict]] = []
    props = schema.get("properties")
    if isinstance(props, dict):
        for name, sub in list(props.items())[:_MAX_ITEMS]:
            resolved = _resolve_ref(spec, sub) \
                if isinstance(sub, dict) else {}
            out.append((str(name),
                        resolved if isinstance(resolved, dict) else {}))
            out.extend(_schema_properties(sub, depth + 1, spec, seen))
    for key in ("items", "additionalProperties"):
        out.extend(_schema_properties(schema.get(key), depth + 1,
                                      spec, seen))
    for key in ("allOf", "oneOf", "anyOf"):
        for sub in _dicts(schema.get(key)):
            out.extend(_schema_properties(sub, depth + 1, spec, seen))
    return out


def _content_schemas(container: Any,
                     spec: Any = None) -> List[Dict[str, Any]]:
    schemas: List[Dict[str, Any]] = []
    container = _resolve_ref(spec, container)
    if not isinstance(container, dict):
        return schemas
    content = container.get("content")
    if isinstance(content, dict):
        for media in content.values():
            media = _resolve_ref(spec, media)
            if isinstance(media, dict) and isinstance(
                    media.get("schema"), dict):
                schemas.append(media["schema"])
    if isinstance(container.get("schema"), dict):
        schemas.append(container["schema"])
    return schemas


def _effective_security(value: Any) -> Optional[list]:
    """Normalise a security requirement list.

    ``[]`` and a list containing an empty requirement object ``{}``
    both mean anonymous access is allowed (OpenAPI optional auth);
    both normalise to ``[]`` so callers see "explicitly none".
    """
    if not isinstance(value, list):
        return None
    if not value or any(isinstance(req, dict) and not req
                        for req in value):
        return []
    return value


def _operations(spec: Dict[str, Any]) -> List[_Operation]:
    ops: List[_Operation] = []
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return ops
    global_security = spec.get("security")
    for path, item in list(paths.items())[:_MAX_ITEMS]:
        item = _resolve_ref(spec, item)
        if not isinstance(item, dict):
            continue
        path_params = [_resolve_ref(spec, p)
                       for p in _dicts(item.get("parameters"))]
        for method in _METHODS:
            op = _resolve_ref(spec, item.get(method))
            if not isinstance(op, dict):
                continue
            if "security" in op:
                security = _effective_security(op["security"])
                if security is None:
                    security = []
            elif isinstance(global_security, list):
                security = _effective_security(global_security)
            else:
                security = None
            params = list(path_params)
            seen_params = {(str(p.get("name") or ""),
                            str(p.get("in") or ""))
                           for p in params if isinstance(p, dict)}
            for param in _dicts(op.get("parameters")):
                param = _resolve_ref(spec, param)
                key = (str(param.get("name") or ""),
                       str(param.get("in") or ""))
                if key not in seen_params:
                    params.append(param)
                    seen_params.add(key)
            ops.append(_Operation(
                method=method, path=str(path), security=security,
                deprecated=_bool(op.get("deprecated")) is True, raw=op,
                parameters=[p for p in params if isinstance(p, dict)]))
    return ops


def _endpoint_key(method: str, path: str) -> Tuple[str, str]:
    clean = "/" + str(path or "").strip().strip("/")
    # strip scheme/host and version prefix for schema-vs-live matching
    clean = re.sub(r"^https?://[^/]+", "", clean)
    clean = re.sub(r"^/v\d+(?=/|$)", "", clean)
    segments = []
    for seg in clean.split("/"):
        if re.fullmatch(r"\{[^}]+\}|:[A-Za-z_]\w*|\d+|[0-9a-fA-F-]{36}",
                        seg or ""):
            segments.append("{}")
        else:
            segments.append(seg.lower())
    return (str(method or "get").lower(), "/".join(segments) or "/")


def _live_endpoints(data: Dict[str, Any]) -> List[Tuple[str, str]]:
    out = []
    for entry in _as_list(_first(data, "live_endpoints", "live",
                                 "observed_endpoints")):
        if isinstance(entry, dict):
            out.append((str(entry.get("method") or "GET"),
                        str(_first(entry, "path", "url", "endpoint")
                            or "")))
        elif isinstance(entry, str):
            parts = entry.strip().split(None, 1)
            if len(parts) == 2 and parts[0].upper() in (
                    m.upper() for m in _METHODS):
                out.append((parts[0], parts[1]))
            else:
                out.append(("GET", entry))
    return [(m, p) for m, p in out if p]


# ---------------------------------------------------------------------------
# Check families
# ---------------------------------------------------------------------------

def _check_openapi(spec: Dict[str, Any], c: _Collector) -> List[_Operation]:
    ops = _operations(spec)
    servers = _dicts(spec.get("servers"))
    plaintext = False
    for server in servers:
        url = str(server.get("url") or "")
        if url.lower().startswith("http://"):
            plaintext = True
            c.add("plaintext_http_server", Severity.MEDIUM,
                  f"API server over plaintext HTTP: {url}",
                  "The contract advertises an http:// base URL; "
                  "credentials and data cross the network in clear.",
                  subject=url,
                  remediation="Serve the API over HTTPS only and "
                              "redirect/HSTS the HTTP listener.")
    schemes = {}
    components = spec.get("components")
    if isinstance(components, dict) and isinstance(
            components.get("securitySchemes"), dict):
        schemes = components["securitySchemes"]
    schemes.update(spec.get("securityDefinitions") or {})
    for name, scheme in list(schemes.items())[:_MAX_ITEMS]:
        if not isinstance(scheme, dict):
            continue
        stype = str(scheme.get("type") or "").lower()
        if stype == "apikey" and str(scheme.get("in") or "").lower() \
                == "query":
            c.add("api_key_in_url", Severity.HIGH,
                  f"API key in URL query ({name})",
                  "Keys in URLs leak via logs, proxies, browser "
                  "history and Referer headers.",
                  subject=f"scheme:{name}",
                  remediation="Move API keys to a header "
                              "(e.g. X-API-Key) over HTTPS.")
        if stype == "http" and str(scheme.get("scheme") or "").lower() \
                == "basic" and plaintext:
            c.add("basic_auth_weak", Severity.MEDIUM,
                  f"HTTP Basic auth over plaintext ({name})",
                  "Basic credentials are replayable and here travel "
                  "over an http:// server.",
                  subject=f"scheme:{name}",
                  remediation="Use bearer/OAuth over HTTPS; retire "
                              "Basic auth.")
    for op in ops:
        subject = f"{op.method.upper()} {op.path}"
        unauthenticated = op.security is not None and len(op.security) == 0
        # No security anywhere in the contract also means unauthenticated
        # for sensitive/write ops (absence capped POSSIBLE below).
        no_security_anywhere = op.security is None and not schemes
        if (unauthenticated or no_security_anywhere) \
                and not _AUTH_PATH.search(op.path):
            confidence = "LIKELY" if unauthenticated else "POSSIBLE"
            if _SENSITIVE_PATH.search(op.path):
                c.add("unauthenticated_sensitive_operation",
                      Severity.HIGH,
                      f"Unauthenticated sensitive operation: {subject}",
                      "The contract requires no authentication for a "
                      "sensitive operation.",
                      subject=subject, confidence=confidence,
                      remediation="Require authentication and "
                                  "per-object/function authorization.")
            if op.method in _WRITE_METHODS:
                c.add("unauthenticated_write_operation", Severity.HIGH,
                      f"Unauthenticated write operation: {subject}",
                      "A state-changing operation requires no "
                      "authentication in the contract.",
                      subject=subject, confidence=confidence,
                      remediation="Require authentication on every "
                                  "write operation.")
        # mass assignment: privileged fields accepted in request bodies
        request = op.raw.get("requestBody")
        for schema in _content_schemas(request, spec):
            for fname, sub in _schema_properties(schema, spec=spec):
                if _norm_field(fname) in _STRONG_PRIVILEGED \
                        and _bool(sub.get("readOnly")) is not True:
                    c.add("mass_assignment_privileged_field",
                          Severity.HIGH,
                          f"Mass-assignment field '{fname}' accepted "
                          f"by {subject}",
                          "Clients can supply a privileged field the "
                          "server should own (role/owner/balance class).",
                          subject=f"{subject}:{fname}",
                          remediation="Use explicit request DTOs; "
                                      "server-set privileged fields.")
        # excessive exposure: sensitive fields in response schemas
        responses = op.raw.get("responses")
        if isinstance(responses, dict):
            for code, response in list(responses.items())[:50]:
                if not str(code).startswith("2"):
                    continue
                for schema in _content_schemas(response, spec):
                    for fname, _sub in _schema_properties(
                            schema, spec=spec):
                        if _EXPOSURE_FIELD.match(fname):
                            c.add("excessive_data_exposure_field",
                                  Severity.HIGH,
                                  f"Sensitive field '{fname}' in "
                                  f"response of {subject}",
                                  "The response schema serializes a "
                                  "credential/regulated field to clients.",
                                  subject=f"{subject}:{fname}",
                                  remediation="Serialize via allowlist "
                                              "DTOs; never expose "
                                              "hashes/secrets/PII.")
        # pagination: explicit limit parameter without a maximum
        for param in op.parameters or _dicts(op.raw.get("parameters")):
            if str(param.get("name") or "").lower() in (
                    "limit", "page_size", "pagesize", "per_page",
                    "count", "size"):
                schema = _resolve_ref(spec, param.get("schema"))
                if not isinstance(schema, dict):
                    schema = {}
                if schema.get("maximum") is None \
                        and param.get("maximum") is None:
                    c.add("missing_pagination_limit", Severity.MEDIUM,
                          f"Unbounded pagination limit on {subject}",
                          "Clients can request arbitrarily large "
                          "pages (resource consumption / bulk scrape).",
                          subject=subject, confidence="POSSIBLE",
                          remediation="Cap page size server-side "
                                      "(maximum in schema + enforcement).")
    return ops


def _check_schema_vs_live(data: Dict[str, Any], ops: List[_Operation],
                          c: _Collector) -> None:
    schema_ops = list(ops)
    for entry in _as_list(_first(data, "schema_endpoints",
                                 "documented_endpoints")):
        if isinstance(entry, dict):
            schema_ops.append(_Operation(
                method=str(entry.get("method") or "GET").lower(),
                path=str(_first(entry, "path", "url") or ""),
                security=[]))
        elif isinstance(entry, str):
            schema_ops.append(_Operation("get", entry, []))
    live = _live_endpoints(data)
    if not live:
        return
    schema_keys = {_endpoint_key(op.method, op.path)
                   for op in schema_ops if op.path}
    deprecated_keys = {_endpoint_key(op.method, op.path)
                       for op in schema_ops if op.deprecated}
    current = str(_first(data, "current_version", "api_version") or "")
    current_num = None
    match = re.search(r"v?(\d+)", current)
    if match:
        current_num = int(match.group(1))
    for method, path in live:
        subject = f"{method.upper()} {path}"
        key = _endpoint_key(method, path)
        version = re.search(r"/v(\d+)(?:/|$)", path)
        if version and current_num is not None \
                and int(version.group(1)) < current_num:
            c.add("zombie_version", Severity.MEDIUM,
                  f"Zombie API version still live: {subject}",
                  f"Version v{version.group(1)} answers while the "
                  f"current version is v{current_num}; old versions "
                  "usually miss current auth/rate-limit fixes.",
                  subject=subject,
                  remediation="Decommission old versions or apply "
                              "current controls and a sunset date.")
        elif key in deprecated_keys:
            c.add("zombie_version", Severity.MEDIUM,
                  f"Deprecated endpoint still live: {subject}",
                  "The contract marks this operation deprecated but "
                  "it still answers live.",
                  subject=subject,
                  remediation="Remove deprecated operations on the "
                              "published sunset schedule.")
        if schema_keys and key not in schema_keys:
            c.add("shadow_endpoint", Severity.HIGH,
                  f"Shadow endpoint (live, not in schema): {subject}",
                  "A live endpoint is absent from the contract, so "
                  "it escapes contract-driven auth/rate-limit review.",
                  subject=subject,
                  remediation="Document it in the contract with "
                              "controls, or remove it.")


def _allowed(value: Any) -> Optional[bool]:
    if isinstance(value, (int, float)):
        return 200 <= value < 300
    text = str(value or "").strip().lower()
    if text in ("allow", "allowed", "200", "201", "204", "success",
                "ok", "true"):
        return True
    if text in ("deny", "denied", "401", "403", "404", "forbidden",
                "unauthorized", "false"):
        return False
    if text.isdigit():
        return 200 <= int(text) < 300
    code = re.search(r"\b([1-5]\d\d)\b", text)
    if code:  # "200 OK", "403 Forbidden", ...
        return 200 <= int(code.group(1)) < 300
    return None


def _check_auth_matrix(data: Dict[str, Any], c: _Collector) -> None:
    matrix = _first(data, "auth_matrix", "authorization_matrix",
                    "access_matrix")
    entries: List[Dict[str, Any]] = []
    if isinstance(matrix, dict):
        for role, per_path in list(matrix.items())[:_MAX_ITEMS]:
            if isinstance(per_path, dict):
                for path, cell in list(per_path.items())[:_MAX_ITEMS]:
                    if isinstance(cell, dict):
                        entries.append({"role": role, "path": path,
                                        **cell})
    else:
        entries = _dicts(matrix)
    for entry in entries:
        expected = _allowed(_first(entry, "expected", "expected_result",
                                   "should"))
        observed = _allowed(_first(entry, "observed", "observed_result",
                                   "actual", "result"))
        if expected is not False or observed is not True:
            continue
        role = str(entry.get("role") or entry.get("principal") or "?")
        method = str(entry.get("method") or "GET").upper()
        path = str(_first(entry, "path", "endpoint", "url") or "?")
        subject = f"{role} {method} {path}"
        kind = str(entry.get("check") or entry.get("type") or "").lower()
        owner = str(entry.get("object_owner") or "").lower()
        if role.lower() in ("anonymous", "anon", "unauthenticated",
                            "none", "public"):
            check, title = "auth_matrix_anonymous_access", \
                f"Anonymous access where denial expected: {method} {path}"
        elif kind == "bola" or owner in ("other", "another", "victim",
                                         "other_user"):
            check, title = "bola_differential", \
                f"BOLA differential: {role} reached another owner's " \
                f"object at {method} {path}"
        elif kind == "bfla" or "admin" in path.lower() \
                or method in ("DELETE", "PUT", "PATCH"):
            check, title = "bfla_differential", \
                f"BFLA differential: {role} reached privileged " \
                f"function {method} {path}"
        else:
            check, title = "bfla_differential", \
                f"Authorization differential: {role} allowed at " \
                f"{method} {path} where denial was expected"
        c.add(check, Severity.HIGH, title,
              "The supplied auth matrix records expected=deny but "
              "observed=allow (simulated from provided data, not a "
              "live probe by this lane).",
              subject=subject, tier="simulated",
              remediation="Enforce per-object and per-function "
                          "authorization server-side; retest the "
                          "matrix cell.")


def _check_api_keys(data: Dict[str, Any], c: _Collector) -> None:
    keys = _dicts(_first(data, "api_keys", "keys", "api_key_lifecycle"))
    config = data.get("api_key_config")
    if isinstance(config, dict):
        keys.append(config)
    for key in keys:
        name = str(key.get("name") or key.get("id") or "api-key")
        transport = str(_first(key, "transport", "location", "in")
                        or "").lower()
        if transport in ("query", "url", "query_string", "querystring"):
            c.add("api_key_in_url", Severity.HIGH,
                  f"API key transported in URL ({name})",
                  "Keys in URLs leak via logs/history/Referer.",
                  subject=f"key:{name}",
                  remediation="Header transport over HTTPS only.")
        expiry = _first(key, "expires_at", "expiry", "expires",
                        "expires_days", "ttl_days", "max_age_days")
        if "expires_at" in key or "expiry" in key or "expires" in key \
                or expiry is not None:
            if expiry is None or str(expiry).lower() in (
                    "never", "none", "null", ""):
                c.add("api_key_no_expiry", Severity.MEDIUM,
                      f"API key with no expiry ({name})",
                      "Non-expiring keys turn any leak into permanent "
                      "access.",
                      subject=f"key:{name}",
                      remediation="Expire and rotate keys on a "
                                  "bounded schedule.")
        raw_scopes = _first(key, "scopes", "scope", "permissions")
        if isinstance(raw_scopes, str):
            raw_scopes = re.split(r"[\s,;]+", raw_scopes.strip())
        scopes = [str(s).lower() for s in _as_list(raw_scopes) if str(s)]
        if any(s in ("*", "all", "admin", "full", "read_write_all")
               for s in scopes):
            c.add("api_key_broad_scope", Severity.HIGH,
                  f"API key with broad scope ({name})",
                  f"Scopes {scopes[:5]} grant more than a single "
                  "integration needs.",
                  subject=f"key:{name}",
                  remediation="Scope keys to least-privilege "
                              "resource/action pairs.")
        length = _num(_first(key, "key_length", "length"))
        entropy = _num(_first(key, "entropy_bits", "entropy"))
        if (length is not None and 0 < length < 16) or \
                (entropy is not None and 0 < entropy < 80):
            c.add("api_key_low_entropy", Severity.HIGH,
                  f"Low-entropy API key ({name})",
                  "Short/low-entropy keys are guessable offline or "
                  "online without rate limiting.",
                  subject=f"key:{name}",
                  remediation="Issue >=128-bit random keys with a "
                              "recognisable prefix and checksum.")


def _check_webhooks(data: Dict[str, Any], c: _Collector) -> None:
    for hook in _dicts(_first(data, "webhooks", "webhook_config")):
        name = str(hook.get("name") or hook.get("url") or "webhook")
        sig = hook.get("signature")
        if not isinstance(sig, dict):
            sig = hook if any(k in hook for k in (
                "signature_enabled", "algorithm", "signing")) else {}
        enabled = _bool(_first(sig, "enabled", "signature_enabled",
                               "verify", "verification"))
        if enabled is False or (sig and enabled is None
                                and _bool(hook.get("signed")) is False):
            c.add("webhook_no_signature", Severity.HIGH,
                  f"Webhook without signature verification ({name})",
                  "Anyone who learns the URL can forge events.",
                  subject=f"webhook:{name}",
                  remediation="Verify an HMAC signature over the raw "
                              "body with a per-endpoint secret.")
            continue
        if not sig:
            continue
        tolerance = _first(sig, "timestamp_tolerance_seconds",
                           "tolerance_seconds", "timestamp_tolerance",
                           "replay_window_seconds")
        if _bool(_first(sig, "timestamp_checked",
                        "timestamp_validation")) is False \
                or tolerance is None:
            c.add("webhook_no_timestamp", Severity.MEDIUM,
                  f"Webhook signature without timestamp/replay "
                  f"window ({name})",
                  "Captured signed payloads can be replayed forever.",
                  subject=f"webhook:{name}",
                  remediation="Include a signed timestamp and reject "
                              "outside a short tolerance window.")
        algorithm = str(sig.get("algorithm") or "").lower()
        weak = any(w in algorithm for w in ("md5", "sha1", "sha-1"))
        non_constant = _bool(_first(sig, "constant_time_compare",
                                    "constant_time")) is False
        if weak or non_constant:
            c.add("webhook_weak_signature", Severity.MEDIUM,
                  f"Weak webhook signature ({name})",
                  ("Weak hash algorithm. " if weak else "")
                  + ("Non-constant-time comparison. "
                     if non_constant else ""),
                  subject=f"webhook:{name}",
                  remediation="HMAC-SHA256+ with constant-time "
                              "comparison.")


def _check_rate_limits(data: Dict[str, Any], c: _Collector) -> None:
    config = _first(data, "rate_limits", "rate_limit",
                    "rate_limiting", "throttling")
    if not isinstance(config, dict):
        return
    enabled = _bool(_first(config, "enabled", "rate_limiting_enabled"))
    auth_eps = [str(p) for p in _as_list(_first(
        config, "auth_endpoints", "authentication_endpoints"))]
    expensive = [str(p) for p in _as_list(_first(
        config, "expensive_endpoints", "costly_endpoints"))]
    per_endpoint = config.get("per_endpoint")
    if isinstance(per_endpoint, dict):
        for path, cell in list(per_endpoint.items())[:_MAX_ITEMS]:
            cell_enabled = _bool(cell.get("enabled")) \
                if isinstance(cell, dict) else _bool(cell)
            if cell_enabled is False:
                if _AUTH_PATH.search(str(path)):
                    auth_eps.append(str(path))
                else:
                    expensive.append(str(path))
    if enabled is False:
        if auth_eps:
            c.add("no_rate_limit_auth", Severity.HIGH,
                  "No rate limit on authentication endpoints: "
                  + ", ".join(auth_eps[:5]),
                  "Unthrottled login/OTP/reset endpoints allow "
                  "credential stuffing and code guessing.",
                  subject="rate_limit:auth",
                  remediation="Per-IP + per-account throttling with "
                              "429/Retry-After on auth endpoints.")
        if expensive:
            c.add("no_rate_limit_expensive", Severity.MEDIUM,
                  "No rate limit on expensive endpoints: "
                  + ", ".join(expensive[:5]),
                  "Export/report/search endpoints without throttling "
                  "allow resource exhaustion and bulk scraping.",
                  subject="rate_limit:expensive",
                  remediation="Bound expensive operations per "
                              "principal with quotas.")
        if not auth_eps and not expensive:
            c.add("no_rate_limit_auth", Severity.MEDIUM,
                  "Rate limiting disabled in API configuration",
                  "No throttling is configured for the API.",
                  subject="rate_limit:global", confidence="POSSIBLE",
                  remediation="Enable per-principal rate limiting, "
                              "strictest on auth endpoints.")


def _check_platform_configs(data: Dict[str, Any], c: _Collector) -> None:
    graphql = data.get("graphql")
    if isinstance(graphql, dict):
        if _bool(_first(graphql, "introspection_enabled",
                        "introspection")) is True:
            c.add("graphql_introspection_enabled", Severity.MEDIUM,
                  "GraphQL introspection enabled",
                  "Schema introspection hands attackers the full "
                  "API map in production.",
                  subject="graphql",
                  remediation="Disable introspection in production "
                              "or gate it to admin roles.")
        if _bool(_first(graphql, "batching_enabled", "batching",
                        "allow_batching")) is True:
            c.add("graphql_batching_enabled", Severity.MEDIUM,
                  "GraphQL query batching enabled",
                  "Batching multiplies brute-force/DoS throughput "
                  "per HTTP request, bypassing per-request limits.",
                  subject="graphql",
                  remediation="Disable batching or count batched "
                              "operations against rate limits.")
        _gql_bounds = [_num(_first(graphql, "max_depth",
                                   "depth_limit")),
                       _num(_first(graphql, "max_complexity",
                                   "complexity_limit"))]
        _gql_present = any(k in graphql for k in (
            "max_depth", "depth_limit", "max_complexity",
            "complexity_limit"))
        # 0 / negative disables the limit in common GraphQL servers,
        # so only a positive bound counts as bounded.
        if _gql_present and not any(
                b is not None and b > 0 for b in _gql_bounds):
            c.add("graphql_unbounded_query", Severity.MEDIUM,
                  "GraphQL depth/complexity unbounded",
                  "Deeply nested or high-complexity queries can "
                  "exhaust resolvers (resource consumption).",
                  subject="graphql",
                  remediation="Enforce depth + complexity limits "
                              "and query timeouts.")
    grpc = data.get("grpc")
    if isinstance(grpc, dict):
        if _bool(_first(grpc, "reflection_enabled", "reflection",
                        "server_reflection")) is True:
            c.add("grpc_reflection_enabled", Severity.MEDIUM,
                  "gRPC server reflection enabled",
                  "Reflection enumerates every service/method for "
                  "unauthenticated callers.",
                  subject="grpc",
                  remediation="Disable reflection in production.")
        if _bool(_first(grpc, "tls_enabled", "tls", "ssl")) is False \
                or _bool(grpc.get("plaintext")) is True:
            c.add("grpc_plaintext", Severity.HIGH,
                  "gRPC without TLS (plaintext)",
                  "RPC payloads and credentials cross in clear.",
                  subject="grpc",
                  remediation="Require TLS (mTLS for service-to-"
                              "service) on gRPC listeners.")
        for method in _dicts(grpc.get("methods")):
            if _bool(_first(method, "authenticated", "auth_required",
                            "authentication")) is False:
                name = str(method.get("name") or "method")
                c.add("grpc_unauthenticated_method", Severity.HIGH,
                      f"Unauthenticated gRPC method: {name}",
                      "The method requires no caller authentication.",
                      subject=f"grpc:{name}",
                      remediation="Authenticate/authorize every RPC "
                                  "via interceptors.")
    for ws in _dicts(_first(data, "websockets", "websocket",
                            "websocket_config")):
        path = str(ws.get("path") or ws.get("url") or "/ws")
        if _bool(_first(ws, "auth_required", "authenticated",
                        "authentication")) is False:
            c.add("websocket_no_auth", Severity.HIGH,
                  f"WebSocket without authentication: {path}",
                  "Unauthenticated socket access bypasses HTTP "
                  "auth controls on the same data.",
                  subject=f"ws:{path}",
                  remediation="Authenticate the upgrade request and "
                              "authorize subscriptions.")
        if _bool(_first(ws, "origin_validation", "validate_origin",
                        "origin_check")) is False:
            c.add("websocket_origin_not_validated", Severity.MEDIUM,
                  f"WebSocket origin not validated: {path}",
                  "Cross-site WebSocket hijacking from any origin.",
                  subject=f"ws:{path}",
                  remediation="Validate Origin against an allowlist "
                              "on upgrade.")
    cors = data.get("cors")
    if isinstance(cors, dict):
        origins = [str(o) for o in _as_list(_first(
            cors, "allowed_origins", "allow_origins", "origins",
            "access_control_allow_origin"))]
        credentials = _bool(_first(
            cors, "allow_credentials", "credentials",
            "access_control_allow_credentials")) is True
        reflect = _bool(_first(cors, "reflect_origin",
                               "reflects_origin")) is True
        if credentials and ("*" in origins or reflect):
            c.add("cors_wildcard_credentials", Severity.HIGH,
                  "CORS wildcard/reflected origin with credentials",
                  "Any site can read authenticated API responses "
                  "cross-origin.",
                  subject="cors",
                  remediation="Allowlist exact origins when "
                              "credentials are allowed; never reflect "
                              "arbitrary Origin.")
    errors = _first(data, "error_handling", "errors", "error_config")
    if isinstance(errors, dict) and (
            _bool(_first(errors, "verbose_errors", "verbose",
                         "debug")) is True
            or _bool(_first(errors, "include_stack_trace",
                            "stack_traces")) is True):
        c.add("verbose_errors", Severity.MEDIUM,
              "Verbose API errors (stack traces / internals)",
              "Error bodies disclose framework, paths and query "
              "detail that speed up exploitation.",
              subject="errors",
              remediation="Generic error codes + correlation IDs "
                          "externally; detail in server logs only.")
    pagination = data.get("pagination")
    if isinstance(pagination, dict) and (
            "max_limit" in pagination or "default_limit" in pagination
            or "max_page_size" in pagination) and \
            _first(pagination, "max_limit", "max_page_size") is None:
        c.add("missing_pagination_limit", Severity.MEDIUM,
              "No maximum pagination limit configured",
              "Clients can page arbitrarily large result sets.",
              subject="pagination", confidence="POSSIBLE",
              remediation="Server-side maximum page size.")
    upload = _first(data, "file_upload", "uploads", "upload_config")
    if isinstance(upload, dict):
        types = [str(t) for t in _as_list(_first(
            upload, "allowed_content_types", "content_types",
            "allowed_types"))]
        extensions = [str(e) for e in _as_list(_first(
            upload, "extension_allowlist", "allowed_extensions"))]
        max_size = _first(upload, "max_size_bytes", "max_bytes",
                          "size_limit_bytes")
        dangerous_ext = {".exe", ".dll", ".php", ".phtml", ".asp",
                         ".aspx", ".jsp", ".jspx", ".sh", ".bash",
                         ".bat", ".cmd", ".ps1", ".jar", ".war",
                         ".html", ".htm", ".xhtml", ".shtml"}
        dangerous = any(
            (e if e.startswith(".") else "." + e).lower()
            in dangerous_ext for e in extensions) or any(
            ty.lower() in ("application/x-msdownload",
                           "application/x-php",
                           "application/x-httpd-php",
                           "text/html") for ty in types)
        unrestricted = "*" in types or "*/*" in types or dangerous or (
            not types and not extensions)
        if unrestricted or ("max_size_bytes" in upload
                            and max_size is None):
            c.add("file_upload_unrestricted", Severity.HIGH,
                  "Unrestricted file upload configuration",
                  "Upload accepts arbitrary types and/or unbounded "
                  "size (stored-XSS/RCE/DoS surface).",
                  subject="upload",
                  remediation="Allowlist types by content sniffing, "
                              "cap size, store outside webroot with "
                              "random names.")
    limits = _first(data, "request_limits", "request_config",
                    "body_limits")
    if isinstance(limits, dict) and "max_body_bytes" in limits \
            and limits.get("max_body_bytes") is None:
        c.add("no_request_size_limit", Severity.MEDIUM,
              "No request body size limit",
              "Unbounded bodies allow memory/resource exhaustion.",
              subject="request_limits", confidence="POSSIBLE",
              remediation="Cap body size at the edge and in the app.")
    auth = _first(data, "auth_config", "authentication", "token_config")
    jwt = auth.get("jwt") if isinstance(auth, dict) else None
    if isinstance(jwt, dict):
        algorithms = [str(a).lower() for a in _as_list(
            _first(jwt, "algorithms", "algorithm", "alg",
                   "allowed_algorithms"))]
        if any(a in ("none", "null") for a in algorithms):
            c.add("jwt_none_algorithm", Severity.CRITICAL,
                  "JWT 'none' algorithm accepted/configured",
                  "Unsigned tokens can be forged by anyone.",
                  subject="jwt",
                  remediation="Pin an asymmetric algorithm and reject "
                              "none/unsigned tokens.")
        lifetime = _num(_first(jwt, "expires_in_seconds", "ttl_seconds",
                               "lifetime_seconds"))
        if lifetime is None:
            for unit, factor in (("ttl_days", 86400),
                                 ("lifetime_days", 86400),
                                 ("ttl_hours", 3600),
                                 ("lifetime_hours", 3600),
                                 ("ttl_minutes", 60)):
                value = _num(jwt.get(unit))
                if value is not None:
                    lifetime = value * factor
                    break
        if lifetime is not None and lifetime > 86400:
            c.add("token_excessive_lifetime", Severity.MEDIUM,
                  f"Access token lifetime {int(lifetime)}s (>24h)",
                  "Long-lived bearer tokens extend any leak's "
                  "useful life.",
                  subject="jwt",
                  remediation="Short access tokens + rotating "
                              "refresh tokens with reuse detection.")


def _check_asyncapi(spec: Dict[str, Any], c: _Collector) -> None:
    channels = spec.get("channels")
    if not isinstance(channels, dict):
        return
    global_security = spec.get("security")
    for name, channel in list(channels.items())[:_MAX_ITEMS]:
        if not isinstance(channel, dict):
            continue
        security = channel.get("security", global_security)
        bindings = channel.get("bindings") or {}
        unauthenticated = security is not None and len(
            security if isinstance(security, list) else []) == 0
        no_security = security is None and not bindings
        if (unauthenticated or no_security) \
                and _SENSITIVE_PATH.search(str(name)):
            c.add("asyncapi_unauthenticated_channel", Severity.HIGH,
                  f"Unauthenticated sensitive AsyncAPI channel: {name}",
                  "A sensitive event channel declares no security "
                  "requirement.",
                  subject=f"channel:{name}",
                  confidence="LIKELY" if unauthenticated else "POSSIBLE",
                  remediation="Require authenticated, authorized "
                              "publish/subscribe per channel.")


def _check_wsdl(text: str, c: _Collector) -> None:
    low = text.lower()
    if "ws-security" not in low and "wsp:policy" not in low \
            and "securitytoken" not in low \
            and "username token" not in low:
        c.add("wsdl_no_security", Severity.MEDIUM,
              "WSDL service without WS-Security policy",
              "The SOAP contract declares no message-level security "
              "(no WS-Security/policy), so authentication is at "
              "best transport-only and often absent.",
              subject="wsdl", confidence="POSSIBLE",
              remediation="Add WS-Security (or mTLS + signed "
                          "messages) and disable XXE in the SOAP "
                          "parser.")


def _check_proto(text: str, c: _Collector) -> None:
    for match in re.finditer(
            r"(?im)^\s*(?:repeated\s+|optional\s+)?\w+\s+"
            r"(password|secret|api_key|private_key|access_token)\s*=\s*\d+",
            text):
        c.add("proto_sensitive_field", Severity.MEDIUM,
              f"Sensitive field '{match.group(1)}' in proto message",
              "Credential fields in RPC messages tend to be logged "
              "and echoed; keep secrets out of payloads.",
              subject=f"proto:{match.group(1)}",
              confidence="POSSIBLE",
              remediation="Move credentials to metadata/headers "
                          "over mTLS; never echo them.")


def _check_sample_responses(data: Dict[str, Any], c: _Collector) -> None:
    for sample in _dicts(_first(data, "sample_responses", "samples",
                                "example_responses")):
        body = _first(sample, "body", "response", "payload", "data")
        path = str(sample.get("path") or sample.get("url") or "sample")
        if body is None:
            continue
        analysis = analyze_json_exposure(body)
        for fname in analysis["high_fields"] + analysis["internal_fields"]:
            c.add("excessive_data_exposure_field", Severity.HIGH,
                  f"Sensitive field '{fname}' in sample response "
                  f"from {path}",
                  "Provided sample response exposes unmasked "
                  "sensitive fields (values redacted here).",
                  subject=f"{path}:{fname}",
                  evidence=f"fields={analysis['high_fields'][:10]}")
        if analysis["bulk_pii_fields"]:
            c.add("bulk_pii_exposure", Severity.MEDIUM,
                  f"Bulk PII in list response from {path}",
                  f"{analysis['record_count']} records expose PII "
                  f"fields {analysis['bulk_pii_fields']}.",
                  subject=path,
                  remediation="Minimise list payloads; paginate and "
                              "authorize per record.")


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

@dataclass
class ApiSecurityAnalysis:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"summary": self.summary, "sources": list(self.sources),
                "errors": list(self.errors),
                "discovery": self.discovery,
                "differential": self.differential,
                "findings": [f.to_dict() for f in self.findings]}

    def to_scan_result(self, scanner_name: str = "api_security",
                       ) -> ScanResult:
        return ScanResult(
            scanner_name=scanner_name,
            description="API contract/config security analysis over "
                        "provided data (OpenAPI/AsyncAPI/WSDL/proto, "
                        "auth matrix, keys, webhooks; offline)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "discovery": self.discovery,
                      "differential": self.differential,
                      "tier": "observed"})


def _finalise(collector: _Collector, *, operations: int,
              errors: List[str], sources: List[str],
              discovery: Optional[Dict[str, Any]] = None,
              differential: Optional[Dict[str, Any]] = None,
              areas: Sequence[str] = (),
              ) -> ApiSecurityAnalysis:
    order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
             Severity.LOW: 3, Severity.INFO: 4}
    findings = sorted(collector.findings,
                      key=lambda f: (order.get(f.severity, 9),
                                     f.metadata.get("check_id", ""),
                                     f.title))
    summary = {
        "findings": len(findings),
        "operations": operations,
        "by_severity": dict(Counter(f.severity.value for f in findings)),
        "by_check": dict(sorted(Counter(
            f.metadata.get("check_id", "") for f in findings).items())),
        "by_tier": dict(Counter(f.tier for f in findings)),
        "sources": list(sources),
        "areas_present": list(areas),
        "tier": "observed",
    }
    return ApiSecurityAnalysis(findings=findings, summary=summary,
                               errors=errors, sources=sources,
                               discovery=discovery or {},
                               differential=differential or {})


def analyze_api_security(data: Any, source: str = "") -> ApiSecurityAnalysis:
    """Analyse one provided API bundle (dict or raw contract text).

    Dict keys (all optional): ``openapi``/``swagger``, ``asyncapi``,
    ``wsdl`` (text), ``proto`` (text), ``live_endpoints`` +
    ``current_version``, ``auth_matrix``, ``api_keys``, ``webhooks``,
    ``rate_limits``, ``graphql``, ``grpc``, ``websockets``, ``cors``,
    ``error_handling``, ``pagination``, ``file_upload``,
    ``request_limits``, ``auth_config``, ``sample_responses``,
    ``api_corpus`` (service snapshots) + ``traffic`` (gateway
    aggregates) for Wave 15 corpus discovery, and
    ``baseline_snapshot`` + ``current_snapshot`` for the snapshot
    differential.  A bare OpenAPI/AsyncAPI document (dict or JSON/YAML text), WSDL
    XML, or proto text is also accepted directly.
    """
    source = source or "provided"
    collector = _Collector(source)
    errors: List[str] = []
    operations = 0
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    areas: List[str] = []
    try:
        if isinstance(data, (bytes, bytearray)):
            data = bytes(data).decode("utf-8", "ignore")
        if isinstance(data, str):
            text = data
            parsed = _parse_text(text)
            if isinstance(parsed, dict):
                data = parsed
            elif "<definitions" in text or "wsdl" in text.lower()[:2000] \
                    and "<" in text:
                _check_wsdl(text, collector)
                return _finalise(collector, operations=0, errors=errors,
                                 sources=[source])
            elif "syntax" in text[:200] and "proto" in text[:200] \
                    or re.search(r"(?m)^\s*service\s+\w+\s*\{", text):
                _check_proto(text, collector)
                return _finalise(collector, operations=0, errors=errors,
                                 sources=[source])
            else:
                if text.strip():
                    errors.append(f"{source}: unrecognised API input")
                return _finalise(collector, operations=0, errors=errors,
                                 sources=[source])
        if isinstance(data, list):
            data = {"api_corpus": data}
        if not isinstance(data, dict):
            if data is not None:
                errors.append(f"{source}: expected an object or "
                              "contract text")
            return _finalise(collector, operations=0, errors=errors,
                             sources=[source])
        if isinstance(data.get("api_security"), dict):
            data = data["api_security"]
        # Bare contract documents.
        if isinstance(data.get("openapi"), str) \
                or isinstance(data.get("swagger"), str):
            bundle: Dict[str, Any] = {"openapi": data}
        elif "asyncapi" in data and "channels" in data:
            bundle = {"asyncapi": data}
        else:
            bundle = data
        ops: List[_Operation] = []
        spec = _first(bundle, "openapi", "swagger", "spec")
        if isinstance(spec, str):
            spec = _parse_text(spec)
        if isinstance(spec, dict):
            ops = _check_openapi(spec, collector)
            operations += len(ops)
        async_spec = bundle.get("asyncapi")
        if isinstance(async_spec, str):
            async_spec = _parse_text(async_spec)
        if isinstance(async_spec, dict):
            _check_asyncapi(async_spec, collector)
        wsdl = bundle.get("wsdl")
        if isinstance(wsdl, str) and wsdl.strip():
            _check_wsdl(wsdl, collector)
        elif isinstance(wsdl, dict) and _bool(
                wsdl.get("ws_security")) is False:
            _check_wsdl("", collector)
        proto = _first(bundle, "proto", "protobuf", "grpc_proto")
        if isinstance(proto, str) and proto.strip():
            _check_proto(proto, collector)
        _check_schema_vs_live(bundle, ops, collector)
        _check_auth_matrix(bundle, collector)
        _check_api_keys(bundle, collector)
        _check_webhooks(bundle, collector)
        _check_rate_limits(bundle, collector)
        _check_platform_configs(bundle, collector)
        _check_sample_responses(bundle, collector)
        # Wave 15 D4: corpus discovery + snapshot differential
        # (app.api_diff, corpus-seeded offline, nothing probed).
        corpus = None
        for key in ("api_corpus", "service_corpus", "corpus",
                    "services"):
            if bundle.get(key):
                corpus = bundle[key]
                break
        traffic = _first(bundle, "traffic", "gateway_traffic",
                         "access_log", "traffic_aggregates") or []
        if corpus is not None or traffic:
            areas.append("discovery")
            found, discovery = discover_api_corpus(
                corpus if corpus is not None else [],
                traffic=traffic if isinstance(traffic, list)
                else [traffic],
                known_clients=_as_list(bundle.get("known_clients")),
                owned_hosts=_as_list(bundle.get("owned_hosts")))
            for finding in found:
                key = (finding.metadata.get("check_id"),
                       finding.metadata.get("subject")
                       or finding.title)
                if key not in collector._seen:
                    collector._seen.add(key)
                    collector.findings.append(finding)
        baseline = bundle.get("baseline_snapshot") or \
            bundle.get("snapshot_baseline")
        current = bundle.get("current_snapshot") or \
            bundle.get("snapshot_current")
        if baseline is not None and current is not None:
            areas.append("differential")
            found, differential = analyze_api_differential(
                baseline, current)
            for finding in found:
                key = (finding.metadata.get("check_id"),
                       finding.metadata.get("subject")
                       or finding.title)
                if key not in collector._seen:
                    collector._seen.add(key)
                    collector.findings.append(finding)
    except Exception as exc:  # malformed input must never crash the lane
        errors.append(f"{source}: {type(exc).__name__}: {exc}")
    return _finalise(collector, operations=operations, errors=errors,
                     sources=[source], discovery=discovery,
                     differential=differential, areas=areas)


def discover_api_corpus(corpus, *, traffic=(), known_clients=(),
                        owned_hosts=()):
    """Corpus discovery over service snapshots + traffic (app.api_diff)."""
    from .api_diff import discover_api_corpus as _discover
    return _discover(corpus, traffic=traffic,
                     known_clients=known_clients,
                     owned_hosts=owned_hosts)


def analyze_api_differential(baseline, current):
    """Snapshot differential between two API corpora (app.api_diff)."""
    from .api_diff import analyze_api_differential as _diff
    return _diff(baseline, current)


def analyze_api_security_paths(paths: Sequence[str],
                               ) -> ApiSecurityAnalysis:
    """Analyse contract/config files (or directories of them)."""
    files: List[Path] = []
    errors: List[str] = []
    suffixes = {".json", ".yaml", ".yml", ".xml", ".wsdl", ".proto",
                ".txt"}
    for raw in paths or []:
        path = Path(str(raw))
        if path.is_dir():
            files.extend(sorted(
                f for f in path.rglob("*")
                if f.is_file() and f.suffix.lower() in suffixes))
        elif path.is_file():
            files.append(path)
        else:
            errors.append(f"{raw}: not found")
    merged = _Collector("paths")
    operations = 0
    sources: List[str] = []
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    areas: List[str] = []
    for file_path in files[:_MAX_FILES]:
        try:
            if file_path.stat().st_size > _MAX_FILE_BYTES:
                errors.append(f"{file_path}: exceeds "
                              f"{_MAX_FILE_BYTES} bytes, skipped")
                continue
            text = file_path.read_text(encoding="utf-8",
                                       errors="ignore")
        except OSError as exc:
            errors.append(f"{file_path}: {exc}")
            continue
        analysis = analyze_api_security(text, source=str(file_path))
        errors.extend(analysis.errors)
        discovery = discovery or analysis.discovery
        differential = differential or analysis.differential
        for area in analysis.summary.get("areas_present", []):
            if area not in areas:
                areas.append(area)
        operations += int(analysis.summary.get("operations", 0) or 0)
        sources.append(str(file_path))
        for finding in analysis.findings:
            key = (finding.metadata.get("check_id"),
                   finding.metadata.get("subject") or finding.title)
            if key not in merged._seen:
                merged._seen.add(key)
                merged.findings.append(finding)
    return _finalise(merged, operations=operations, errors=errors,
                     sources=sources, discovery=discovery,
                     differential=differential, areas=areas)


class ApiSecurityLaneScanner:
    """Scanner wrapper: reads ``api_security_paths`` from settings.

    Registry/CLI/worker/report wiring is the parent's integration
    step; this class is the lane entry point it wires to.
    """

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None,
                 recon: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "api_security"

    @property
    def description(self) -> str:
        return ("API contract/config security over provided data "
                "(OpenAPI/AsyncAPI/WSDL/proto, auth matrix, keys, "
                "webhooks; offline)")

    def scan(self) -> ScanResult:
        started = time.time()
        paths = [str(p) for p in
                 (getattr(self._settings, "api_security_paths", [])
                  or [])]
        live_targets = [str(t) for t in
                        (getattr(self._settings,
                                 "live_api_security_targets", []) or [])
                        if str(t or "").strip()]
        if not paths and not live_targets:
            return ScanResult(scanner_name="api_security",
                              description=self.description,
                              scan_time=time.time() - started,
                              metadata={"enabled": False})
        if paths:
            result = analyze_api_security_paths(paths).to_scan_result(
                scanner_name="api_security")
        else:
            result = ScanResult(scanner_name="api_security",
                                description=self.description,
                                metadata={"summary": {"findings": 0},
                                          "sources": [], "errors": [],
                                          "tier": "observed"})
        result.description = self.description
        live_meta: Dict[str, Any] = {}
        if live_targets:
            from .live_specialists import (LiveCheckContext,
                                           live_denied_metadata)
            live_ctx = LiveCheckContext.from_settings(self._settings)
            try:
                live_result = analyze_api_security_live(
                    live_targets, ctx=live_ctx)
                result.findings.extend(live_result.findings)
                live_meta = live_result.metadata.get("live") or {}
            except Exception as exc:  # rails denial recorded, not a crash
                live_meta = live_denied_metadata(
                    "api_security", "live_api_security", live_targets,
                    exc, live_ctx)
        result.scan_time = time.time() - started
        result.metadata["enabled"] = True
        result.metadata["live"] = live_meta
        summary = dict(result.metadata.get("summary") or {})
        summary["findings"] = len(result.findings)
        result.metadata["summary"] = summary
        return result


# ---------------------------------------------------------------------------
# Authorized live discovery (bounded, approval-gated; see live_specialists)
#
# Read-only GETs of conventional API discovery locations on an
# operator-named base URL: schema documents, docs UIs, GraphQL roots
# and version/shadow roots.  No credentials are sent, no operation
# from a discovered schema is invoked, and no introspection query is
# posted (GET only).  Bodies are never stored: findings record
# status/markers/counts, never schema path names or payload content.
# SPA soft-404s (200 HTML everywhere) and Bearer 401s are clean.
# ---------------------------------------------------------------------------

LIVE_API_PATHS = (
    "/openapi.json", "/swagger.json", "/v3/api-docs",
    "/api/openapi.json", "/swagger-ui.html", "/api/docs",
    "/graphql", "/api/graphql",
    "/api/v0/", "/api/v1/", "/api/v2/",
    "/api/internal/", "/api/admin/", "/api/debug/",
)
_SCHEMA_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs",
                 "/api/openapi.json")
_DOCS_MARKERS = ("swagger-ui", "swaggeruibundle", "redoc", "graphiql",
                 "graphql-playground", "altair")
_SHADOW_PATHS = ("/api/v0/", "/api/internal/", "/api/admin/",
                 "/api/debug/")
_VERSION_PATHS = ("/api/v1/", "/api/v2/")


def _api_loopback(host: str) -> bool:
    host = (host or "").lower()
    return host in ("localhost", "::1") or host.startswith("127.")


def _api_cleartext(url: str) -> bool:
    from urllib.parse import urlparse
    parsed = urlparse(str(url or ""))
    return parsed.scheme.lower() == "http" and not _api_loopback(
        parsed.hostname or "")


def _api_is_json(resp) -> bool:
    ctype = resp.header("Content-Type").lower()
    text = resp.text.lstrip()
    return "json" in ctype or text[:1] in ("{", "[")


def _parse_schema(text: str) -> Optional[Dict[str, Any]]:
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    if isinstance(doc, dict) and (
            doc.get("openapi") or doc.get("swagger")) and \
            isinstance(doc.get("paths"), dict):
        return doc
    # Minimal YAML shape: openapi:/swagger: + paths: (counts only).
    if re.search(r"(?m)^(openapi|swagger)\s*:", text) and \
            re.search(r"(?m)^paths\s*:", text):
        ops = len(re.findall(
            r"(?m)^\s+(get|post|put|patch|delete|head|options)\s*:",
            text))
        return {"_yaml": True, "_operations": ops, "paths": {}}
    return None


def _schema_live_findings(checker, target: str, url: str,
                          doc: Dict[str, Any],
                          schema_count: int) -> List[Finding]:
    out: List[Finding] = []
    add = lambda *a, **k: out.append(checker.finding(*a, **k))  # noqa: E731
    paths = doc.get("paths") or {}
    operations = 0
    unsecured = 0
    sensitive = 0
    deprecated = 0
    global_security = bool(doc.get("security"))
    for path, item in list(paths.items())[:2000]:
        if not isinstance(item, dict):
            continue
        path_sensitive = bool(_SENSITIVE_PATH.search(str(path)))
        for method, op in item.items():
            if str(method).lower() not in _METHODS or \
                    not isinstance(op, dict):
                continue
            operations += 1
            if path_sensitive:
                sensitive += 1
            if op.get("deprecated"):
                deprecated += 1
            if not global_security and not op.get("security"):
                unsecured += 1
    if doc.get("_yaml"):
        operations = int(doc.get("_operations") or 0)
    add(Severity.MEDIUM, "api_security.live.schema_anonymous",
        f"API schema anonymously readable: {url}",
        "An unauthenticated GET returned the full API schema, "
        "handing attackers the operation inventory (including any "
        "undocumented/shadow operations it lists).",
        url=url, category="api_security",
        evidence=f"status=200 schema_documents={schema_count} "
                 f"operations={operations}",
        remediation="Require authentication for schema/docs in "
                    "production, or publish a redacted public schema.")
    if operations and unsecured:
        add(Severity.MEDIUM, "api_security.live.schema_no_security",
            f"Schema operations declare no security: {url}",
            "Operations carry no security requirement (and no global "
            "default); if the schema mirrors enforcement, they are "
            "reachable anonymously.",
            url=url, category="api_security", confidence="POSSIBLE",
            evidence=f"operations={operations} "
                     f"without_security={unsecured}",
            remediation="Declare and enforce authentication on every "
                        "operation (global security default).")
    servers = [str(s.get("url") or "") for s in _dicts(doc.get("servers"))]
    host = str(doc.get("host") or "")
    schemes = [str(s).lower() for s in _as_list(doc.get("schemes"))]
    if any(_api_cleartext(s) for s in servers) or \
            ("http" in schemes and host and not _api_loopback(
                host.split(":")[0])):
        add(Severity.MEDIUM, "api_security.live.schema_cleartext_server",
            f"Schema advertises cleartext HTTP server: {url}",
            "Clients generated from this schema will send requests "
            "(and credentials) over plain HTTP.",
            url=url, category="api_security",
            evidence=f"servers={len(servers)} cleartext>=1",
            remediation="Advertise HTTPS servers only.")
    if sensitive:
        add(Severity.MEDIUM,
            "api_security.live.schema_sensitive_operations",
            f"Schema exposes sensitive operations anonymously: {url}",
            "The anonymously readable schema lists admin/internal/"
            "account-style operations (count only; names withheld).",
            url=url, category="api_security",
            evidence=f"sensitive_operations={sensitive} "
                     f"operations={operations}",
            remediation="Gate the schema and split internal "
                        "operations into a separate, authenticated "
                        "schema.")
    if deprecated:
        add(Severity.LOW,
            "api_security.live.schema_deprecated_operations",
            f"Deprecated operations still in live schema: {url}",
            "Deprecated operations remain published; zombie "
            "operations often miss current auth/validation fixes.",
            url=url, category="api_security",
            evidence=f"deprecated_operations={deprecated}",
            remediation="Remove deprecated operations or prove they "
                        "enforce current controls.")
    return out


def analyze_api_security_live(targets, ctx=None,
                              transport=None) -> ScanResult:
    """Live schema/shadow discovery for operator-named API bases.

    Bounded read-only GETs of conventional discovery locations.
    Raises on rails denial (dry-run included); scanners record that
    as ``denied``.
    """
    from .live_specialists import LiveCheckContext, LiveChecker
    ctx = ctx or LiveCheckContext()
    checker = LiveChecker("api_security", "live_api_security", ctx,
                          transport)
    planned: List[str] = []
    for raw in targets or []:
        base = str(raw or "").strip().rstrip("/")
        planned.extend(base + path for path in LIVE_API_PATHS)
    checker.prepare(list(targets or []), planned)
    started = time.time()
    findings: List[Finding] = []
    seen = set()

    def emit(new: List[Finding], target: str) -> None:
        for f in new:
            key = (f.metadata.get("check_id"), target)
            if key not in seen:
                seen.add(key)
                findings.append(f)

    for target in checker.targets:
        base = target.rstrip("/")
        schemas: List[Tuple[str, Dict[str, Any]]] = []
        shadow_live: List[str] = []
        versions_live: List[str] = []
        for path in LIVE_API_PATHS:
            url = base + path
            resp = checker.get(url)
            if resp is None:
                continue
            text = resp.text
            low = text.lower()
            # Header-level checks apply to every response.
            if resp.header("Access-Control-Allow-Origin").strip() == "*" \
                    and resp.header(
                        "Access-Control-Allow-Credentials").strip().lower() \
                    == "true":
                emit([checker.finding(
                    Severity.HIGH,
                    "api_security.live.cors_wildcard_credentials",
                    f"CORS wildcard origin with credentials: {url}",
                    "Access-Control-Allow-Origin: * combined with "
                    "Allow-Credentials: true exposes authenticated "
                    "responses cross-origin.",
                    url=url, category="api_security",
                    evidence="acao=* acac=true",
                    remediation="Reflect only allowlisted origins when "
                                "credentials are allowed.")], target)
            if resp.status == 401 and resp.header(
                    "WWW-Authenticate").strip().lower().startswith("basic"):
                emit([checker.finding(
                    Severity.MEDIUM,
                    "api_security.live.basic_auth_challenge",
                    f"HTTP Basic authentication challenge: {url}",
                    "Basic auth sends reusable passwords on every "
                    "request and has no MFA/session controls.",
                    url=url, category="api_security",
                    evidence="status=401 www-authenticate=Basic",
                    remediation="Use token-based auth (OAuth/OIDC) "
                                "instead of Basic.")], target)
            if resp.status != 200:
                continue
            if path in _SCHEMA_PATHS:
                doc = _parse_schema(text)
                if doc is not None:
                    schemas.append((url, doc))
                continue
            if path in ("/swagger-ui.html", "/api/docs"):
                if any(m in low for m in _DOCS_MARKERS):
                    emit([checker.finding(
                        Severity.MEDIUM,
                        "api_security.live.docs_ui_anonymous",
                        f"API docs UI anonymously reachable: {url}",
                        "Interactive docs (Swagger UI/Redoc/GraphiQL) "
                        "are reachable without authentication, "
                        "including try-it-out request execution.",
                        url=url, category="api_security",
                        evidence="status=200 docs-ui marker present",
                        remediation="Require authentication for docs "
                                    "UIs in production.")], target)
                continue
            if path in ("/graphql", "/api/graphql"):
                if any(m in low for m in ("graphiql",
                                          "graphql-playground")):
                    emit([checker.finding(
                        Severity.MEDIUM,
                        "api_security.live.docs_ui_anonymous",
                        f"GraphQL playground anonymously reachable: {url}",
                        "A GraphQL IDE is reachable without "
                        "authentication.",
                        url=url, category="api_security",
                        evidence="status=200 playground marker present",
                        remediation="Disable playgrounds/IDEs in "
                                    "production.")], target)
                elif _api_is_json(resp) and (
                        '"data"' in text or '"errors"' in text):
                    emit([checker.finding(
                        Severity.LOW,
                        "api_security.live.graphql_anonymous",
                        f"GraphQL endpoint answers anonymously: {url}",
                        "An unauthenticated GET reached a GraphQL "
                        "endpoint (no query was sent); verify "
                        "introspection and field-level authz are "
                        "enforced.",
                        url=url, category="api_security",
                        evidence="status=200 graphql json response",
                        remediation="Require auth and disable "
                                    "introspection in production.")],
                        target)
                continue
            # Version / shadow roots: JSON 200 only (HTML = SPA trap).
            if not _api_is_json(resp) or "<html" in low[:512]:
                continue
            if path in _SHADOW_PATHS:
                shadow_live.append(path)
            elif path in _VERSION_PATHS:
                versions_live.append(path)
        if schemas:
            url, doc = schemas[0]
            emit(_schema_live_findings(checker, target, url, doc,
                                       len(schemas)), target)
        if shadow_live:
            emit([checker.finding(
                Severity.HIGH, "api_security.live.shadow_api_anonymous",
                f"Shadow/internal API root anonymously readable: {base}",
                "Internal/admin/debug or v0 API roots answer "
                "unauthenticated GETs with JSON; shadow surfaces "
                "typically bypass current auth/rate-limit controls.",
                url=base + shadow_live[0], category="api_security",
                evidence=f"shadow_roots_live={len(shadow_live)}",
                remediation="Remove or authenticate internal/shadow "
                            "API roots; inventory them in the schema "
                            "governance process.")], target)
        if versions_live:
            emit([checker.finding(
                Severity.LOW, "api_security.live.version_root_anonymous",
                f"Versioned API root anonymously readable: {base}",
                "Version roots answer unauthenticated GETs; confirm "
                "only intended discovery data is exposed.",
                url=base + versions_live[0], category="api_security",
                evidence=f"version_roots_live={len(versions_live)}",
                remediation="Require auth or return minimal discovery "
                            "data.")], target)
            if "/api/v1/" in versions_live and "/api/v2/" in versions_live:
                emit([checker.finding(
                    Severity.MEDIUM,
                    "api_security.live.legacy_version_live",
                    f"Legacy API version still live beside current: {base}",
                    "Both v1 and v2 roots answer; zombie versions "
                    "often miss current security fixes.",
                    url=base + "/api/v1/", category="api_security",
                    evidence="v1 and v2 roots both live",
                    remediation="Sunset legacy versions or prove "
                                "parity of security controls.")], target)
    return ScanResult(
        scanner_name="api_security",
        description="Authorized live API schema/shadow discovery "
                    "(read-only GET, observed tier)",
        scan_time=time.time() - started, findings=findings,
        metadata={"tier": "observed", "live": checker.metadata()})
