"""API corpus discovery + snapshot differential (Wave 15 D4 organ).

Single-contract analysis (``app.api_security_lane``) scores one API
contract/config bundle in isolation.  Dedicated API-security posture
tools also answer two cross-service questions, offline, from data the
operator already holds (contract registry exports, gateway traffic
aggregates, credential/client registries):

* **Discovery** -- given a corpus of service snapshots plus gateway
  traffic aggregates, discover the service/consumer graph inside it:
  trafficked endpoints no contract documents (shadow), deprecated
  operations and zombie versions still receiving successful traffic,
  anonymous successful traffic to sensitive operations, traffic from
  clients absent from the registry, credentials shared across
  services or across prod/non-prod environments, stale-but-active
  credentials, privileged scopes no observed traffic exercises,
  internal operations / private hosts named in a public contract,
  the same route served authenticated by one service and anonymously
  by another, deprecated auth schemes still in traffic, traffic on
  hosts no contract or owned-host list names, and cleartext traffic
  carrying credentials or sensitive data.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: operation auth removed, new unauthenticated
  sensitive operations, auth-scheme weakening, rate-limit / CORS /
  pagination / upload / body-size weakening, sensitive response or
  privileged request fields added, token lifetime growth, webhook
  signature weakening, GraphQL exposure enabled, cleartext servers
  added, API-key posture weakening, verbose errors enabled, and new
  shadow / anonymous-sensitive traffic.  Identical snapshots and
  improvements produce no findings (twin controls).

Nothing is fetched, resolved or probed; credential values are never
read (only operator-supplied hashes/fingerprints, shown truncated).
Findings are static observations (``tier="observed"``), never
VERIFIED -- traffic aggregates are provided data, not a live probe
by this lane.  Discovery is corpus-seeded offline by design: it
finds relationships inside supplied snapshots/traffic, it does not
crawl the internet or a gateway, and an endpoint/client absent from
the supplied corpus is invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from .api_security_lane import (
    _EXPOSURE_FIELD, _PRIVILEGED_FIELDS, _SENSITIVE_PATH, _as_list,
    _bool, _content_schemas, _dicts, _endpoint_key, _first,
    _norm_field, _num, _operations, _schema_properties)
from .models import Finding, Severity

API_INTEL_VERSION = "2026-12-31.1"
MAX_SERVICES = 500
MAX_TRAFFIC = 10000

CHECK_IDS: Tuple[str, ...] = (
    "api_security.discovery.undocumented_traffic_endpoint",
    "api_security.discovery.deprecated_endpoint_still_trafficked",
    "api_security.discovery.zombie_version_still_trafficked",
    "api_security.discovery.anonymous_sensitive_traffic",
    "api_security.discovery.unknown_client_traffic",
    "api_security.discovery.shared_credential_across_services",
    "api_security.discovery.credential_shared_across_environments",
    "api_security.discovery.stale_active_credential",
    "api_security.discovery.unused_privileged_scope",
    "api_security.discovery.internal_operation_in_public_contract",
    "api_security.discovery.private_host_in_public_contract",
    "api_security.discovery.route_auth_conflict",
    "api_security.discovery.deprecated_auth_in_traffic",
    "api_security.discovery.unknown_api_host_traffic",
    "api_security.discovery.cleartext_traffic",
    "api_security.diff.operation_auth_removed",
    "api_security.diff.new_unauthenticated_sensitive_operation",
    "api_security.diff.auth_scheme_weakened",
    "api_security.diff.rate_limit_weakened",
    "api_security.diff.cors_weakened",
    "api_security.diff.sensitive_response_field_added",
    "api_security.diff.privileged_request_field_added",
    "api_security.diff.pagination_limit_weakened",
    "api_security.diff.token_lifetime_increased",
    "api_security.diff.webhook_signature_weakened",
    "api_security.diff.graphql_exposure_enabled",
    "api_security.diff.cleartext_server_added",
    "api_security.diff.api_key_posture_weakened",
    "api_security.diff.new_shadow_traffic_endpoint",
    "api_security.diff.new_anonymous_sensitive_traffic",
    "api_security.diff.upload_restrictions_weakened",
    "api_security.diff.verbose_errors_enabled",
    "api_security.diff.request_size_limit_weakened",
)

# Own intel: managed API-gateway host suffixes legitimately front many
# tenants, so traffic on them is not an "unknown host"; deprecated
# auth schemes that should no longer appear in successful traffic;
# public-by-design paths that are anonymous on purpose.
MANAGED_GATEWAY_SUFFIXES = (
    "execute-api.amazonaws.com", "azure-api.net",
    "apigee.net", "api.tyk.io", "kongcloud.com",
    "mashape.com", "rapidapi.com", "cloudflareworkers.com",
    "workers.dev", "run.app", "azurewebsites.net",
    "herokuapp.com", "appspot.com",
)
DEPRECATED_AUTH_TYPES = {
    "basic", "http_basic", "digest", "api_key_query",
    "apikey_query", "query_api_key", "api_key_in_url",
}
PUBLIC_PATHS = {
    "/health", "/healthz", "/ready", "/readyz", "/livez", "/ping",
    "/status/health", "/actuator/health",
}
_PRIVATE_SUFFIXES = (".internal", ".local", ".lan", ".corp",
                     ".home", ".intranet", ".private")
_AUTH_RANK = {
    "mtls": 5, "mutual_tls": 5, "oauth2": 4, "oauth": 4,
    "openid": 4, "oidc": 4, "bearer": 3, "jwt": 3,
    "api_key_header": 2, "apikey_header": 2, "api_key": 2,
    "apikey": 2, "basic": 1, "http_basic": 1, "digest": 1,
    "api_key_query": 0, "apikey_query": 0, "none": -1, "": -1,
}
_WRITE_METHODS = {"post", "put", "patch", "delete"}
_INTERNAL_SEGMENT = re.compile(
    r"/(?:internal|debug|private|_internal|admin/internal)(?:/|$)",
    re.IGNORECASE)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="api_security", title=title[:200],
        description=desc[:600], evidence=evidence[:400],
        remediation=remediation,
        confidence="LIKELY" if sev != Severity.INFO else "INFO",
        tier="observed",
        metadata={"check_id": check_id, "kind": check_id,
                  "lane": "api_security", "mode_lane": "api_security",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": subject,
                  **({"cwe": cwe} if cwe else {})})


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "") -> None:
        check_id = f"api_security.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, subject=subject))


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------

def _host_of(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        return (urlparse(text).hostname or "").lower()
    return text.split("/")[0].split(":")[0].lower()


def _path_of(value: Any) -> str:
    text = str(value or "").strip()
    if "://" in text:
        text = urlparse(text).path or "/"
    text = text.split("?")[0].split("#")[0]
    return "/" + text.strip("/") if text.strip("/") else "/"


def _version_of(value: Any, fallback_text: str = "") -> Optional[int]:
    if isinstance(value, (int, float)) and value:
        return int(value)
    match = re.search(r"v?(\d+)", str(value or ""))
    if match and str(value or "").strip():
        return int(match.group(1))
    match = re.search(r"[-_/]v(\d+)(?:$|[-_/])", fallback_text or "")
    return int(match.group(1)) if match else None


def _scopes(value: Any) -> Set[str]:
    if isinstance(value, str):
        value = re.split(r"[\s,;]+", value.strip())
    return {str(s).strip().lower() for s in _as_list(value) if str(s).strip()}


def _auth_flag(entry: Dict[str, Any]) -> Optional[bool]:
    for key in ("auth_required", "authenticated", "requires_auth",
                "auth"):
        if key in entry:
            value = entry[key]
            if isinstance(value, str):
                low = value.strip().lower()
                if low in ("none", "public", "anonymous", "false",
                            "no", "optional"):
                    return False
                if low:
                    return True
            flag = _bool(value)
            if flag is not None:
                return flag
    security = entry.get("security")
    if isinstance(security, list):
        if not security or any(isinstance(r, dict) and not r
                                for r in security):
            return False
        return True
    return None


def _fields(value: Any) -> Set[str]:
    out = set()
    for item in _as_list(value):
        if isinstance(item, dict):
            name = _first(item, "name", "field")
            if name:
                out.add(str(name))
        elif item:
            out.add(str(item))
    return out


def _spec_operations(spec: Dict[str, Any]) -> Dict[Tuple[str, str], Dict]:
    ops: Dict[Tuple[str, str], Dict] = {}
    for op in _operations(spec):
        request_fields: Set[str] = set()
        for schema in _content_schemas(op.raw.get("requestBody"), spec):
            request_fields.update(
                name for name, _ in _schema_properties(schema, spec=spec))
        response_fields: Set[str] = set()
        responses = op.raw.get("responses")
        if isinstance(responses, dict):
            for code, response in list(responses.items())[:50]:
                if str(code).startswith("2"):
                    for schema in _content_schemas(response, spec):
                        response_fields.update(
                            name for name, _ in _schema_properties(
                                schema, spec=spec))
        auth = None if op.security is None else bool(op.security)
        ops[_endpoint_key(op.method, op.path)] = {
            "method": op.method, "path": op.path, "auth": auth,
            "deprecated": op.deprecated,
            "request_fields": request_fields,
            "response_fields": response_fields}
    return ops


def _spec_auth_types(spec: Dict[str, Any]) -> List[str]:
    types: List[str] = []
    schemes: Dict[str, Any] = {}
    components = spec.get("components")
    if isinstance(components, dict) and isinstance(
            components.get("securitySchemes"), dict):
        schemes.update(components["securitySchemes"])
    if isinstance(spec.get("securityDefinitions"), dict):
        schemes.update(spec["securityDefinitions"])
    for scheme in schemes.values():
        if not isinstance(scheme, dict):
            continue
        stype = str(scheme.get("type") or "").lower()
        if stype == "oauth2":
            types.append("oauth2")
        elif stype == "openidconnect":
            types.append("oidc")
        elif stype == "http":
            types.append(str(scheme.get("scheme") or "basic").lower())
        elif stype == "apikey":
            where = str(scheme.get("in") or "header").lower()
            types.append("api_key_query" if where == "query"
                         else "api_key_header")
        elif stype:
            types.append(stype)
    return types


def _normalise_service(raw: Dict[str, Any]) -> Dict[str, Any]:
    spec = _first(raw, "openapi", "swagger", "spec", "contract")
    if isinstance(spec, str):
        from .api_security_lane import _parse_text
        spec = _parse_text(spec)
    if not isinstance(spec, dict):
        spec = {}
    # a bare OpenAPI document is its own service snapshot
    if not spec and (isinstance(raw.get("openapi"), str)
                     or isinstance(raw.get("swagger"), str)):
        spec = raw
    info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
    name = str(_first(raw, "name", "service", "id", "api")
               or info.get("title") or "api")
    family = str(_first(raw, "family", "api_family", "product")
                 or re.sub(r"[-_ ]?(v\d+|staging|stage|dev|test|qa|prod)"
                           r"$", "", name.lower()))
    version = _version_of(
        _first(raw, "version", "api_version", "major_version"),
        name)
    if version is None:
        version = _version_of(info.get("version"))
    env = str(_first(raw, "environment", "env", "stage")
              or ("staging" if re.search(r"staging|stage", name, re.I)
                  else "prod")).lower()
    visibility = str(_first(raw, "visibility", "exposure",
                            "x-visibility")
                     or spec.get("x-visibility") or "").lower()
    servers = [str(_first(s, "url", "host") or s) if isinstance(s, dict)
               else str(s)
               for s in _as_list(_first(raw, "servers", "base_urls",
                                        "hosts", "base_url", "url"))]
    servers += [str(s.get("url") or "")
                for s in _dicts(spec.get("servers"))]
    if isinstance(raw.get("host"), str):
        servers.append(raw["host"])
    servers = [s for s in servers if s]

    operations = _spec_operations(spec) if spec else {}
    for entry in _dicts(_first(raw, "operations", "endpoints",
                               "routes")):
        method = str(_first(entry, "method", "verb") or "GET").lower()
        path = _path_of(_first(entry, "path", "route", "endpoint",
                               "url") or "/")
        key = _endpoint_key(method, path)
        operations[key] = {
            "method": method, "path": path,
            "auth": _auth_flag(entry),
            "deprecated": _bool(entry.get("deprecated")) is True,
            "request_fields": _fields(_first(
                entry, "request_fields", "fields_in", "inputs")),
            "response_fields": _fields(_first(
                entry, "response_fields", "fields_out", "outputs"))}

    present: Set[str] = set()
    auth_cfg = _first(raw, "auth", "auth_config", "authentication",
                      "token_config")
    auth_types: List[str] = []
    token_ttl = None
    if isinstance(auth_cfg, dict):
        present.add("auth")
        atype = str(_first(auth_cfg, "type", "scheme", "method")
                    or "").lower()
        if atype:
            auth_types.append(atype)
        jwt = auth_cfg.get("jwt") if isinstance(
            auth_cfg.get("jwt"), dict) else auth_cfg
        token_ttl = _num(_first(jwt, "token_ttl_seconds",
                                "ttl_seconds", "expires_in_seconds",
                                "lifetime_seconds"))
        if token_ttl is None and _num(jwt.get("ttl_days")) is not None:
            token_ttl = _num(jwt.get("ttl_days")) * 86400
    elif isinstance(auth_cfg, str) and auth_cfg:
        present.add("auth")
        auth_types.append(auth_cfg.lower())
    auth_types += _spec_auth_types(spec)
    if auth_types:
        present.add("auth")

    def _cfg(*keys: str) -> Optional[Dict[str, Any]]:
        value = _first(raw, *keys)
        return value if isinstance(value, dict) else None

    rate = _cfg("rate_limits", "rate_limit", "rate_limiting",
                "throttling")
    if rate is not None:
        present.add("rate")
    cors = _cfg("cors")
    if cors is not None:
        present.add("cors")
    graphql = _cfg("graphql")
    if graphql is not None:
        present.add("graphql")
    pagination = _cfg("pagination")
    if pagination is not None:
        present.add("pagination")
    upload = _cfg("file_upload", "uploads", "upload_config")
    if upload is not None:
        present.add("upload")
    errors = _cfg("error_handling", "errors", "error_config")
    if errors is not None:
        present.add("errors")
    limits = _cfg("request_limits", "request_config", "body_limits")
    if limits is not None:
        present.add("limits")

    keys = []
    for entry in _dicts(_first(raw, "api_keys", "keys", "credentials",
                               "clients", "consumers")):
        if not any(k in entry for k in (
                "key_hash", "fingerprint", "key_fingerprint",
                "scopes", "scope", "expires_at", "expiry",
                "last_used_days_ago", "client_id", "name")):
            continue
        keys.append({
            "name": str(_first(entry, "name", "id", "client_id")
                        or "key"),
            "client_id": str(_first(entry, "client_id", "client",
                                    "consumer") or ""),
            "hash": str(_first(entry, "key_hash", "fingerprint",
                               "key_fingerprint", "hash") or "").lower(),
            "scopes": _scopes(_first(entry, "scopes", "scope",
                                     "permissions")),
            "expires": _first(entry, "expires_at", "expiry",
                              "expires"),
            "expires_present": any(k in entry for k in (
                "expires_at", "expiry", "expires")),
            "active": _bool(_first(entry, "active", "enabled"))
                      is not False
                      and _bool(entry.get("revoked")) is not True,
            "last_used_days": _num(_first(
                entry, "last_used_days_ago", "days_since_use",
                "idle_days")),
            "never_used": _bool(entry.get("never_used")) is True,
            "age_days": _num(_first(entry, "age_days",
                                    "created_days_ago")),
        })
    known_clients = {str(c.get("client_id") or c.get("name") or "")
                     if isinstance(c, dict) else str(c)
                     for c in _as_list(_first(
                         raw, "known_clients", "registered_clients"))}
    known_clients |= {k["client_id"] for k in keys if k["client_id"]}
    known_clients.discard("")

    webhooks = {}
    for hook in _dicts(_first(raw, "webhooks", "webhook_config")):
        sig = hook.get("signature") if isinstance(
            hook.get("signature"), dict) else hook
        webhooks[str(hook.get("name") or hook.get("url")
                     or "webhook")] = {
            "enabled": _bool(_first(sig, "enabled",
                                    "signature_enabled", "verify")),
            "timestamp": _bool(_first(
                sig, "timestamp_checked", "timestamp_validation")),
            "algorithm": str(sig.get("algorithm") or "").lower()}

    return {
        "name": name, "family": family.lower(), "version": version,
        "environment": env,
        "owner": str(_first(raw, "owner", "team") or "").lower(),
        "visibility": visibility, "servers": servers,
        "hosts": {_host_of(s) for s in servers if _host_of(s)},
        "operations": operations, "auth_types": auth_types,
        "token_ttl": token_ttl, "rate": rate or {}, "cors": cors or {},
        "graphql": graphql or {}, "pagination": pagination or {},
        "upload": upload or {}, "errors": errors or {},
        "limits": limits or {}, "keys": keys,
        "known_clients": known_clients, "webhooks": webhooks,
        "present": present,
    }


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    """Snapshot -> {services, traffic, known_clients, owned_hosts}."""
    services_raw: List[Dict[str, Any]] = []
    traffic_raw: List[Any] = []
    known: Set[str] = set()
    owned_hosts: Set[str] = set()
    if isinstance(data, (list, tuple)):
        services_raw = _dicts(list(data))
    elif isinstance(data, dict):
        services = _first(data, "services", "api_corpus",
                          "service_corpus", "corpus", "apis")
        if isinstance(services, list):
            services_raw = _dicts(services)
        elif isinstance(data.get("openapi"), str) \
                or isinstance(data.get("swagger"), str) \
                or any(k in data for k in ("operations", "endpoints",
                                           "name", "service")):
            services_raw = [data]
        traffic_raw = _as_list(_first(
            data, "traffic", "gateway_traffic", "access_log",
            "traffic_aggregates", "requests"))
        known = {str(c) for c in _as_list(_first(
            data, "known_clients", "registered_clients"))}
        owned_hosts = {_host_of(h) for h in _as_list(_first(
            data, "owned_hosts", "known_hosts")) if _host_of(h)}
    services = [_normalise_service(s)
                for s in services_raw[:MAX_SERVICES]]
    traffic = [_normalise_traffic(t)
               for t in traffic_raw[:MAX_TRAFFIC]
               if isinstance(t, dict)]
    return {"services": services, "traffic": traffic,
            "known_clients": known, "owned_hosts": owned_hosts}


def _normalise_traffic(entry: Dict[str, Any]) -> Dict[str, Any]:
    url = str(_first(entry, "url", "endpoint") or "")
    path = _path_of(_first(entry, "path", "route") or url or "/")
    scheme = str(entry.get("scheme") or "").lower()
    if not scheme and "://" in url:
        scheme = urlparse(url).scheme.lower()
    auth_type = str(_first(entry, "auth_type", "auth_scheme",
                           "authentication") or "").lower()
    authenticated = _bool(_first(entry, "authenticated",
                                 "auth_present"))
    if authenticated is None:
        authenticated = bool(auth_type) and auth_type not in (
            "none", "anonymous", "public")
    status = _num(_first(entry, "status", "status_code", "code"))
    count = _num(_first(entry, "count", "requests", "hits")) or 1
    version = _version_of(_first(entry, "version", "api_version"),
                          str(entry.get("service") or ""))
    if version is None:
        match = re.search(r"/v(\d+)(?:/|$)", path)
        version = int(match.group(1)) if match else None
    return {
        "method": str(_first(entry, "method", "verb")
                      or "GET").lower(),
        "path": path,
        "host": _host_of(_first(entry, "host", "hostname") or url),
        "service": str(entry.get("service") or "").lower(),
        "family": str(entry.get("family") or "").lower(),
        "version": version,
        "client_id": str(_first(entry, "client_id", "client",
                                "consumer") or ""),
        "authenticated": authenticated, "auth_type": auth_type,
        "scheme": scheme,
        "status": int(status) if status is not None else 200,
        "count": count,
    }


def _success(rec: Dict[str, Any]) -> bool:
    return 200 <= rec["status"] < 300 and rec["count"] > 0


def _public_path(path: str) -> bool:
    low = path.lower()
    return low in PUBLIC_PATHS or low.startswith("/.well-known/")


def _sensitive(path: str) -> bool:
    return bool(_SENSITIVE_PATH.search(path))


def _private_host(host: str) -> bool:
    if not host or host in ("localhost",):
        return bool(host)
    if host.endswith(_PRIVATE_SUFFIXES) or "." not in host:
        return True
    if set(host.split(".")) & {"internal", "intranet", "corp",
                               "lan", "local", "private"}:
        return True
    try:
        return ipaddress.ip_address(host).is_private or \
            ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _privileged_scope(scope: str) -> bool:
    return scope in ("*", "admin", "full", "read_write_all") or \
        scope.endswith((":admin", ":write", ":delete", ":*")) or \
        scope in ("write", "delete")


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def discover_api_corpus(corpus: Any, *, traffic: Sequence[Any] = (),
                        known_clients: Sequence[str] = (),
                        owned_hosts: Sequence[str] = (),
                        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over service snapshots + traffic.

    ``corpus`` is a list of service snapshots (or a snapshot dict
    with ``services``); ``traffic`` is gateway-traffic aggregates.
    Returns (findings, inventory).  Nothing is probed or fetched.
    """
    snap = _normalise_snapshot(corpus)
    if traffic:
        snap["traffic"] = [_normalise_traffic(t) for t in
                           list(traffic)[:MAX_TRAFFIC]
                           if isinstance(t, dict)]
    services = snap["services"]
    records = snap["traffic"]
    registry = set(snap["known_clients"]) | {str(c)
                                             for c in known_clients}
    for svc in services:
        registry |= svc["known_clients"]
    known_hosts = set(snap["owned_hosts"]) | {
        _host_of(h) for h in owned_hosts if _host_of(h)}
    for svc in services:
        known_hosts |= svc["hosts"]

    all_ops: Dict[Tuple[str, str], List[Tuple[Dict, Dict]]] = \
        defaultdict(list)
    for svc in services:
        for key, op in svc["operations"].items():
            all_ops[key].append((svc, op))
    family_versions: Dict[str, Set[int]] = defaultdict(set)
    for svc in services:
        if svc["version"]:
            family_versions[svc["family"]].add(svc["version"])
    by_name = {svc["name"].lower(): svc for svc in services}

    c = _Collector()
    for rec in records:
        if not _success(rec):
            continue
        subject = f"{rec['method'].upper()} {rec['path']}"
        key = _endpoint_key(rec["method"], rec["path"])
        matched = all_ops.get(key, [])
        if not matched and not _public_path(rec["path"]):
            c.add(Severity.HIGH, "discovery.undocumented_traffic_endpoint",
                  f"Trafficked endpoint absent from every contract: "
                  f"{subject}",
                  "Gateway traffic succeeds on an endpoint no supplied "
                  "contract documents, so it escapes contract-driven "
                  "auth/rate-limit review (shadow API).",
                  subject=subject,
                  evidence=f"count={int(rec['count'])} "
                           f"host={rec['host'] or '-'}",
                  remediation="Document it with controls or remove it.",
                  cwe="CWE-1059")
        if any(op["deprecated"] for _svc, op in matched):
            c.add(Severity.MEDIUM,
                  "discovery.deprecated_endpoint_still_trafficked",
                  f"Deprecated operation still receiving successful "
                  f"traffic: {subject}",
                  "The contract marks this operation deprecated but "
                  "traffic aggregates show successful calls, so the "
                  "sunset is not real yet.",
                  subject=subject,
                  evidence=f"count={int(rec['count'])}",
                  remediation="Migrate callers, then remove it on the "
                              "published schedule.",
                  cwe="CWE-1059")
        # zombie version: traffic pinned to an older family version
        family = rec["family"]
        if not family and rec["service"] in by_name:
            family = by_name[rec["service"]]["family"]
        if not family and matched:
            family = matched[0][0]["family"]
        versions = family_versions.get(family, set())
        if rec["version"] and versions and \
                rec["version"] < max(versions):
            c.add(Severity.MEDIUM,
                  "discovery.zombie_version_still_trafficked",
                  f"Zombie API version v{rec['version']} still "
                  f"trafficked beside v{max(versions)} ({family})",
                  "Successful traffic still lands on an old major "
                  "version, which usually misses current auth and "
                  "rate-limit fixes.",
                  subject=f"{family}:v{rec['version']}:{subject}",
                  evidence=f"count={int(rec['count'])}",
                  remediation="Sunset the old version or prove "
                              "control parity.",
                  cwe="CWE-1059")
        if not rec["authenticated"] and _sensitive(rec["path"]) \
                and not _public_path(rec["path"]):
            c.add(Severity.HIGH,
                  "discovery.anonymous_sensitive_traffic",
                  f"Anonymous successful traffic to sensitive "
                  f"operation: {subject}",
                  "Traffic aggregates record unauthenticated 2xx "
                  "calls to a sensitive operation (provided data, "
                  "not a live probe).",
                  subject=subject,
                  evidence=f"count={int(rec['count'])}",
                  remediation="Require authentication and per-object "
                              "authorization; check what was read.",
                  cwe="CWE-306")
        if registry and rec["client_id"] \
                and rec["client_id"] not in registry:
            c.add(Severity.MEDIUM, "discovery.unknown_client_traffic",
                  f"Traffic from unregistered client "
                  f"'{rec['client_id']}': {subject}",
                  "The client id in successful traffic is absent "
                  "from the supplied client/credential registry.",
                  subject=f"client:{rec['client_id']}",
                  evidence=f"count={int(rec['count'])}",
                  remediation="Register the consumer or revoke its "
                              "credential.",
                  cwe="CWE-862")
        if rec["auth_type"] in DEPRECATED_AUTH_TYPES:
            c.add(Severity.MEDIUM,
                  "discovery.deprecated_auth_in_traffic",
                  f"Deprecated auth scheme '{rec['auth_type']}' in "
                  f"successful traffic: {subject}",
                  "Basic/digest/query-string keys are replayable or "
                  "leak via logs and history; traffic shows they "
                  "are still accepted.",
                  subject=f"{rec['auth_type']}:{subject}",
                  evidence=f"count={int(rec['count'])}",
                  remediation="Migrate clients to bearer/OAuth or "
                              "header keys over HTTPS.",
                  cwe="CWE-522")
        host = rec["host"]
        if host and known_hosts and host not in known_hosts \
                and not host.endswith(MANAGED_GATEWAY_SUFFIXES) \
                and not any(host.endswith("." + ".".join(
                    known.split(".")[-2:]))
                    for known in known_hosts if "." in known) \
                and not _public_path(rec["path"]):
            c.add(Severity.MEDIUM,
                  "discovery.unknown_api_host_traffic",
                  f"API traffic on host no contract names: {host}",
                  "Successful traffic lands on a host absent from "
                  "every contract server list and the owned-host "
                  "list -- a possible shadow deployment.",
                  subject=f"host:{host}",
                  evidence=f"{subject} count={int(rec['count'])}",
                  remediation="Inventory the deployment or take it "
                              "down; add owned hosts to the corpus.",
                  cwe="CWE-1059")
        if rec["scheme"] == "http" and not _private_host(host) \
                and (rec["authenticated"] or _sensitive(rec["path"])):
            c.add(Severity.HIGH, "discovery.cleartext_traffic",
                  f"Cleartext HTTP traffic carrying credentials/data: "
                  f"{subject}",
                  "Traffic aggregates show successful http:// calls "
                  "that are authenticated or sensitive.",
                  subject=subject,
                  evidence=f"host={host or '-'} "
                           f"count={int(rec['count'])}",
                  remediation="Serve HTTPS only; redirect/HSTS and "
                              "rotate anything sent in clear.",
                  cwe="CWE-319")

    # credential graph
    by_hash: Dict[str, List[Tuple[Dict, Dict]]] = defaultdict(list)
    for svc in services:
        for key_entry in svc["keys"]:
            if len(key_entry["hash"]) >= 8:
                by_hash[key_entry["hash"]].append((svc, key_entry))
            stale = key_entry["active"] and (
                (key_entry["last_used_days"] or 0) > 180
                or (key_entry["never_used"]
                    and (key_entry["age_days"] or 0) > 180))
            if stale:
                idle = int(key_entry["last_used_days"]
                           or key_entry["age_days"] or 0)
                c.add(Severity.MEDIUM,
                      "discovery.stale_active_credential",
                      f"Active credential '{key_entry['name']}' on "
                      f"{svc['name']} unused for {idle} days",
                      "Dormant-but-active credentials are prime "
                      "targets: nobody notices their misuse.",
                      subject=f"{svc['name']}:{key_entry['name']}",
                      remediation="Revoke or rotate dormant "
                                  "credentials; alert on first use.",
                      cwe="CWE-613")
    for digest, holders in by_hash.items():
        svc_names = sorted({svc["name"] for svc, _ in holders})
        families = {svc["family"] for svc, _ in holders}
        owners = {svc["owner"] for svc, _ in holders if svc["owner"]}
        if len(svc_names) > 1 and (len(families) > 1
                                   or len(owners) > 1):
            c.add(Severity.HIGH,
                  "discovery.shared_credential_across_services",
                  f"Same credential fingerprint on unrelated "
                  f"services: {', '.join(svc_names)}",
                  "One credential unlocks several services/owners, "
                  "so a single leak crosses trust boundaries.",
                  subject=f"cred:{digest[:8]}",
                  evidence=f"fingerprint={digest[:8]}… "
                           f"services={','.join(svc_names)}",
                  remediation="Issue per-service credentials and "
                              "rotate the shared one.",
                  cwe="CWE-321")
        envs = {svc["environment"] for svc, _ in holders}
        if len(svc_names) > 1 and "prod" in envs and \
                envs - {"prod", "production"}:
            c.add(Severity.HIGH,
                  "discovery.credential_shared_across_environments",
                  f"Production credential also present in "
                  f"non-prod: {', '.join(svc_names)}",
                  "A credential shared between prod and "
                  "staging/dev means the weaker environment holds "
                  "production access.",
                  subject=f"cred-env:{digest[:8]}",
                  evidence=f"fingerprint={digest[:8]}… "
                           f"envs={','.join(sorted(envs))}",
                  remediation="Separate credentials per environment; "
                              "rotate the production one.",
                  cwe="CWE-321")

    # unused privileged scopes (consumer graph vs observed traffic)
    client_methods: Dict[str, Set[str]] = defaultdict(set)
    for rec in records:
        if _success(rec) and rec["client_id"]:
            client_methods[rec["client_id"]].add(rec["method"])
    for svc in services:
        for key_entry in svc["keys"]:
            client = key_entry["client_id"]
            privileged = sorted(s for s in key_entry["scopes"]
                                if _privileged_scope(s))
            methods = client_methods.get(client, set())
            if key_entry["active"] and privileged and methods and \
                    methods <= {"get", "head", "options"}:
                c.add(Severity.MEDIUM,
                      "discovery.unused_privileged_scope",
                      f"Client '{client}' holds privileged scope(s) "
                      f"{privileged} but traffic is read-only",
                      "Granted write/admin scope is never exercised "
                      "in the supplied traffic; it is pure blast "
                      "radius if the credential leaks.",
                      subject=f"client:{client}",
                      remediation="Down-scope the credential to the "
                                  "operations it actually calls.",
                      cwe="CWE-862")

    for svc in services:
        if svc["visibility"] == "public":
            for op in svc["operations"].values():
                if _INTERNAL_SEGMENT.search(op["path"]):
                    c.add(Severity.HIGH,
                          "discovery."
                          "internal_operation_in_public_contract",
                          f"Internal operation in public contract "
                          f"of {svc['name']}: "
                          f"{op['method'].upper()} {op['path']}",
                          "A publicly distributed contract names "
                          "internal/debug operations, advertising "
                          "surface that should stay private.",
                          subject=f"{svc['name']}:{op['method']} "
                                  f"{op['path']}",
                          remediation="Split internal operations "
                                      "into an authenticated, "
                                      "unpublished contract.",
                          cwe="CWE-200")
            for host in sorted(svc["hosts"]):
                if _private_host(host):
                    c.add(Severity.MEDIUM,
                          "discovery.private_host_in_public_contract",
                          f"Private/internal host in public contract "
                          f"of {svc['name']}: {host}",
                          "The public contract leaks internal "
                          "hostnames/addressing (and clients may be "
                          "sent somewhere unreachable or unsafe).",
                          subject=f"{svc['name']}:{host}",
                          remediation="Publish only public HTTPS "
                                      "server URLs.",
                          cwe="CWE-200")

    # route auth conflict across services (gateway shadowing)
    for (method, path), holders in all_ops.items():
        if _public_path(path):
            continue
        auth_svcs = sorted({svc["name"] for svc, op in holders
                            if op["auth"] is True})
        anon_svcs = sorted({svc["name"] for svc, op in holders
                            if op["auth"] is False})
        families = {svc["family"] for svc, _op in holders}
        if auth_svcs and anon_svcs and len(families) > 1:
            c.add(Severity.HIGH, "discovery.route_auth_conflict",
                  f"Route {method.upper()} {path} authenticated on "
                  f"{', '.join(auth_svcs)} but anonymous on "
                  f"{', '.join(anon_svcs)}",
                  "The same route is served with conflicting auth "
                  "posture by different services; whichever the "
                  "gateway picks decides the real posture.",
                  subject=f"{method} {path}",
                  remediation="Remove the anonymous route or "
                              "require auth everywhere it is served.",
                  cwe="CWE-862")

    inventory = {
        "services": sorted(svc["name"] for svc in services),
        "families": sorted({svc["family"] for svc in services}),
        "operations": sum(len(svc["operations"]) for svc in services),
        "traffic_records": len(records),
        "clients": sorted(registry),
        "hosts": sorted(known_hosts),
        "intel_version": API_INTEL_VERSION,
        "discovery_scope": (
            "corpus-seeded offline discovery over supplied service "
            "snapshots and gateway-traffic aggregates; no API, "
            "gateway or internet crawl, and endpoints/clients "
            "absent from the corpus are invisible"),
        "check_ids": sorted({f.metadata["check_id"]
                             for f in c.findings}),
    }
    return c.findings, inventory


# ---------------------------------------------------------------------------
# Differential
# ---------------------------------------------------------------------------

def _rate_per_second(rate: Dict[str, Any]) -> Optional[float]:
    limit = _num(_first(rate, "limit", "max_requests",
                        "requests_per_window", "quota"))
    if limit is None:
        per_minute = _num(_first(rate, "per_minute",
                                 "requests_per_minute", "rpm"))
        return per_minute / 60.0 if per_minute is not None else None
    window = _num(_first(rate, "window_seconds", "window",
                         "period_seconds")) or 60.0
    return limit / window if window > 0 else None


def _auth_rank(types: Sequence[str]) -> Optional[int]:
    ranks = [_AUTH_RANK[t] for t in types if t in _AUTH_RANK]
    return min(ranks) if ranks else None


def _diff_service(base: Dict[str, Any], cur: Dict[str, Any],
                  c: _Collector) -> None:
    name = cur["name"]
    base_ops, cur_ops = base["operations"], cur["operations"]
    for key, op in cur_ops.items():
        subject = f"{name}:{op['method'].upper()} {op['path']}"
        old = base_ops.get(key)
        if old is None:
            if op["auth"] is False and (
                    _sensitive(op["path"])
                    or op["method"] in _WRITE_METHODS):
                c.add(Severity.HIGH,
                      "diff.new_unauthenticated_sensitive_operation",
                      f"New unauthenticated sensitive operation: "
                      f"{subject}",
                      "An operation added since baseline requires "
                      "no authentication.",
                      subject=subject,
                      remediation="Require auth before shipping it.",
                      cwe="CWE-306")
            continue
        if old["auth"] is True and op["auth"] is False:
            c.add(Severity.HIGH, "diff.operation_auth_removed",
                  f"Authentication removed from operation: {subject}",
                  "Baseline required auth; current contract allows "
                  "anonymous access.",
                  subject=subject,
                  remediation="Restore the baseline security "
                              "requirement.",
                  cwe="CWE-306")
        added_resp = {f for f in op["response_fields"]
                      - old["response_fields"]
                      if _EXPOSURE_FIELD.match(f)}
        if added_resp:
            c.add(Severity.HIGH,
                  "diff.sensitive_response_field_added",
                  f"Sensitive response field(s) added to {subject}: "
                  f"{sorted(added_resp)}",
                  "The response schema gained credential/regulated "
                  "fields since baseline.",
                  subject=subject,
                  remediation="Serialize via allowlist DTOs.",
                  cwe="CWE-213")
        added_req = {f for f in op["request_fields"]
                     - old["request_fields"]
                     if _norm_field(f) in _PRIVILEGED_FIELDS}
        if added_req:
            c.add(Severity.HIGH,
                  "diff.privileged_request_field_added",
                  f"Privileged request field(s) added to {subject}: "
                  f"{sorted(added_req)}",
                  "Clients can now supply server-owned fields "
                  "(mass assignment) that baseline rejected.",
                  subject=subject,
                  remediation="Use explicit request DTOs.",
                  cwe="CWE-915")

    base_rank, cur_rank = _auth_rank(base["auth_types"]), \
        _auth_rank(cur["auth_types"])
    if base_rank is not None and cur_rank is not None \
            and cur_rank < base_rank:
        c.add(Severity.HIGH, "diff.auth_scheme_weakened",
              f"Auth scheme weakened on {name}: "
              f"{base['auth_types']} -> {cur['auth_types']}",
              "The weakest accepted auth scheme dropped a class "
              "since baseline.",
              subject=name,
              remediation="Restore the baseline scheme; retire "
                          "basic/query-key auth.",
              cwe="CWE-522")
    if base["token_ttl"] and cur["token_ttl"] \
            and cur["token_ttl"] > base["token_ttl"]:
        c.add(Severity.MEDIUM, "diff.token_lifetime_increased",
              f"Token lifetime increased on {name}: "
              f"{int(base['token_ttl'])}s -> "
              f"{int(cur['token_ttl'])}s",
              "Longer-lived bearer tokens extend any leak's "
              "useful life.",
              subject=name,
              remediation="Restore short lifetimes + rotating "
                          "refresh tokens.",
              cwe="CWE-613")

    if "rate" in base["present"] and "rate" in cur["present"]:
        base_enabled = _bool(_first(base["rate"], "enabled",
                                    "rate_limiting_enabled"))
        cur_enabled = _bool(_first(cur["rate"], "enabled",
                                   "rate_limiting_enabled"))
        base_rate, cur_rate = _rate_per_second(base["rate"]), \
            _rate_per_second(cur["rate"])
        if (base_enabled is not False and cur_enabled is False) or \
                (base_rate and cur_rate and cur_rate > base_rate):
            c.add(Severity.MEDIUM, "diff.rate_limit_weakened",
                  f"Rate limit weakened on {name}",
                  "Throttling was disabled or the allowed rate "
                  "rose since baseline.",
                  subject=name,
                  evidence=f"baseline={base_rate} current={cur_rate} "
                           f"enabled={cur_enabled}",
                  remediation="Restore baseline throttling, "
                              "strictest on auth endpoints.",
                  cwe="CWE-770")
    if "cors" in base["present"] and "cors" in cur["present"]:
        def _cors(cfg: Dict[str, Any]):
            origins = {str(o) for o in _as_list(_first(
                cfg, "allowed_origins", "allow_origins", "origins"))}
            creds = _bool(_first(cfg, "allow_credentials",
                                 "credentials")) is True
            reflect = _bool(_first(cfg, "reflect_origin",
                                   "reflects_origin")) is True
            return origins, creds, reflect
        b_origins, b_creds, b_reflect = _cors(base["cors"])
        c_origins, c_creds, c_reflect = _cors(cur["cors"])
        wildcard_new = "*" in c_origins and "*" not in b_origins
        reflect_new = c_reflect and not b_reflect
        creds_worse = c_creds and not b_creds and (
            "*" in c_origins or c_reflect)
        if wildcard_new or reflect_new or creds_worse:
            c.add(Severity.HIGH, "diff.cors_weakened",
                  f"CORS policy weakened on {name}",
                  "Wildcard/reflected origins or credentialed "
                  "wildcard access appeared since baseline.",
                  subject=name,
                  evidence=f"origins={sorted(c_origins)[:5]} "
                           f"credentials={c_creds} "
                           f"reflect={c_reflect}",
                  remediation="Allowlist exact origins; never "
                              "reflect with credentials.",
                  cwe="CWE-942")
    if "pagination" in base["present"] \
            and "pagination" in cur["present"]:
        b_max = _num(_first(base["pagination"], "max_limit",
                            "max_page_size"))
        c_max = _num(_first(cur["pagination"], "max_limit",
                            "max_page_size"))
        if b_max and (c_max is None or c_max > b_max):
            c.add(Severity.MEDIUM, "diff.pagination_limit_weakened",
                  f"Pagination maximum weakened on {name}: "
                  f"{int(b_max)} -> {c_max}",
                  "Clients can page larger result sets than "
                  "baseline allowed.",
                  subject=name,
                  remediation="Restore the server-side page cap.",
                  cwe="CWE-770")
    if "graphql" in base["present"] and "graphql" in cur["present"]:
        b_g, c_g = base["graphql"], cur["graphql"]
        exposed = False
        for field_name in ("introspection_enabled", "introspection",
                           "batching_enabled", "batching"):
            if _bool(b_g.get(field_name)) is not True \
                    and _bool(c_g.get(field_name)) is True:
                exposed = True
        for field_name in ("max_depth", "depth_limit",
                           "max_complexity", "complexity_limit"):
            b_val, c_val = _num(b_g.get(field_name)), \
                _num(c_g.get(field_name))
            if b_val and b_val > 0 and (
                    c_val is None and field_name in c_g
                    or c_val is not None
                    and (c_val <= 0 or c_val > b_val)):
                exposed = True
        if exposed:
            c.add(Severity.MEDIUM, "diff.graphql_exposure_enabled",
                  f"GraphQL exposure enabled on {name}",
                  "Introspection/batching was enabled or "
                  "depth/complexity limits were removed/raised "
                  "since baseline.",
                  subject=name,
                  remediation="Disable introspection/batching in "
                              "prod; restore query limits.",
                  cwe="CWE-200")
    base_http = {_host_of(s) for s in base["servers"]
                 if s.lower().startswith("http://")}
    cur_http = {_host_of(s) for s in cur["servers"]
                if s.lower().startswith("http://")
                and not _private_host(_host_of(s))}
    if cur_http - base_http:
        c.add(Severity.MEDIUM, "diff.cleartext_server_added",
              f"Cleartext HTTP server added on {name}: "
              f"{sorted(cur_http - base_http)}",
              "The contract now advertises an http:// base URL "
              "baseline did not.",
              subject=name,
              remediation="Advertise HTTPS servers only.",
              cwe="CWE-319")
    for hook_name, cur_hook in cur["webhooks"].items():
        old_hook = base["webhooks"].get(hook_name)
        if not old_hook:
            continue
        alg_rank = {"hmac-sha256": 3, "sha256": 3, "hmac-sha512": 3,
                    "sha512": 3, "hmac-sha1": 1, "sha1": 1,
                    "md5": 0, "none": 0}
        weakened = (
            (old_hook["enabled"] is True
             and cur_hook["enabled"] is False)
            or (old_hook["timestamp"] is True
                and cur_hook["timestamp"] is False)
            or (alg_rank.get(old_hook["algorithm"], 2)
                > alg_rank.get(cur_hook["algorithm"], 2)
                and cur_hook["algorithm"]))
        if weakened:
            c.add(Severity.HIGH, "diff.webhook_signature_weakened",
                  f"Webhook signature weakened on {name} "
                  f"({hook_name})",
                  "Signature verification/timestamp checking was "
                  "disabled or the algorithm downgraded since "
                  "baseline.",
                  subject=f"{name}:{hook_name}",
                  remediation="HMAC-SHA256+ with signed timestamp "
                              "and constant-time compare.",
                  cwe="CWE-347")
    base_keys = {k["name"]: k for k in base["keys"]}
    for key_entry in cur["keys"]:
        old_key = base_keys.get(key_entry["name"])
        if not old_key:
            continue
        expiry_lost = old_key["expires"] not in (None, "", "never") \
            and key_entry["expires_present"] and str(
                key_entry["expires"]).lower() in (
                    "never", "none", "null", "")
        scope_gained = {s for s in key_entry["scopes"]
                        - old_key["scopes"] if _privileged_scope(s)}
        if expiry_lost or scope_gained:
            c.add(Severity.MEDIUM, "diff.api_key_posture_weakened",
                  f"API key posture weakened on {name} "
                  f"({key_entry['name']})",
                  "The key lost its expiry and/or gained "
                  "privileged scope since baseline.",
                  subject=f"{name}:{key_entry['name']}",
                  evidence=f"expiry_lost={expiry_lost} "
                           f"scopes_gained={sorted(scope_gained)}",
                  remediation="Restore expiry and least-privilege "
                              "scopes; rotate the key.",
                  cwe="CWE-613")
    if "upload" in base["present"] and "upload" in cur["present"]:
        def _upload(cfg: Dict[str, Any]):
            types = {str(t).lower() for t in _as_list(_first(
                cfg, "allowed_content_types", "content_types",
                "allowed_types"))}
            exts = {str(e).lower() for e in _as_list(_first(
                cfg, "extension_allowlist", "allowed_extensions"))}
            size = _num(_first(cfg, "max_size_bytes", "max_bytes"))
            return types, exts, size
        b_types, b_exts, b_size = _upload(base["upload"])
        c_types, c_exts, c_size = _upload(cur["upload"])
        dangerous = {".exe", ".php", ".asp", ".aspx", ".jsp",
                     ".sh", ".html"}
        weakened = ("*" in c_types or "*/*" in c_types) and \
            not ("*" in b_types or "*/*" in b_types) \
            or bool((c_exts - b_exts) & dangerous) \
            or (b_size and (c_size is None
                            and "max_size_bytes" in cur["upload"]
                            or c_size is not None and c_size > b_size))
        if weakened:
            c.add(Severity.HIGH, "diff.upload_restrictions_weakened",
                  f"Upload restrictions weakened on {name}",
                  "Allowed types widened to wildcard/dangerous "
                  "extensions or the size cap rose/was removed.",
                  subject=name,
                  remediation="Allowlist types by content, cap "
                              "size, store outside webroot.",
                  cwe="CWE-434")
    if "errors" in base["present"] and "errors" in cur["present"]:
        def _verbose(cfg: Dict[str, Any]) -> bool:
            return _bool(_first(cfg, "verbose_errors", "verbose",
                                "debug", "include_stack_trace",
                                "stack_traces")) is True
        if _verbose(cur["errors"]) and not _verbose(base["errors"]):
            c.add(Severity.LOW, "diff.verbose_errors_enabled",
                  f"Verbose errors enabled on {name}",
                  "Stack traces/internals are now returned to "
                  "clients, unlike baseline.",
                  subject=name,
                  remediation="Generic errors + correlation IDs "
                              "externally.",
                  cwe="CWE-209")
    if "limits" in base["present"] and "limits" in cur["present"]:
        b_body = _num(_first(base["limits"], "max_body_bytes",
                             "max_bytes"))
        c_body = _num(_first(cur["limits"], "max_body_bytes",
                             "max_bytes"))
        if b_body and (c_body is None
                       and "max_body_bytes" in cur["limits"]
                       or c_body is not None and c_body > b_body):
            c.add(Severity.MEDIUM,
                  "diff.request_size_limit_weakened",
                  f"Request body limit weakened on {name}: "
                  f"{int(b_body)} -> {c_body}",
                  "Unbounded/larger bodies allow resource "
                  "exhaustion baseline prevented.",
                  subject=name,
                  remediation="Cap body size at edge and app.",
                  cwe="CWE-770")


def analyze_api_differential(baseline: Any, current: Any,
                             ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two API corpora (offline).

    Each snapshot is a service list, a ``{services, traffic}`` dict,
    a single service snapshot, or a bare OpenAPI document.
    Identical snapshots and improvements produce no findings.
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()
    base_by_name = {svc["name"].lower(): svc
                    for svc in base["services"]}
    matched_base: Set[str] = set()
    pairs: List[Tuple[Dict, Dict]] = []
    for svc in cur["services"]:
        old = base_by_name.get(svc["name"].lower())
        if old is None:
            for candidate in base["services"]:
                if candidate["family"] == svc["family"] \
                        and candidate["version"] == svc["version"] \
                        and candidate["environment"] == \
                        svc["environment"] \
                        and candidate["name"].lower() \
                        not in matched_base:
                    old = candidate
                    break
        if old is None and len(base["services"]) == 1 \
                and len(cur["services"]) == 1:
            old = base["services"][0]
        if old is not None:
            matched_base.add(old["name"].lower())
            pairs.append((old, svc))
        else:
            # brand-new service: only its unauthenticated sensitive
            # operations are regressions against an empty baseline
            empty = dict(svc, operations={}, present=set(),
                         auth_types=[], token_ttl=None, servers=[],
                         webhooks={}, keys=[])
            _diff_service(empty, svc, c)
    for old, svc in pairs:
        _diff_service(old, svc, c)

    def _traffic_sets(snap: Dict[str, Any]):
        ops = set()
        for svc in snap["services"]:
            ops.update(svc["operations"])
        shadow, anon = set(), set()
        for rec in snap["traffic"]:
            if not _success(rec) or _public_path(rec["path"]):
                continue
            key = _endpoint_key(rec["method"], rec["path"])
            if key not in ops:
                shadow.add((rec["method"], rec["path"]))
            if not rec["authenticated"] and _sensitive(rec["path"]):
                anon.add((rec["method"], rec["path"]))
        return shadow, anon

    base_shadow, base_anon = _traffic_sets(base)
    cur_shadow, cur_anon = _traffic_sets(cur)
    for method, path in sorted(cur_shadow - base_shadow):
        c.add(Severity.HIGH, "diff.new_shadow_traffic_endpoint",
              f"New shadow endpoint in traffic: "
              f"{method.upper()} {path}",
              "Successful traffic to an undocumented endpoint "
              "appeared since baseline.",
              subject=f"{method.upper()} {path}",
              remediation="Document with controls or remove it.",
              cwe="CWE-1059")
    for method, path in sorted(cur_anon - base_anon):
        c.add(Severity.HIGH, "diff.new_anonymous_sensitive_traffic",
              f"New anonymous sensitive traffic: "
              f"{method.upper()} {path}",
              "Unauthenticated successful calls to a sensitive "
              "operation appeared since baseline.",
              subject=f"{method.upper()} {path}",
              remediation="Require auth; audit what was accessed.",
              cwe="CWE-306")

    summary = {
        "regressions": len(c.findings),
        "services_compared": len(pairs),
        "baseline_services": sorted(s["name"]
                                    for s in base["services"]),
        "current_services": sorted(s["name"]
                                   for s in cur["services"]),
        "intel_version": API_INTEL_VERSION,
        "differential_scope": (
            "offline snapshot differential over supplied contracts/"
            "config/traffic aggregates; identical snapshots and "
            "improvements are silent, provided data is never "
            "VERIFIED"),
        "check_ids": sorted({f.metadata["check_id"]
                             for f in c.findings}),
    }
    return c.findings, summary
