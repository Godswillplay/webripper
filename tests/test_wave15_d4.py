"""Wave 15: api_security D4 (corpus discovery + snapshot differential).

Offline, synthetic service snapshots / gateway-traffic aggregates only.
Discovery is corpus-seeded: it finds relationships inside supplied API
contracts, credential/client registries and traffic aggregates, never
crawls or probes an API.  Provided data never earns VERIFIED.
"""
from __future__ import annotations

import json


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _svc(name="shop", **over):
    svc = {
        "name": name, "family": name.split("-")[0], "version": 2,
        "environment": "prod", "owner": "commerce",
        "visibility": "public",
        "servers": [f"https://api.{name}.example"],
        "operations": [
            {"method": "GET", "path": "/orders/{id}",
             "auth_required": True, "response_fields": ["id", "total"]},
            {"method": "POST", "path": "/orders",
             "auth_required": True, "request_fields": ["item"]},
            {"method": "GET", "path": "/users/{id}",
             "auth_required": True, "deprecated": True},
        ],
        "auth": {"type": "oauth2", "token_ttl_seconds": 3600},
        "rate_limits": {"enabled": True, "limit": 100,
                        "window_seconds": 60},
        "cors": {"allowed_origins": ["https://app.example"],
                 "allow_credentials": False},
        "graphql": {"introspection_enabled": False, "max_depth": 10},
        "pagination": {"max_limit": 100},
        "file_upload": {"allowed_content_types": ["image/png"],
                        "max_size_bytes": 1_000_000},
        "error_handling": {"verbose_errors": False},
        "request_limits": {"max_body_bytes": 1_000_000},
        "webhooks": [{"name": "order-events",
                      "url": "https://hooks.example/orders",
                      "signature": {"enabled": True,
                                    "timestamp_checked": True,
                                    "algorithm": "hmac-sha256"}}],
        "api_keys": [{"name": "web-key", "client_id": "web-client",
                      "key_hash": "aa" * 32, "scopes": ["orders:read"],
                      "expires_at": "2027-01-01",
                      "last_used_days_ago": 1, "active": True}],
        "known_clients": ["web-client", "partner"],
    }
    svc.update(over)
    return svc


def _traffic(**over):
    rec = {"method": "GET", "path": "/orders/123",
           "host": "api.shop.example", "service": "shop", "version": 2,
           "client_id": "web-client", "authenticated": True,
           "auth_type": "bearer", "scheme": "https", "status": 200,
           "count": 100}
    rec.update(over)
    return rec


DISCOVERY_CHECKS = {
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
}

DIFF_CHECKS = {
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
}


def _discovery_corpus():
    shop = _svc(operations=[
        {"method": "GET", "path": "/orders/{id}", "auth_required": True},
        {"method": "POST", "path": "/orders", "auth_required": True},
        {"method": "GET", "path": "/users/{id}", "auth_required": True,
         "deprecated": True},
        {"method": "GET", "path": "/internal/metrics",
         "auth_required": True},
    ], api_keys=[
        {"name": "web-key", "client_id": "web-client",
         "key_hash": "aa" * 32, "scopes": ["orders:read"],
         "expires_at": "2027-01-01", "last_used_days_ago": 1,
         "active": True},
        {"name": "partner-key", "client_id": "partner",
         "key_hash": "bb" * 32, "scopes": ["admin"],
         "expires_at": "2027-01-01", "last_used_days_ago": 2,
         "active": True},
        {"name": "old-key", "client_id": "web-client",
         "key_hash": "cc" * 32, "scopes": ["orders:read"],
         "expires_at": "2027-01-01", "last_used_days_ago": 400,
         "active": True},
    ])
    shop_v1 = _svc(name="shop-v1", version=1, api_keys=[],
                   operations=[{"method": "GET", "path": "/orders/{id}",
                                "auth_required": True}])
    billing = _svc(name="billing", owner="finance", operations=[
        {"method": "GET", "path": "/invoices", "auth_required": True}],
        api_keys=[{"name": "billing-key", "client_id": "web-client",
                   "key_hash": "aa" * 32, "scopes": ["invoices:read"],
                   "expires_at": "2027-01-01",
                   "last_used_days_ago": 1, "active": True}])
    staging = _svc(name="shop-staging", environment="staging",
                   operations=[], api_keys=[
                       {"name": "staging-key", "client_id": "web-client",
                        "key_hash": "aa" * 32, "scopes": ["orders:read"],
                        "expires_at": "2027-01-01",
                        "last_used_days_ago": 1, "active": True}])
    legacy = _svc(name="legacy", owner="platform", operations=[
        {"method": "GET", "path": "/orders/{id}",
         "auth_required": False}], api_keys=[])
    portal = _svc(name="portal", owner="platform",
                  servers=["https://api.internal.example"],
                  operations=[{"method": "GET", "path": "/catalog",
                               "auth_required": True}], api_keys=[])
    traffic = [
        _traffic(),
        _traffic(path="/admin/export", client_id="",
                 authenticated=False, auth_type="none", count=5),
        _traffic(path="/users/9", count=30),
        _traffic(path="/orders/55", version=1, count=40),
        _traffic(path="/invoices", host="api.billing.example",
                 service="billing", client_id="mystery-client"),
        _traffic(client_id="partner", count=10),
        _traffic(auth_type="basic", count=3),
        _traffic(host="api.evil.example", count=3),
        _traffic(scheme="http", count=3),
    ]
    return [shop, shop_v1, billing, staging, legacy, portal], traffic


def test_discovery_corpus_graph():
    from app.api_security_lane import discover_api_corpus

    corpus, traffic = _discovery_corpus()
    findings, inventory = discover_api_corpus(corpus, traffic=traffic)
    assert DISCOVERY_CHECKS <= _ids(findings), (
        DISCOVERY_CHECKS - _ids(findings))
    assert "corpus-seeded" in inventory["discovery_scope"]
    assert inventory["intel_version"]
    assert "shop" in inventory["services"]
    assert all(f.tier == "observed" for f in findings)
    assert all(f.confidence != "VERIFIED" for f in findings)
    # credential fingerprints never leak in full
    assert "aa" * 32 not in json.dumps(
        [f.to_dict() for f in findings])


def test_discovery_clean_and_traps_silent():
    from app.api_security_lane import discover_api_corpus

    shop = _svc(api_keys=[
        {"name": "web-key", "client_id": "web-client",
         "key_hash": "aa" * 32, "scopes": ["orders:read"],
         "expires_at": "2027-01-01", "last_used_days_ago": 1,
         "active": True},
        {"name": "partner-key", "client_id": "partner",
         "key_hash": "bb" * 32, "scopes": ["orders:write"],
         "expires_at": "2027-01-01", "last_used_days_ago": 2,
         "active": True},
        {"name": "revoked-key", "client_id": "web-client",
         "key_hash": "dd" * 32, "scopes": ["admin"],
         "last_used_days_ago": 900, "active": False,
         "revoked": True},
    ])
    # same family/owner versions sharing a credential is rotation
    # overlap, not cross-service sharing; internal service may name
    # a private host.
    shop_v1 = _svc(name="shop-v1", version=1, operations=[
        {"method": "GET", "path": "/orders/{id}",
         "auth_required": True}], api_keys=[
        {"name": "web-key", "client_id": "web-client",
         "key_hash": "aa" * 32, "scopes": ["orders:read"],
         "expires_at": "2027-01-01", "last_used_days_ago": 1,
         "active": True}])
    internal = _svc(name="ops", visibility="internal",
                    servers=["https://api.internal.example"],
                    operations=[{"method": "GET",
                                 "path": "/internal/metrics",
                                 "auth_required": True}], api_keys=[])
    traffic = [
        _traffic(),
        # public-by-design health, anonymous
        _traffic(path="/health", client_id="", authenticated=False,
                 auth_type="none"),
        # deprecated op only answering 404; zombie version 410
        _traffic(path="/users/9", status=404, count=5),
        _traffic(path="/orders/55", version=1, status=410, count=5),
        # partner actually writes, so its write scope is used
        _traffic(method="POST", path="/orders", client_id="partner"),
        # managed-gateway host suffix is known infrastructure
        _traffic(host="abc123.execute-api.amazonaws.com"),
    ]
    findings, _ = discover_api_corpus(
        [shop, shop_v1, internal], traffic=traffic)
    assert findings == [], [(f.metadata["check_id"], f.title)
                            for f in findings]


def _diff_pair():
    baseline = {"services": [_svc()], "traffic": [_traffic()]}
    current_svc = _svc(
        operations=[
            {"method": "GET", "path": "/orders/{id}",
             "auth_required": False,
             "response_fields": ["id", "total", "password_hash"]},
            {"method": "POST", "path": "/orders",
             "auth_required": True,
             "request_fields": ["item", "role"]},
            {"method": "GET", "path": "/users/{id}",
             "auth_required": True, "deprecated": True},
            {"method": "DELETE", "path": "/admin/users/{id}",
             "auth_required": False},
        ],
        servers=["https://api.shop.example",
                 "http://api.shop.example"],
        auth={"type": "api_key_query", "token_ttl_seconds": 604800},
        rate_limits={"enabled": True, "limit": 10000,
                     "window_seconds": 60},
        cors={"allowed_origins": ["*"], "allow_credentials": True},
        graphql={"introspection_enabled": True, "max_depth": None},
        pagination={"max_limit": None},
        file_upload={"allowed_content_types": ["*/*"],
                     "max_size_bytes": None},
        error_handling={"verbose_errors": True},
        request_limits={"max_body_bytes": None},
        webhooks=[{"name": "order-events",
                   "url": "https://hooks.example/orders",
                   "signature": {"enabled": False}}],
        api_keys=[{"name": "web-key", "client_id": "web-client",
                   "key_hash": "aa" * 32, "scopes": ["admin"],
                   "expires_at": "never", "active": True}],
    )
    current = {"services": [current_svc], "traffic": [
        _traffic(),
        _traffic(path="/debug/dump", count=4),
        _traffic(path="/admin/export", client_id="",
                 authenticated=False, auth_type="none", count=4),
    ]}
    return baseline, current


def test_differential_regressions():
    from app.api_security_lane import analyze_api_differential

    baseline, current = _diff_pair()
    findings, summary = analyze_api_differential(baseline, current)
    assert DIFF_CHECKS <= _ids(findings), DIFF_CHECKS - _ids(findings)
    assert summary["regressions"] == len(findings)
    assert all(f.tier == "observed" for f in findings)


def test_differential_identical_and_improvement_silent():
    from app.api_security_lane import analyze_api_differential

    baseline, current = _diff_pair()
    findings, _ = analyze_api_differential(baseline, baseline)
    assert findings == []
    # weakening -> strong is an improvement, not a regression
    findings, _ = analyze_api_differential(current, baseline)
    assert findings == [], [(f.metadata["check_id"], f.title)
                            for f in findings]


def test_bundle_keys_and_result_fields():
    from app.api_security_lane import analyze_api_security

    corpus, traffic = _discovery_corpus()
    baseline, current = _diff_pair()
    result = analyze_api_security({
        "api_corpus": corpus, "traffic": traffic,
        "baseline_snapshot": baseline,
        "current_snapshot": current,
    })
    found = _ids(result.findings)
    assert "api_security.discovery.undocumented_traffic_endpoint" \
        in found
    assert "api_security.diff.operation_auth_removed" in found
    assert {"discovery", "differential"} <= set(
        result.summary["areas_present"])
    assert result.discovery["intel_version"]
    assert result.differential["regressions"] >= 1
    payload = json.loads(json.dumps(result.to_dict()))
    assert payload["discovery"]["discovery_scope"]
    scan = result.to_scan_result()
    assert scan.metadata["differential"]["check_ids"]


# ------------------------------------------------- existing-lane misses
def test_openapi_ref_schemas_resolved():
    from app.api_security_lane import analyze_api_security

    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.example.com"}],
        "components": {
            "securitySchemes": {"b": {"type": "http",
                                      "scheme": "bearer"}},
            "schemas": {
                "UserIn": {"type": "object", "properties": {
                    "name": {"type": "string"},
                    "role": {"type": "string"}}},
                "UserOut": {"type": "object", "properties": {
                    "id": {"type": "string"},
                    "password_hash": {"type": "string"}}},
            }},
        "security": [{"b": []}],
        "paths": {"/users": {"post": {
            "requestBody": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/UserIn"}}}},
            "responses": {"200": {"content": {"application/json": {
                "schema": {"$ref":
                           "#/components/schemas/UserOut"}}}}}}}},
    }
    found = _ids(analyze_api_security({"openapi": spec}).findings)
    assert "api_security.mass_assignment_privileged_field" in found
    assert "api_security.excessive_data_exposure_field" in found


def test_optional_auth_alternative_is_unauthenticated():
    from app.api_security_lane import analyze_api_security

    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.example.com"}],
        "components": {"securitySchemes": {
            "b": {"type": "http", "scheme": "bearer"}}},
        "paths": {"/admin/users": {
            "get": {"security": [{"b": []}, {}],
                    "responses": {"200": {}}},
            "post": {"security": [{"b": []}, {}],
                     "responses": {"200": {}}}}},
    }
    found = _ids(analyze_api_security({"openapi": spec}).findings)
    assert "api_security.unauthenticated_sensitive_operation" in found
    assert "api_security.unauthenticated_write_operation" in found


def test_hard_variant_shapes():
    from app.api_security_lane import analyze_api_security

    # path-item-level pagination parameter
    spec = {"openapi": "3.0.0",
            "servers": [{"url": "https://api.example.com"}],
            "components": {"securitySchemes": {
                "b": {"type": "http", "scheme": "bearer"}}},
            "security": [{"b": []}],
            "paths": {"/users": {
                "parameters": [{"name": "limit", "in": "query",
                                "schema": {"type": "integer"}}],
                "get": {"responses": {"200": {}}}}}}
    assert "api_security.missing_pagination_limit" in _ids(
        analyze_api_security({"openapi": spec}).findings)
    # space-separated scope string
    assert "api_security.api_key_broad_scope" in _ids(
        analyze_api_security({"api_keys": [{
            "name": "k", "scopes": "admin read",
            "expires_at": "2027-01-01"}]}).findings)
    # JWT algorithm list + ttl in days
    found = _ids(analyze_api_security({"auth_config": {"jwt": {
        "algorithms": ["none", "RS256"], "ttl_days": 30}}}).findings)
    assert "api_security.jwt_none_algorithm" in found
    assert "api_security.token_excessive_lifetime" in found
    # GraphQL depth 0 / negative means unbounded in common servers
    assert "api_security.graphql_unbounded_query" in _ids(
        analyze_api_security({"graphql": {"max_depth": 0}}).findings)
    # auth-matrix observed "200 OK"
    assert "api_security.bola_differential" in _ids(
        analyze_api_security({"auth_matrix": [{
            "role": "user", "method": "GET", "path": "/users/2",
            "expected": "deny", "observed": "200 OK",
            "object_owner": "other"}]}).findings)
    # dangerous upload extensions, bounded size notwithstanding
    assert "api_security.file_upload_unrestricted" in _ids(
        analyze_api_security({"file_upload": {
            "allowed_extensions": [".exe", ".php"],
            "max_size_bytes": 1000}}).findings)


def test_catalog_and_depth_parity():
    from app.api_diff import CHECK_IDS
    from app.check_catalog import list_checks
    from app.lane_depth import LANE_DEPTH

    catalog = {c.id: c for c in list_checks()}
    for check_id in CHECK_IDS:
        assert check_id in catalog, check_id
        assert catalog[check_id].lane == "api_security"
    entry = LANE_DEPTH["api_security"]
    assert entry.rating == "D4"
    assert entry.gt_planted >= 104
    assert {"discovery", "differential", "live", "intel"} <= set(
        entry.features)


def test_mcp_listing_shows_api_d4():
    from app.mcp.server import _handle_list_specialist_lanes

    text = _handle_list_specialist_lanes({})
    line = next(l for l in text.splitlines()
                if l.startswith("api_security:"))
    assert "depth D4" in line
    assert "corpus" in line.lower()
