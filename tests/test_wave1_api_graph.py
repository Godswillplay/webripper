"""Wave 1: graph engine v1, api_security specialist lane, ADCS + AD paths.

Ground truth is written from the planted issues, by check_id.  Local
fixtures only; every secret below is fake and must never survive into
finding text (redaction assertions at the end).
"""
from __future__ import annotations

import json

from app.models import Severity

FAKE_SECRET = "sk-live-FAKEFAKEFAKE1234567890"


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _non_info(findings):
    return [f for f in findings if f.severity != Severity.INFO]


# ---------------------------------------------------------------------------
# Graph engine
# ---------------------------------------------------------------------------

def _sample_graph():
    from app.graph_engine import Graph
    g = Graph()
    for nid, ntype in [("alice", "user"), ("helpdesk", "group"),
                       ("svc", "user"), ("ws01", "computer"),
                       ("Domain Admins", "group"), ("isolated", "user")]:
        g.add_node(nid, type=ntype, label=nid)
    g.add_edge("alice", "helpdesk", "MemberOf", citation="grp.json:1")
    g.add_edge("helpdesk", "svc", "GenericAll", citation="acl.json:2")
    g.add_edge("svc", "Domain Admins", "MemberOf", citation="grp.json:3")
    g.add_edge("alice", "ws01", "AdminTo", citation="la.json:4")
    g.add_edge("ws01", "svc", "HasSession", citation="sess.json:5")
    return g


def test_graph_engine_paths_reachability_choke_rendering():
    g = _sample_graph()
    paths = g.shortest_paths("alice", ["Domain Admins"])
    assert paths and paths[0].length == 3
    assert all(p.length == 3 for p in paths)
    via_helpdesk = [p for p in paths if p.nodes[1] == "helpdesk"]
    assert via_helpdesk and via_helpdesk[0].nodes == (
        "alice", "helpdesk", "svc", "Domain Admins")
    assert [e.kind for e in via_helpdesk[0].edges] == [
        "MemberOf", "GenericAll", "MemberOf"]
    assert via_helpdesk[0].edges[1].citation == "acl.json:2"
    text = via_helpdesk[0].to_text()
    assert "alice" in text and "GenericAll" in text
    d = via_helpdesk[0].to_dict()
    assert d["length"] == 3 and d["steps"][0]["from"] == "alice"
    # bounded depth / count
    assert g.shortest_paths("alice", ["Domain Admins"], max_depth=2) == []
    assert len(g.shortest_paths("alice", ["Domain Admins"],
                                 max_paths=1)) == 1
    # reachability both ways
    assert "Domain Admins" in g.reachable_from("alice")
    assert "alice" in g.reachable_to("Domain Admins")
    assert g.can_reach("alice", "Domain Admins")
    assert not g.can_reach("isolated", "Domain Admins")
    assert g.shortest_paths("isolated", ["Domain Admins"]) == []
    # multi-source paths to targets (one reverse BFS)
    many = g.paths_to_targets(["Domain Admins"])
    by_src = {p.nodes[0]: p for p in many}
    assert by_src["alice"].length == 3
    assert "isolated" not in by_src and "Domain Admins" not in by_src
    # choke points: svc disconnects alice+helpdesk
    chokes = g.choke_points(["Domain Admins"])
    svc = [c for c in chokes if c["node"] == "svc"]
    assert svc and svc[0]["sources_disconnected_if_removed"] >= 2
    # deterministic
    assert [p.to_text() for p in g.paths_to_targets(["Domain Admins"])] == \
        [p.to_text() for p in g.paths_to_targets(["Domain Admins"])]


def test_graph_engine_caps_and_dedup():
    from app.graph_engine import Graph
    g = Graph(max_nodes=3, max_edges=2)
    for i in range(6):
        g.add_node(f"n{i}", type="user")
    assert len(g.nodes) == 3 and g.truncated
    g.add_edge("n0", "n1", "MemberOf")
    g.add_edge("n0", "n1", "MemberOf")  # duplicate: no growth
    g.add_edge("n1", "n2", "MemberOf")
    g.add_edge("n2", "n0", "MemberOf")  # over edge cap
    assert len(g.edges) == 2 and g.truncated
    assert g.summary()["truncated"] is True
    # self loops ignored, unknown endpoints auto-created within caps
    g2 = Graph()
    g2.add_edge("a", "a", "MemberOf")
    assert len(g2.edges) == 0
    g2.add_edge("a", "b", "GenericAll")
    assert "b" in g2.nodes


# ---------------------------------------------------------------------------
# api_security lane: planted ground truth (>=30 check_ids)
# ---------------------------------------------------------------------------

PLANTED_API = {
    "openapi": {
        "openapi": "3.0.3",
        "info": {"title": "Shop", "version": "3.0.0"},
        "servers": [{"url": "http://api.example.test/v3"}],
        "paths": {
            "/admin/users": {"get": {"operationId": "listAdminUsers",
                                     "security": []}},
            "/admin/users/{id}": {"delete": {"operationId": "delUser",
                                             "security": []}},
            "/users": {
                "get": {"operationId": "listUsers",
                        "security": [{"bearerAuth": []}],
                        "parameters": [{"name": "limit", "in": "query",
                                        "schema": {"type": "integer"}}],
                        "responses": {"200": {"description": "ok",
                            "content": {"application/json": {"schema": {
                                "type": "array", "items": {
                                    "type": "object", "properties": {
                                        "id": {"type": "integer"},
                                        "password_hash": {"type": "string"},
                                        "ssn": {"type": "string"}}}}}}}}},
                "post": {"operationId": "createUser",
                         "security": [{"bearerAuth": []}],
                         "requestBody": {"content": {"application/json": {
                             "schema": {"type": "object", "properties": {
                                 "name": {"type": "string"},
                                 "role": {"type": "string"},
                                 "is_admin": {"type": "boolean"},
                                 "account_balance": {"type": "number"}}}}}}},
            },
            "/auth/login": {"post": {"operationId": "login",
                                     "security": []}},
            "/reports/export": {"get": {"operationId": "exportAll",
                                        "security": [{"bearerAuth": []}]}},
            "/upload": {"post": {"operationId": "upload",
                                 "security": [{"bearerAuth": []}],
                                 "requestBody": {"content": {
                                     "multipart/form-data": {"schema": {
                                         "type": "object", "properties": {
                                             "file": {"type": "string",
                                                      "format": "binary"}}}}}}}},
        },
        "components": {"securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
            "apiKeyAuth": {"type": "apiKey", "in": "query",
                           "name": "api_key"},
            "basicAuth": {"type": "http", "scheme": "basic"},
        }},
    },
    "live_endpoints": [
        {"method": "GET", "path": "/v3/users"},
        {"method": "GET", "path": "/v3/internal/debug"},
        {"method": "GET", "path": "/v1/users"},
        {"method": "GET", "path": "/v3/users/{id}"},
    ],
    "current_version": "v3",
    "auth_matrix": [
        {"role": "user", "method": "GET", "path": "/users/{id}",
         "expected": "deny", "observed": "allow",
         "object_owner": "other", "check": "bola"},
        {"role": "user", "method": "DELETE", "path": "/admin/users/{id}",
         "expected": "deny", "observed": "allow", "check": "bfla"},
        {"role": "anonymous", "method": "GET", "path": "/users",
         "expected": "deny", "observed": "allow"},
    ],
    "api_keys": [
        {"name": "partner", "transport": "query", "expires_at": None,
         "scopes": ["*"], "key": FAKE_SECRET},
        {"name": "short", "transport": "header", "expires_days": 30,
         "scopes": ["read"], "key_length": 8},
    ],
    "webhooks": [
        {"name": "billing", "url": "https://hooks.example.test/billing",
         "signature": {"enabled": False}},
        {"name": "orders", "signature": {"enabled": True,
                                         "algorithm": "sha1",
                                         "timestamp_tolerance_seconds": None,
                                         "constant_time_compare": False}},
    ],
    "rate_limits": {"enabled": False, "auth_endpoints": ["/auth/login"],
                    "expensive_endpoints": ["/reports/export"]},
    "graphql": {"introspection_enabled": True, "batching_enabled": True,
                "max_depth": None, "max_complexity": None},
    "grpc": {"reflection_enabled": True, "tls_enabled": False,
             "methods": [{"name": "Admin.DeleteAll",
                          "authenticated": False}]},
    "websockets": [{"path": "/ws/chat", "auth_required": False,
                    "origin_validation": False}],
    "cors": {"allowed_origins": ["*"], "allow_credentials": True},
    "error_handling": {"verbose_errors": True,
                       "include_stack_trace": True},
    "pagination": {"default_limit": None, "max_limit": None},
    "file_upload": {"allowed_content_types": ["*"],
                    "max_size_bytes": None,
                    "extension_allowlist": []},
    "asyncapi": {"asyncapi": "2.6.0",
                 "channels": {"admin/commands": {"subscribe": {}}}},
    "wsdl": ("<definitions><binding name='b'>"
             "<soap:binding transport='http://schemas.xmlsoap.org/soap/http'/>"
             "</binding></definitions>"),
    "proto": ("syntax = \"proto3\";\nservice Admin {\n"
              "  rpc DeleteAll (Empty) returns (Empty);\n}\n"
              "message User { string password = 1; }\n"),
    "auth_config": {"jwt": {"expires_in_seconds": 2592000,
                            "algorithm": "none"}},
    "sample_responses": [
        {"path": "/users", "body": [
            {"id": 1, "email": "a@example.test", "phone": "+10000000001",
             "address": "1 Fake St"},
            {"id": 2, "email": "b@example.test", "phone": "+10000000002",
             "address": "2 Fake St"}]},
    ],
    "request_limits": {"max_body_bytes": None},
}

EXPECTED_API_CHECKS = {
    "api_security.unauthenticated_sensitive_operation",
    "api_security.unauthenticated_write_operation",
    "api_security.bola_differential",
    "api_security.bfla_differential",
    "api_security.auth_matrix_anonymous_access",
    "api_security.mass_assignment_privileged_field",
    "api_security.excessive_data_exposure_field",
    "api_security.bulk_pii_exposure",
    "api_security.no_rate_limit_auth",
    "api_security.no_rate_limit_expensive",
    "api_security.api_key_in_url",
    "api_security.api_key_no_expiry",
    "api_security.api_key_broad_scope",
    "api_security.api_key_low_entropy",
    "api_security.webhook_no_signature",
    "api_security.webhook_no_timestamp",
    "api_security.webhook_weak_signature",
    "api_security.shadow_endpoint",
    "api_security.zombie_version",
    "api_security.graphql_introspection_enabled",
    "api_security.graphql_batching_enabled",
    "api_security.graphql_unbounded_query",
    "api_security.grpc_reflection_enabled",
    "api_security.grpc_plaintext",
    "api_security.grpc_unauthenticated_method",
    "api_security.websocket_no_auth",
    "api_security.websocket_origin_not_validated",
    "api_security.cors_wildcard_credentials",
    "api_security.verbose_errors",
    "api_security.missing_pagination_limit",
    "api_security.file_upload_unrestricted",
    "api_security.plaintext_http_server",
    "api_security.basic_auth_weak",
    "api_security.asyncapi_unauthenticated_channel",
    "api_security.wsdl_no_security",
    "api_security.token_excessive_lifetime",
    "api_security.jwt_none_algorithm",
    "api_security.no_request_size_limit",
}


def test_api_lane_planted_ground_truth():
    from app.api_security_lane import analyze_api_security
    analysis = analyze_api_security(PLANTED_API, source="planted")
    found = _ids(analysis.findings)
    missing = EXPECTED_API_CHECKS - found
    assert not missing, f"missing check_ids: {sorted(missing)}"
    assert len(EXPECTED_API_CHECKS) >= 30
    # never VERIFIED from provided data; differential matrix = simulated
    assert all(f.confidence != "VERIFIED" for f in analysis.findings)
    for f in analysis.findings:
        if f.metadata["check_id"] in (
                "api_security.bola_differential",
                "api_security.bfla_differential",
                "api_security.auth_matrix_anonymous_access"):
            assert f.tier == "simulated", f.title
    result = analysis.to_scan_result()
    assert result.scanner_name == "api_security"
    assert analysis.summary["findings"] == len(analysis.findings)
    assert FAKE_SECRET not in json.dumps(
        [f.to_dict() for f in analysis.findings])


CLEAN_API = {
    "openapi": {
        "openapi": "3.0.3", "info": {"title": "Shop", "version": "3.0.0"},
        "servers": [{"url": "https://api.example.test/v3"}],
        "security": [{"bearerAuth": []}],
        "paths": {
            "/health": {"get": {"operationId": "health", "security": []}},
            "/users": {"get": {"operationId": "listUsers",
                               "parameters": [{"name": "limit", "in": "query",
                                   "schema": {"type": "integer",
                                              "maximum": 100}}],
                               "responses": {"200": {"description": "ok",
                                   "content": {"application/json": {
                                       "schema": {"type": "array", "items": {
                                           "type": "object", "properties": {
                                               "id": {"type": "integer"},
                                               "display_name": {
                                                   "type": "string"}}}}}}}}}}},
        "components": {"securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"}}},
    },
    "live_endpoints": [{"method": "GET", "path": "/v3/users"},
                       {"method": "GET", "path": "/v3/health"}],
    "current_version": "v3",
    "auth_matrix": [
        {"role": "user", "method": "GET", "path": "/users/{id}",
         "expected": "allow", "observed": "allow", "object_owner": "self"},
        {"role": "anonymous", "method": "GET", "path": "/users",
         "expected": "deny", "observed": "deny"},
    ],
    "api_keys": [{"name": "partner", "transport": "header",
                  "expires_days": 90, "scopes": ["users:read"],
                  "key_length": 40}],
    "webhooks": [{"name": "billing", "signature": {
        "enabled": True, "algorithm": "hmac-sha256",
        "timestamp_tolerance_seconds": 300,
        "constant_time_compare": True}}],
    "rate_limits": {"enabled": True, "requests_per_minute": 100},
    "graphql": {"introspection_enabled": False, "batching_enabled": False,
                "max_depth": 8, "max_complexity": 200},
    "grpc": {"reflection_enabled": False, "tls_enabled": True},
    "websockets": [{"path": "/ws/chat", "auth_required": True,
                    "origin_validation": True}],
    "cors": {"allowed_origins": ["https://app.example.test"],
             "allow_credentials": True},
    "error_handling": {"verbose_errors": False},
    "pagination": {"default_limit": 25, "max_limit": 100},
    "file_upload": {"allowed_content_types": ["image/png"],
                    "max_size_bytes": 1048576,
                    "extension_allowlist": [".png"]},
    "request_limits": {"max_body_bytes": 1048576},
}


def test_api_lane_clean_control():
    from app.api_security_lane import analyze_api_security
    analysis = analyze_api_security(CLEAN_API, source="clean")
    assert _non_info(analysis.findings) == [], [
        (f.metadata.get("check_id"), f.title)
        for f in _non_info(analysis.findings)]


def test_api_lane_traps():
    """Look-bad-but-safe shapes must not fire >= MEDIUM."""
    from app.api_security_lane import analyze_api_security
    traps = [
        # public-by-design health/status with rate limit present
        {"openapi": {"openapi": "3.0.0", "paths": {
            "/status": {"get": {"security": []}}}},
         "rate_limits": {"enabled": True}},
        # CORS wildcard WITHOUT credentials is not the credential bug
        {"cors": {"allowed_origins": ["*"], "allow_credentials": False}},
        # masked password field in sample response
        {"sample_responses": [{"path": "/me", "body": {
            "id": 1, "password": "********", "api_key": "<redacted>"}}]},
        # role field read-only in response schema only
        {"openapi": {"openapi": "3.0.0", "security": [{"b": []}], "paths": {
            "/me": {"get": {"responses": {"200": {"description": "ok",
                "content": {"application/json": {"schema": {
                    "type": "object", "properties": {
                        "role": {"type": "string", "readOnly": True}}}}}}}}}}}},
        # deprecated-but-removed version: schema-only, not live
        {"openapi": {"openapi": "3.0.0", "security": [{"b": []}],
                     "paths": {"/v1/users": {"get": {
                         "deprecated": True}}}},
         "live_endpoints": [], "current_version": "v3"},
        # webhook sha256 + timestamp, api key scoped+expiring in header
        {"webhooks": [{"name": "x", "signature": {
            "enabled": True, "algorithm": "hmac-sha256",
            "timestamp_tolerance_seconds": 300}}],
         "api_keys": [{"transport": "header", "expires_days": 30,
                       "scopes": ["read"], "key_length": 32}]},
    ]
    for i, trap in enumerate(traps):
        findings = analyze_api_security(trap).findings
        bad = [f for f in findings
               if f.severity in (Severity.CRITICAL, Severity.HIGH,
                                 Severity.MEDIUM)]
        assert bad == [], (i, [(f.metadata.get("check_id"), f.title)
                                for f in bad])


def test_api_lane_text_inputs_and_scanner(tmp_path):
    from app.api_security_lane import (ApiSecurityLaneScanner,
                                       analyze_api_security,
                                       analyze_api_security_paths)
    # raw OpenAPI JSON text
    text = json.dumps(PLANTED_API["openapi"])
    assert "api_security.unauthenticated_sensitive_operation" in _ids(
        analyze_api_security(text).findings)
    # raw proto / wsdl text
    assert "api_security.grpc_reflection_enabled" not in _ids(
        analyze_api_security(PLANTED_API["proto"]).findings)
    assert "api_security.wsdl_no_security" in _ids(
        analyze_api_security(PLANTED_API["wsdl"]).findings)
    # paths + scanner wrapper reading api_security_paths
    p = tmp_path / "api.json"
    p.write_text(json.dumps(PLANTED_API), encoding="utf-8")
    analysis = analyze_api_security_paths([str(p), str(tmp_path / "nope")])
    assert EXPECTED_API_CHECKS <= _ids(analysis.findings)
    assert analysis.errors  # missing path recorded, not raised

    class Settings:
        api_security_paths = [str(p)]
    scanner = ApiSecurityLaneScanner(None, Settings())
    result = scanner.scan()
    assert result.scanner_name == "api_security"
    assert result.findings

    class Empty:
        api_security_paths = []
    assert ApiSecurityLaneScanner(None, Empty()).scan().findings == []


def test_api_lane_malformed_no_crash():
    from app.api_security_lane import analyze_api_security
    for junk in (None, 42, "", "{not json", [], {"openapi": "x"},
                 {"paths": [1, 2]}, {"auth_matrix": "nope"},
                 {"openapi": {"paths": {"/x": "junk"}}},
                 "\x00\xff" * 100):
        analysis = analyze_api_security(junk)
        assert isinstance(analysis.findings, list)


# ---------------------------------------------------------------------------
# network_ad: ADCS + attack-path depth
# ---------------------------------------------------------------------------

PLANTED_AD = {
    "adcs": {
        "templates": [
            {"name": "UserAuth", "schema_version": 2,
             "enrollee_supplies_subject": True,
             "ekus": ["1.3.6.1.5.5.7.3.2"],
             "enrollment_permissions": [
                 {"principal": "Domain Users", "rights": ["Enroll"]}],
             "manager_approval": False, "authorized_signatures": 0},
            {"name": "AnyPurpose", "schema_version": 2,
             "ekus": ["2.5.29.37.0"],
             "enrollment_permissions": [
                 {"principal": "Authenticated Users",
                  "rights": ["Enroll"]}]},
            {"name": "AgentCert", "schema_version": 2,
             "ekus": ["1.3.6.1.4.1.311.20.2.1"],
             "enrollment_permissions": [
                 {"principal": "Domain Users", "rights": ["Enroll"]}]},
            {"name": "WeakAcl", "schema_version": 2,
             "ekus": ["1.3.6.1.5.5.7.3.1"],
             "acl": [{"principal": "Domain Users",
                      "rights": ["WriteDacl"]}],
             "enrollment_permissions": [
                 {"principal": "CORP\\PKI-Admins", "rights": ["Enroll"]}]},
            {"name": "OidLink", "schema_version": 2,
             "ekus": ["1.3.6.1.5.5.7.3.2"],
             "issuance_policies": [{"oid": "1.3.6.1.4.1.999.1",
                                    "oid_group_link": "Domain Admins"}],
             "enrollment_permissions": [
                 {"principal": "Domain Users", "rights": ["Enroll"]}]},
            {"name": "LegacyV1", "schema_version": 1,
             "enrollee_supplies_subject": True,
             "ekus": ["1.3.6.1.5.5.7.3.2"],
             "enrollment_permissions": [
                 {"principal": "Domain Users", "rights": ["Enroll"]}]},
            {"name": "NoSecExt", "schema_version": 2,
             "enrollee_supplies_subject": True,
             "no_security_extension": True,
             "ekus": ["1.3.6.1.5.5.7.3.2"],
             "enrollment_permissions": [
                 {"principal": "Domain Users", "rights": ["Enroll"]}]},
        ],
        "cas": [
            {"name": "CORP-CA", "host": "ca01.corp.example",
             "web_enrollment": {"enabled": True,
                                "url": "http://ca01.corp.example/certsrv",
                                "extended_protection": False},
             "rpc_enrollment_encryption_required": False,
             "edit_flags": ["EDITF_ATTRIBUTESUBJECTALTNAME2"],
             "manage_ca": ["CORP\\helpdesk"],
             "manage_certificates": ["Domain Users"],
             "acl": [{"principal": "Authenticated Users",
                      "rights": ["GenericAll"]}]},
        ],
        "certificate_mapping": {
            "strong_certificate_binding_enforcement": 0,
            "weak_explicit_mappings": ["alice"]},
    },
    "ad_graph": {
        "nodes": [
            {"id": "erin", "type": "user", "tier": 2},
            {"id": "dave", "type": "user", "tier": 2},
            {"id": "alice", "type": "user", "tier": 2},
            {"id": "bob", "type": "user", "tier": 2},
            {"id": "helpdesk", "type": "group", "tier": 1},
            {"id": "svc-backup", "type": "user", "tier": 1},
            {"id": "ws01", "type": "computer", "tier": 2},
            {"id": "app01", "type": "computer", "tier": 1},
            {"id": "Domain Admins", "type": "group", "tier": 0,
             "high_value": True},
            {"id": "corp.example", "type": "domain", "tier": 0},
        ],
        "edges": [
            {"source": "erin", "target": "dave", "type": "MemberOf"},
            {"source": "dave", "target": "alice", "type": "MemberOf"},
            {"source": "alice", "target": "helpdesk", "type": "MemberOf"},
            {"source": "bob", "target": "helpdesk", "type": "MemberOf"},
            {"source": "helpdesk", "target": "ws01", "type": "AdminTo"},
            {"source": "ws01", "target": "svc-backup",
             "type": "HasSession"},
            {"source": "svc-backup", "target": "Domain Admins",
             "type": "MemberOf"},
        ],
        "objects": [
            {"id": "svc-backup", "type": "user",
             "key_credential_link_writers": ["helpdesk"],
             "allowed_to_act_on_behalf": ["app01$"]},
            {"id": "app01", "type": "computer",
             "allowed_to_delegate_to": ["cifs/dc01"]},
        ],
        "dcsync_holders": ["svc-backup"],
        "acl": [
            {"principal": "bob", "object": "helpdesk",
             "rights": ["WriteDacl"]},
            {"principal": "alice", "object": "svc-backup",
             "rights": ["ForceChangePassword"]},
        ],
    },
}

EXPECTED_AD_CHECKS = {
    "network_ad.adcs_esc1", "network_ad.adcs_esc2",
    "network_ad.adcs_esc3", "network_ad.adcs_esc4",
    "network_ad.adcs_esc5", "network_ad.adcs_esc6",
    "network_ad.adcs_esc7", "network_ad.adcs_esc8",
    "network_ad.adcs_esc9", "network_ad.adcs_esc10",
    "network_ad.adcs_esc11", "network_ad.adcs_esc13",
    "network_ad.adcs_esc14", "network_ad.adcs_esc15",
    "network_ad.attack_path", "network_ad.dcsync_holder",
    "network_ad.shadow_credential_writer",
}


def test_network_ad_adcs_and_paths_ground_truth():
    from app.network_ad import analyze_network_ad_data
    result = analyze_network_ad_data(None, PLANTED_AD)
    found = _ids(result.findings)
    missing = EXPECTED_AD_CHECKS - found
    assert not missing, f"missing: {sorted(missing)}"
    assert len(EXPECTED_AD_CHECKS) >= 15
    # 4-hop path alice -> helpdesk -> ws01 -> svc-backup -> Domain Admins
    # (or shorter via derived ACL edges); a >=4-step cited path must exist
    # in metadata, tier simulated, per-edge citation present.
    paths = result.metadata["ad_graph"]["paths"]
    assert paths
    long_paths = [p for p in paths if p["length"] >= 4]
    assert long_paths, paths
    path_findings = [f for f in result.findings
                     if f.metadata.get("check_id")
                     == "network_ad.attack_path"]
    assert path_findings
    assert all(f.tier == "simulated" for f in path_findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    steps = path_findings[0].metadata["steps"]
    assert all("citation" in s for s in steps)
    # ADCS findings are observed from provided exports
    esc1 = [f for f in result.findings
            if f.metadata.get("check_id") == "network_ad.adcs_esc1"]
    assert esc1 and esc1[0].tier == "observed"
    assert "UserAuth" in json.dumps([f.to_dict() for f in esc1])


def test_network_ad_adcs_clean_and_traps():
    from app.network_ad import analyze_network_ad_data
    clean = {"adcs": {
        "templates": [{"name": "UserAuth", "schema_version": 2,
                       "enrollee_supplies_subject": False,
                       "ekus": ["1.3.6.1.5.5.7.3.2"],
                       "manager_approval": True,
                       "enrollment_permissions": [
                           {"principal": "Domain Users",
                            "rights": ["Enroll"]}]}],
        "cas": [{"name": "CORP-CA",
                 "web_enrollment": {"enabled": True,
                                    "url": "https://ca01/certsrv",
                                    "extended_protection": True},
                 "rpc_enrollment_encryption_required": True,
                 "manage_ca": ["CORP\\PKI-Admins"],
                 "manage_certificates": ["CORP\\PKI-Admins"]}],
        "certificate_mapping": {
            "strong_certificate_binding_enforcement": 2},
    }}
    findings = analyze_network_ad_data(None, clean).findings
    assert _non_info(findings) == [], [
        (f.metadata.get("check_id"), f.title) for f in _non_info(findings)]
    # trap: supplies-subject but manager approval + signatures required
    trap = {"adcs": {"templates": [{
        "name": "Guarded", "schema_version": 2,
        "enrollee_supplies_subject": True,
        "ekus": ["1.3.6.1.5.5.7.3.2"], "manager_approval": True,
        "authorized_signatures": 1,
        "enrollment_permissions": [{"principal": "Domain Users",
                                    "rights": ["Enroll"]}]}]}}
    ids = _ids(analyze_network_ad_data(None, trap).findings)
    assert "network_ad.adcs_esc1" not in ids


def test_spn_scoring_gmsa_and_aes_clean():
    from app.network_ad import analyze_kerberos
    # gMSA trap: SPN present but managed long password -> no finding
    gmsa = analyze_kerberos({"accounts": [{
        "name": "gmsa-sql$", "spns": ["MSSQLSvc/db01:1433"],
        "gmsa": True, "encryption_types": ["AES256"]}]})
    assert [f for f in gmsa if "spn" in f.title.lower()] == []
    # AES-only + young password (the old clean-control FP shape)
    aes = analyze_kerberos({"accounts": [{
        "name": "svc-sql", "spns": ["MSSQLSvc/db01:1433"],
        "password_age_days": 30, "encryption_types": ["AES256"]}]})
    assert [f for f in aes if "spn" in f.title.lower()] == []
    # long password stated explicitly
    long_pw = analyze_kerberos({"accounts": [{
        "name": "svc", "spns": ["HTTP/app01"], "password_length": 32,
        "password_age_days": 400}]})
    assert [f for f in long_pw if "spn" in f.title.lower()] == []
    # unknown-strength SPN account still surfaces (LOW)
    unknown = analyze_kerberos({"spn_accounts": ["svc-mystery"]})
    assert any("spn" in f.title.lower() for f in unknown)
    # privileged stale SPN still HIGH
    risky = analyze_kerberos({"accounts": [{
        "name": "svc-old", "spns": ["HTTP/app01"], "admin_count": 1,
        "password_age_days": 900, "password_never_expires": True}]})
    assert any(f.severity == Severity.HIGH and "spn" in f.title.lower()
               for f in risky)


def test_network_ad_malformed_and_redaction():
    from app.network_ad import analyze_network_ad_data
    for junk in ({}, {"adcs": "nope"}, {"adcs": {"templates": [1, None]}},
                 {"ad_graph": {"nodes": "x", "edges": [42]}}):
        result = analyze_network_ad_data(None, junk)
        assert isinstance(result.findings, list)
    secret_ad = {"adcs": {"templates": [{
        "name": "T", "enrollee_supplies_subject": True,
        "ekus": ["client authentication"],
        "enrollment_permissions": [{"principal": "Domain Users",
                                    "rights": ["Enroll"]}],
        "note": f"password={FAKE_SECRET}"}]}}
    blob = json.dumps([f.to_dict() for f in
                       analyze_network_ad_data(None, secret_ad).findings])
    assert FAKE_SECRET not in blob
