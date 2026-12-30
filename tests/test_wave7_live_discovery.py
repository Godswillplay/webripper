"""Wave 7 lane 2: live discovery for identity_sso + api_security.

All transports are fakes; nothing contacts a real external target.
Rails are the shared live_specialists rails: explicit allowlist,
authorized + active-probe approval fail-closed, dry-run default,
kill switch, audit, bounded, no credentials sent, metadata refused.
"""
from __future__ import annotations

import base64
import json

import pytest

from app.approvals import ApprovalGate, classify_action
from app.live_specialists import LiveCheckContext, LiveResponse
from app.models import RipperSettings, RipReport


def ctx(**kw):
    kw.setdefault("authorized", True)
    kw.setdefault("allowlist", "127.0.0.1,localhost,idp.example.com,api.example.com")
    kw.setdefault("execute", True)
    return LiveCheckContext(**kw)


class FakeTransport:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, method, url, headers, timeout, max_bytes):
        self.calls.append((method, url, dict(headers)))
        from urllib.parse import urlparse
        path = urlparse(url).path
        route = self.routes.get(path, (404, {}, b"not found"))
        if callable(route):
            route = route(url)
        status, hdrs, body = route
        if isinstance(body, str):
            body = body.encode()
        return LiveResponse(status=status, headers=hdrs,
                            body=body[:max_bytes], url=url)


def ids(result):
    return {f.metadata.get("check_id") for f in result.findings}


BAD_OIDC = {
    "issuer": "https://other-idp.example.net",
    "authorization_endpoint": "http://idp.example.com/authorize",
    "token_endpoint": "http://idp.example.com/token",
    "jwks_uri": "https://idp.example.com/jwks.json",
    "response_types_supported": ["code", "id_token", "token"],
    "grant_types_supported": ["authorization_code", "password"],
    "code_challenge_methods_supported": ["plain"],
    "id_token_signing_alg_values_supported": ["RS256", "none", "HS256"],
    "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
}
GOOD_OIDC = {
    "issuer": "https://idp.example.com",
    "authorization_endpoint": "https://idp.example.com/authorize",
    "token_endpoint": "https://idp.example.com/token",
    "jwks_uri": "https://idp.example.com/jwks.json",
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code", "refresh_token"],
    "code_challenge_methods_supported": ["S256"],
    "id_token_signing_alg_values_supported": ["RS256"],
    "token_endpoint_auth_methods_supported": ["client_secret_basic",
                                            "private_key_jwt"],
}
WEAK_JWKS = {"keys": [{
    "kty": "RSA", "kid": "k1", "alg": "RS256",
    "n": base64.urlsafe_b64encode(b"\x80" + b"\x11" * 127).rstrip(b"=").decode(),
    "e": "AQAB"}]}
GOOD_JWKS = {"keys": [{
    "kty": "RSA", "kid": "k1", "alg": "RS256",
    "n": base64.urlsafe_b64encode(b"\x80" + b"\x11" * 255).rstrip(b"=").decode(),
    "e": "AQAB"}]}
BAD_SAML = """<?xml version="1.0"?>
<EntityDescriptor entityID="https://idp.example.com" validUntil="2020-01-01T00:00:00Z">
 <IDPSSODescriptor WantAuthnRequestsSigned="false">
  <KeyDescriptor use="encryption"><KeyInfo/></KeyDescriptor>
  <NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</NameIDFormat>
  <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
    Location="http://idp.example.com/sso"/>
  <SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
 </IDPSSODescriptor>
</EntityDescriptor>"""
GOOD_SAML = """<?xml version="1.0"?>
<EntityDescriptor entityID="https://idp.example.com" validUntil="2099-01-01T00:00:00Z">
 <IDPSSODescriptor WantAuthnRequestsSigned="true">
  <KeyDescriptor use="signing"><KeyInfo><X509Data>
   <X509Certificate>FAKECERTMATERIAL</X509Certificate></X509Data></KeyInfo>
  </KeyDescriptor>
  <NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDFormat>
  <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
    Location="https://idp.example.com/sso"/>
 </IDPSSODescriptor>
</EntityDescriptor>"""

BAD_SCHEMA = {
    "openapi": "3.0.0", "info": {"title": "x", "version": "1"},
    "servers": [{"url": "http://api.example.com"}],
    "paths": {
        "/admin/users": {"get": {"responses": {"200": {}}},
                         "delete": {"deprecated": True,
                                    "responses": {"200": {}}}},
        "/internal/debug": {"get": {"responses": {"200": {}}}},
        "/items": {"get": {"responses": {"200": {}}}}}}
GOOD_SCHEMA = {
    "openapi": "3.0.0", "info": {"title": "x", "version": "1"},
    "servers": [{"url": "https://api.example.com"}],
    "security": [{"bearerAuth": []}],
    "paths": {"/items": {"get": {"responses": {"200": {}}}}},
    "components": {"securitySchemes": {"bearerAuth": {"type": "http"}}}}


# ------------------------------------------------------------------ rails

def test_actions_classified_active_probe_offline_stays_passive():
    assert classify_action("live_identity_sso") == "active-probe"
    assert classify_action("live_api_security") == "active-probe"
    assert classify_action("identity_sso") == "passive"
    assert classify_action("api_security") == "active-probe"  # web scanner


@pytest.mark.parametrize("lane", ["identity", "api"])
def test_dry_run_default_zero_transport(lane):
    fake = FakeTransport({})
    if lane == "identity":
        from app.identity_sso import analyze_identity_sso_live
        result = analyze_identity_sso_live(
            ["https://idp.example.com"], ctx=ctx(execute=False),
            transport=fake)
    else:
        from app.api_security_lane import analyze_api_security_live
        result = analyze_api_security_live(
            ["https://api.example.com"], ctx=ctx(execute=False),
            transport=fake)
    assert fake.calls == []
    assert result.findings == []
    live = result.metadata["live"]
    assert live["dry_run"] is True and live["executed"] is False
    assert live["requests_made"] == 0 and live["planned_requests"]


@pytest.mark.parametrize("overrides,match", [
    ({"authorized": False}, "authorized"),
    ({"allowlist": ""}, "allowlist"),
    ({"allowlist": "other.example.com"}, "not in allowlist"),
    ({"approval_gate": ApprovalGate("active-probe=deny")}, "approval"),
    ({"approval_gate": ApprovalGate("active-probe=ask")}, "approval"),
])
@pytest.mark.parametrize("lane", ["identity", "api"])
def test_rails_fail_closed_zero_transport(lane, overrides, match):
    fake = FakeTransport({})
    if lane == "identity":
        from app.identity_sso import analyze_identity_sso_live as fn
        target = "https://idp.example.com"
    else:
        from app.api_security_lane import analyze_api_security_live as fn
        target = "https://api.example.com"
    with pytest.raises(PermissionError, match=match):
        fn([target], ctx=ctx(**overrides), transport=fake)
    assert fake.calls == []


@pytest.mark.parametrize("lane", ["identity", "api"])
def test_kill_switch_zero_transport(lane):
    from app.universal import KillSwitch, KillSwitchEngaged
    fake = FakeTransport({})
    if lane == "identity":
        from app.identity_sso import analyze_identity_sso_live as fn
        target = "https://idp.example.com"
    else:
        from app.api_security_lane import analyze_api_security_live as fn
        target = "https://api.example.com"
    with pytest.raises(KillSwitchEngaged):
        fn([target], ctx=ctx(kill_switch=KillSwitch(engaged=True)),
           transport=fake)
    assert fake.calls == []


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "https://user:pass@idp.example.com/",
    "https://idp.example.com/?sig=secretvalue",
    "ftp://idp.example.com/",
])
def test_metadata_and_credentialed_targets_refused(url):
    from app.identity_sso import analyze_identity_sso_live
    fake = FakeTransport({})
    with pytest.raises((PermissionError, ValueError)):
        analyze_identity_sso_live([url], ctx=ctx(
            allowlist="idp.example.com,169.254.169.254,"
                      "metadata.google.internal"), transport=fake)
    assert fake.calls == []


def test_no_credentials_sent_and_get_only():
    from app.identity_sso import analyze_identity_sso_live
    fake = FakeTransport({
        "/.well-known/openid-configuration":
            (200, {"Content-Type": "application/json"}, json.dumps(GOOD_OIDC)),
        "/jwks.json": (200, {"Content-Type": "application/json"},
                       json.dumps(GOOD_JWKS)),
    })
    analyze_identity_sso_live(["https://idp.example.com"], ctx=ctx(),
                              transport=fake)
    assert fake.calls
    for method, _url, headers in fake.calls:
        assert method == "GET"
        lowered = {k.lower() for k in headers}
        assert "authorization" not in lowered and "cookie" not in lowered


def test_request_budget_bounds_api_lane():
    from app.api_security_lane import analyze_api_security_live
    fake = FakeTransport({})
    result = analyze_api_security_live(
        ["https://api.example.com"], ctx=ctx(max_requests=3),
        transport=fake)
    assert len(fake.calls) == 3
    assert any("budget" in e for e in result.metadata["live"]["errors"])


def test_redirect_off_allowlist_not_followed():
    from app.api_security_lane import analyze_api_security_live
    fake = FakeTransport({
        "/openapi.json": (302, {"Location": "https://evil.example.net/x"}, b""),
    })
    result = analyze_api_security_live(["https://api.example.com"],
                                       ctx=ctx(), transport=fake)
    assert not any("evil.example.net" in c[1] for c in fake.calls)
    assert any("redirect" in e for e in result.metadata["live"]["errors"])


# --------------------------------------------------------------- identity

def test_identity_bad_oidc_and_saml_findings_no_body_leak():
    from app.identity_sso import analyze_identity_sso_live
    fake = FakeTransport({
        "/.well-known/openid-configuration":
            (200, {"Content-Type": "application/json"}, json.dumps(BAD_OIDC)),
        "/jwks.json": (200, {"Content-Type": "application/json"},
                       json.dumps(WEAK_JWKS)),
        "/saml/metadata": (200, {"Content-Type": "application/xml"}, BAD_SAML),
    })
    result = analyze_identity_sso_live(["https://idp.example.com"],
                                       ctx=ctx(), transport=fake)
    got = ids(result)
    for expected in (
            "identity_sso.live.oidc_implicit_flow",
            "identity_sso.live.oidc_pkce_plain_only",
            "identity_sso.live.oidc_cleartext_endpoints",
            "identity_sso.live.oidc_issuer_mismatch",
            "identity_sso.live.oidc_weak_id_token_alg",
            "identity_sso.live.oidc_password_grant",
            "identity_sso.live.oidc_token_auth_none",
            "identity_sso.live.jwks_weak_key",
            "identity_sso.live.saml_no_signing_cert",
            "identity_sso.live.saml_cleartext_sso",
            "identity_sso.live.saml_metadata_expired",
            "identity_sso.live.saml_weak_signature_alg",
            "identity_sso.live.saml_persistent_nameid",
            "identity_sso.live.saml_authn_requests_unsigned"):
        assert expected in got, expected
    blob = json.dumps([f.to_dict() for f in result.findings])
    assert "FAKECERT" not in blob
    assert all(f.tier == "observed" for f in result.findings)
    assert all(f.metadata.get("live") is True for f in result.findings)


def test_identity_good_discovery_clean():
    from app.identity_sso import analyze_identity_sso_live
    fake = FakeTransport({
        "/.well-known/openid-configuration":
            (200, {"Content-Type": "application/json"}, json.dumps(GOOD_OIDC)),
        "/jwks.json": (200, {"Content-Type": "application/json"},
                       json.dumps(GOOD_JWKS)),
        "/saml/metadata": (200, {"Content-Type": "application/xml"}, GOOD_SAML),
    })
    result = analyze_identity_sso_live(["https://idp.example.com"],
                                       ctx=ctx(), transport=fake)
    assert [f for f in result.findings
            if f.severity.value != "INFO"] == []


def test_identity_spa_fallback_and_missing_and_pkce_absent():
    from app.identity_sso import analyze_identity_sso_live
    fake = FakeTransport({
        "/.well-known/openid-configuration":
            (200, {"Content-Type": "text/html"}, "<html>app</html>"),
    })
    result = analyze_identity_sso_live(["https://idp.example.com"],
                                       ctx=ctx(), transport=fake)
    assert "identity_sso.live.oidc_discovery_invalid" in ids(result)

    fake2 = FakeTransport({})
    result2 = analyze_identity_sso_live(["https://idp.example.com"],
                                        ctx=ctx(), transport=fake2)
    assert "identity_sso.live.discovery_missing" in ids(result2)

    doc = dict(GOOD_OIDC)
    doc.pop("code_challenge_methods_supported")
    fake3 = FakeTransport({
        "/.well-known/openid-configuration":
            (200, {"Content-Type": "application/json"}, json.dumps(doc)),
        "/jwks.json": (200, {}, json.dumps(GOOD_JWKS)),
    })
    result3 = analyze_identity_sso_live(["https://idp.example.com"],
                                        ctx=ctx(), transport=fake3)
    assert "identity_sso.live.oidc_pkce_not_advertised" in ids(result3)


def test_identity_cleartext_target_and_jwks_404():
    from app.identity_sso import analyze_identity_sso_live
    doc = dict(GOOD_OIDC, issuer="http://idp.example.com",
               jwks_uri="http://idp.example.com/jwks.json")
    fake = FakeTransport({
        "/.well-known/openid-configuration":
            (200, {"Content-Type": "application/json"}, json.dumps(doc)),
    })  # jwks 404
    result = analyze_identity_sso_live(["http://idp.example.com"],
                                       ctx=ctx(), transport=fake)
    got = ids(result)
    assert "identity_sso.live.cleartext_target" in got
    assert "identity_sso.live.jwks_unreachable" in got


def test_identity_jwks_off_allowlist_not_fetched():
    from app.identity_sso import analyze_identity_sso_live
    doc = dict(GOOD_OIDC, jwks_uri="https://keys.other.example.net/jwks.json")
    fake = FakeTransport({
        "/.well-known/openid-configuration":
            (200, {"Content-Type": "application/json"}, json.dumps(doc)),
    })
    result = analyze_identity_sso_live(["https://idp.example.com"],
                                       ctx=ctx(), transport=fake)
    assert not any("keys.other" in c[1] for c in fake.calls)
    assert any("allowlist" in e for e in result.metadata["live"]["errors"])


# -------------------------------------------------------------------- api

def test_api_bad_schema_shadow_docs_graphql_findings():
    from app.api_security_lane import analyze_api_security_live
    fake = FakeTransport({
        "/openapi.json": (200, {"Content-Type": "application/json",
                                "Access-Control-Allow-Origin": "*",
                                "Access-Control-Allow-Credentials": "true"},
                          json.dumps(BAD_SCHEMA)),
        "/swagger-ui.html": (200, {"Content-Type": "text/html"},
                             "<html>SwaggerUIBundle</html>"),
        "/graphql": (200, {"Content-Type": "application/json"},
                     json.dumps({"data": {"__typename": "Query"}})),
        "/api/v0/": (200, {"Content-Type": "application/json"},
                     json.dumps({"version": "0"})),
        "/api/v1/": (200, {"Content-Type": "application/json"},
                     json.dumps({"version": "1"})),
        "/api/v2/": (200, {"Content-Type": "application/json"},
                     json.dumps({"version": "2"})),
        "/api/internal/": (200, {"Content-Type": "application/json"},
                           json.dumps({"internal": True})),
        "/api/admin/": (401, {"WWW-Authenticate": 'Basic realm="x"'}, ""),
    })
    result = analyze_api_security_live(["https://api.example.com"],
                                       ctx=ctx(), transport=fake)
    got = ids(result)
    for expected in (
            "api_security.live.schema_anonymous",
            "api_security.live.schema_no_security",
            "api_security.live.schema_cleartext_server",
            "api_security.live.schema_sensitive_operations",
            "api_security.live.schema_deprecated_operations",
            "api_security.live.docs_ui_anonymous",
            "api_security.live.graphql_anonymous",
            "api_security.live.shadow_api_anonymous",
            "api_security.live.legacy_version_live",
            "api_security.live.version_root_anonymous",
            "api_security.live.cors_wildcard_credentials",
            "api_security.live.basic_auth_challenge"):
        assert expected in got, expected
    blob = json.dumps([f.to_dict() for f in result.findings])
    assert "/admin/users" not in blob and "/internal/debug" not in blob
    assert all(f.tier == "observed" for f in result.findings)


def test_api_spa_fallback_and_bearer_401_no_false_positives():
    from app.api_security_lane import analyze_api_security_live
    fake = FakeTransport({})
    from app.api_security_lane import LIVE_API_PATHS
    fake.routes = {p: (200, {"Content-Type": "text/html"}, "<html>app</html>")
                   for p in LIVE_API_PATHS}
    result = analyze_api_security_live(["https://api.example.com"],
                                       ctx=ctx(), transport=fake)
    assert result.findings == []

    fake2 = FakeTransport({})
    fake2.routes = {p: (401, {"WWW-Authenticate": "Bearer"}, "")
                    for p in LIVE_API_PATHS}
    result2 = analyze_api_security_live(["https://api.example.com"],
                                        ctx=ctx(), transport=fake2)
    assert result2.findings == []


def test_api_good_schema_still_anonymous_but_no_weakness_findings():
    from app.api_security_lane import analyze_api_security_live
    fake = FakeTransport({
        "/openapi.json": (200, {"Content-Type": "application/json"},
                          json.dumps(GOOD_SCHEMA)),
    })
    result = analyze_api_security_live(["https://api.example.com"],
                                       ctx=ctx(), transport=fake)
    got = ids(result)
    assert got == {"api_security.live.schema_anonymous"}


# ------------------------------------------------------- scanner/CLI wiring

def test_scanners_merge_live_and_record_denial():
    from app.identity_sso import IdentitySsoScanner
    from app.api_security_lane import ApiSecurityLaneScanner
    settings = RipperSettings(
        url="", live_identity_sso_targets=["https://idp.example.com"],
        live_api_security_targets=["https://api.example.com"],
        authorized=False,
        live_allowlist="idp.example.com,api.example.com",
        live_execute=True)
    for scanner in (IdentitySsoScanner(RipReport(url=""), settings),
                    ApiSecurityLaneScanner(RipReport(url=""), settings)):
        result = scanner.scan()
        assert result.metadata["enabled"] is True
        assert result.metadata["live"]["denied"]
        assert result.findings == []


def test_settings_serialize_live_targets_redacted():
    settings = RipperSettings(
        url="",
        live_identity_sso_targets=["https://idp.example.com/?sig=x"],
        live_api_security_targets=["https://api.example.com"])
    data = settings.to_dict()
    assert "sig=x" not in json.dumps(data)
    assert data["live_api_security_targets"] == ["https://api.example.com"]


def test_cli_flags_parse_validate_and_live_only_dry_run(tmp_path):
    from app.cli import build_parser, _validate_root_opts, run_cli
    opts = build_parser().parse_args([
        "--live-identity-sso-target", "https://idp.example.com",
        "--live-api-security-target", "https://api.example.com",
        "--authorized",
        "--live-allowlist", "idp.example.com,api.example.com"])
    assert opts.live_identity_sso_targets == ["https://idp.example.com"]
    assert opts.live_api_security_targets == ["https://api.example.com"]
    assert _validate_root_opts(opts) == []
    bad = build_parser().parse_args([
        "--live-api-security-target", "http://169.254.169.254/",
        "--authorized", "--live-allowlist", "169.254.169.254"])
    assert _validate_root_opts(bad)

    out = tmp_path / "report.json"
    rc = run_cli(["--live-identity-sso-target", "https://idp.example.com",
                  "--live-api-security-target", "https://api.example.com",
                  "--authorized",
                  "--live-allowlist", "idp.example.com,api.example.com",
                  "--json", str(out), "--quiet"])
    assert rc == 0
    data = json.loads(out.read_text())
    for section in ("identity_sso", "api_security"):
        assert data[section]["live"]["dry_run"] is True
        assert data[section]["live"]["requests_made"] == 0
        assert data[section]["live"]["planned_requests"]


def test_registry_scanplan_mcp_catalog_parity():
    from app.specialist_registry import get_specialist
    for lane, flag, field in (
            ("identity_sso", "--live-identity-sso-target",
             "live_identity_sso_targets"),
            ("api_security", "--live-api-security-target",
             "live_api_security_targets")):
        spec = get_specialist(lane)
        assert flag in spec.cli_flags
        assert field in spec.settings_fields
        assert "live" in spec.input_kind.lower()
    # MCP list_specialist_lanes renders from the registry
    from app.mcp.server import _handle_list_specialist_lanes
    text = _handle_list_specialist_lanes({})
    assert "identity_sso" in text and "api_security" in text
    # scan-plan estimates count live discovery requests, bounded
    from app.scan_plan import estimate_scan_plan
    settings = RipperSettings(
        url="", live_identity_sso_targets=["https://idp.example.com"],
        live_api_security_targets=["https://api.example.com"])
    plan = estimate_scan_plan(RipReport(url=""), settings,
                              ["identity_sso", "api_security"])
    blob = json.dumps(plan)
    assert "identity_sso" in blob and "api_security" in blob
    from app.scan_plan import _estimate_scanner_requests
    assert _estimate_scanner_requests(
        "identity_sso", {"captured_requests": 0}, "standard",
        settings) >= 4
    # catalog carries every new live check id
    from app.check_catalog import get as catalog_get
    for check_id in (
            "identity_sso.live.oidc_implicit_flow",
            "identity_sso.live.saml_no_signing_cert",
            "identity_sso.live.jwks_weak_key",
            "api_security.live.schema_anonymous",
            "api_security.live.shadow_api_anonymous",
            "api_security.live.graphql_anonymous"):
        entry = catalog_get(check_id)
        assert entry is not None, check_id
        assert entry.tier_ceiling == "observed"


def test_worker_wires_live_targets():
    from app.worker import RipperWorker
    import inspect
    src = inspect.getsource(RipperWorker)
    assert "live_identity_sso_targets" in src
    assert "live_api_security_targets" in src


def test_identity_relative_and_invalid_jwks_uri_do_not_crash():
    from app.identity_sso import analyze_identity_sso_live
    doc = dict(GOOD_OIDC, jwks_uri="/jwks.json")
    fake = FakeTransport({
        "/.well-known/openid-configuration":
            (200, {"Content-Type": "application/json"}, json.dumps(doc)),
        "/jwks.json": (200, {}, json.dumps(GOOD_JWKS)),
    })
    result = analyze_identity_sso_live(["https://idp.example.com"],
                                       ctx=ctx(), transport=fake)
    assert result.findings == []
    doc2 = dict(GOOD_OIDC,
                jwks_uri="http://169.254.169.254/latest/meta-data/")
    fake2 = FakeTransport({
        "/.well-known/openid-configuration":
            (200, {"Content-Type": "application/json"}, json.dumps(doc2)),
    })
    result2 = analyze_identity_sso_live(["https://idp.example.com"],
                                        ctx=ctx(), transport=fake2)
    assert not any("169.254" in c[1] for c in fake2.calls)
    assert any("jwks_uri refused" in e
               for e in result2.metadata["live"]["errors"])
