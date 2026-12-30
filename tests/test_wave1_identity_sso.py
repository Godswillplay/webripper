"""Wave 1 identity_sso lane: planted / clean / trap ground truth.

Assertions are by stable metadata check_id, never by title keywords.
Fixtures are synthetic, local-only, with fake secrets.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.identity_sso import (
    IdentitySsoScanner,
    analyze_identity_sso,
    analyze_identity_sso_paths,
)
from app.models import Severity

SECRET = "fake-client-secret-9f8e7d6c5b"
SCIM_TOKEN = "fake-scim-token-1a2b3c4d5e"


def check_ids(result):
    return {f.metadata.get("check_id") for f in result.findings}


def at_least_medium(result):
    return [f for f in result.findings
            if f.severity.weight >= Severity.MEDIUM.weight]


PLANTED = {
    "tenant": {"name": "example-tenant", "provider": "entra"},
    "saml": {
        "entityId": "https://sp.example.com",
        "acsUrl": "https://sp.example.com/acs",
        "wantAssertionsSigned": False,
        "encryptAssertions": False,
        "nameIdFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:persistent",
        "idpInitiatedSsoAllowed": True,
        "signatureAlgorithm": "rsa-sha1",
        "signingCertExpires": "2020-01-01T00:00:00Z",
        "authnRequestsSigned": False,
    },
    "samlApps": [
        {"nameIdFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"},
    ],
    "oidcClients": [{
        "clientId": "app-1",
        "publicClient": True,
        "clientSecret": SECRET,
        "grantTypes": ["authorization_code", "implicit"],
        "pkceRequired": False,
        "codeChallengeMethods": ["plain"],
        "redirectUris": ["https://*.example.com/callback",
                         "http://app.example.com/callback"],
        "accessTokenLifetimeSeconds": 86400,
        "refreshTokenLifetimeDays": 365,
        "refreshTokenRotationEnabled": False,
        "refreshReuseDetectionEnabled": False,
    }],
    "mfa": {
        "legacyAuthEnabled": True,
        "requireMfaForAdmins": False,
        "phishingResistantCoveragePercent": 10,
        "pushEnabled": True,
        "numberMatchingRequired": False,
        "allowedMethods": ["sms", "voice"],
    },
    "conditionalAccessEnabled": False,
    "caPolicies": [{"name": "mfa-all", "state": "reportOnly"}],
    "breakGlass": {"excludedFromConditionalAccess": True, "monitored": False},
    "federation": {
        "guestAccess": "anyone",
        "crossTenantSyncEnabled": True,
        "allowAnyExternalIdp": True,
    },
    "scim": {
        "scope": "*",
        "token": SCIM_TOKEN,
        "tokenLifetimeDays": 730,
        "deprovisioningEnabled": False,
        "deprovisioningLagHours": 72,
    },
    "roleAssignments": [
        {"role": "Global Administrator", "assignmentType": "permanent"},
    ],
    "groups": [{"name": "admins", "isAssignableToRole": True}],
    "globalAdminCount": 12,
    "consent": {
        "allowUserConsent": True,
        "userConsentScopes": ["Mail.ReadWrite", "Files.ReadWrite.All"],
        "adminConsentWorkflowEnabled": False,
    },
    "passwordPolicy": {
        "minLength": 6,
        "complexityRequired": False,
        "bannedPasswordCheckEnabled": False,
        "smartLockoutEnabled": False,
    },
}

EXPECTED_PLANTED = {
    "identity_sso.saml.unsigned_assertions",
    "identity_sso.saml.assertion_encryption_absent",
    "identity_sso.saml.nameid_persistent",
    "identity_sso.saml.nameid_unspecified",
    "identity_sso.saml.idp_initiated_allowed",
    "identity_sso.saml.weak_signing_algorithm",
    "identity_sso.saml.metadata_cert_expired",
    "identity_sso.saml.authn_request_unsigned",
    "identity_sso.oidc.implicit_flow_enabled",
    "identity_sso.oidc.pkce_not_required",
    "identity_sso.oidc.pkce_plain_method",
    "identity_sso.oidc.redirect_uri_wildcard",
    "identity_sso.oidc.redirect_uri_http",
    "identity_sso.oidc.access_token_lifetime_long",
    "identity_sso.oidc.refresh_token_lifetime_long",
    "identity_sso.oidc.refresh_rotation_disabled",
    "identity_sso.oidc.refresh_reuse_detection_disabled",
    "identity_sso.oidc.client_secret_in_config",
    "identity_sso.oidc.public_client_with_secret",
    "identity_sso.mfa.legacy_auth_enabled",
    "identity_sso.mfa.no_mfa_for_admins",
    "identity_sso.ca.no_conditional_access",
    "identity_sso.ca.report_only_policy",
    "identity_sso.ca.break_glass_unmonitored",
    "identity_sso.mfa.phishing_resistant_coverage_low",
    "identity_sso.mfa.push_without_number_matching",
    "identity_sso.mfa.sms_voice_only",
    "identity_sso.federation.guest_access_broad",
    "identity_sso.federation.cross_tenant_sync",
    "identity_sso.federation.any_idp_trusted",
    "identity_sso.scim.token_broad_scope",
    "identity_sso.scim.token_long_lived",
    "identity_sso.scim.token_in_config",
    "identity_sso.scim.deprovisioning_disabled",
    "identity_sso.scim.deprovisioning_lag",
    "identity_sso.roles.standing_privileged_assignment",
    "identity_sso.roles.role_assignable_group",
    "identity_sso.roles.too_many_global_admins",
    "identity_sso.consent.user_consent_unrestricted",
    "identity_sso.consent.user_consent_high_privilege_scopes",
    "identity_sso.consent.admin_consent_workflow_disabled",
    "identity_sso.password.policy_weak",
    "identity_sso.password.complexity_disabled",
    "identity_sso.password.banned_passwords_disabled",
    "identity_sso.password.smart_lockout_disabled",
}

CLEAN = {
    "tenant": {"name": "example-tenant", "provider": "entra"},
    "saml": {
        "entityId": "https://sp.example.com",
        "acsUrl": "https://sp.example.com/acs",
        "wantAssertionsSigned": True,
        "encryptAssertions": True,
        "nameIdFormat": "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
        "idpInitiatedSsoAllowed": False,
        "signatureAlgorithm": "rsa-sha256",
        "signingCertExpires": "2099-01-01T00:00:00Z",
        "authnRequestsSigned": True,
    },
    "oidcClients": [{
        "clientId": "app-1",
        "clientType": "confidential",
        "clientSecretReference": "vault://kv/app-1",
        "grantTypes": ["authorization_code"],
        "pkceRequired": True,
        "codeChallengeMethods": ["S256"],
        "redirectUris": ["https://app.example.com/callback"],
        "accessTokenLifetimeSeconds": 900,
        "refreshTokenLifetimeDays": 14,
        "refreshTokenRotationEnabled": True,
        "refreshReuseDetectionEnabled": True,
    }],
    "mfa": {
        "legacyAuthEnabled": False,
        "requireMfaForAdmins": True,
        "phishingResistantCoveragePercent": 90,
        "pushEnabled": True,
        "numberMatchingRequired": True,
        "allowedMethods": ["fido2", "push", "authenticatorApp"],
    },
    "conditionalAccessEnabled": True,
    "caPolicies": [{
        "name": "mfa-admins", "state": "enabled",
        "includeRoles": ["Global Administrator"],
        "grantControls": ["mfa"],
    }],
    "breakGlass": {"excludedFromConditionalAccess": True,
                   "monitored": True, "alertOnUse": True},
    "federation": {
        "guestAccess": "allowlistedDomainsOnly",
        "crossTenantSyncEnabled": False,
        "allowAnyExternalIdp": False,
    },
    "scim": {
        "scope": "scim.provisioning",
        "tokenReference": "vault://kv/scim",
        "tokenLifetimeDays": 90,
        "deprovisioningEnabled": True,
        "deprovisioningLagHours": 1,
    },
    "roleAssignments": [
        {"role": "Global Administrator", "assignmentType": "eligible",
         "pimRequired": True},
    ],
    "groups": [{"name": "admins", "isAssignableToRole": False}],
    "globalAdminCount": 2,
    "consent": {
        "userConsentPolicy": "verifiedPublishersOnly",
        "adminConsentWorkflowEnabled": True,
    },
    "passwordPolicy": {
        "minLength": 14,
        "complexityRequired": True,
        "bannedPasswordCheckEnabled": True,
        "smartLockoutEnabled": True,
    },
}


def test_planted_at_least_30_distinct_checks_by_id():
    assert len(EXPECTED_PLANTED) >= 30
    result = analyze_identity_sso(PLANTED, source="planted.json")
    missing = EXPECTED_PLANTED - check_ids(result)
    assert not missing, f"missing planted checks: {sorted(missing)}"


def test_planted_metadata_contract_and_confidence_caps():
    result = analyze_identity_sso(PLANTED)
    assert result.findings
    for f in result.findings:
        assert f.category == "identity_sso"
        assert f.tier == "observed"
        assert f.metadata["tier"] == "observed"
        assert f.metadata["check_id"].startswith("identity_sso.")
        assert f.metadata["kind"]
        assert f.metadata["cwe"].startswith("CWE-")
        assert f.remediation
        # provided data alone never verifies
        assert f.confidence in ("LIKELY", "POSSIBLE", "INFO")
    assert result.summary["findings"] == len(result.findings)
    assert result.summary["tier"] == "observed"
    scan = result.to_scan_result()
    assert scan.scanner_name == "identity_sso"
    assert scan.findings == result.findings
    assert result.to_scan_result(scanner_name="custom").scanner_name == "custom"


def test_clean_hardened_control_zero_non_info():
    result = analyze_identity_sso(CLEAN, source="clean.json")
    bad = [f for f in result.findings if f.severity != Severity.INFO]
    assert bad == [], [(f.metadata.get("check_id"), f.evidence) for f in bad]


TRAPS = {
    "break_glass_monitored": {
        "conditionalAccessEnabled": True,
        "caPolicies": [{"name": "mfa", "state": "enabled",
                        "grantControls": ["mfa"],
                        "includeRoles": ["Global Administrator"]}],
        "breakGlass": {"excludedFromConditionalAccess": True,
                       "monitored": True, "alertOnUse": True},
    },
    "implicit_disabled_in_docs": {
        "docs": "implicit flow is disabled and must not be used; "
                "the implicit grant was removed",
        "oidcClients": [{"grantTypes": ["authorization_code"],
                         "pkceRequired": True,
                         "codeChallengeMethods": ["S256"],
                         "redirectUris": ["https://app.example.com/cb"]}],
    },
    "redirect_exact_match": {
        "oidcClients": [{"grantTypes": ["authorization_code"],
                         "pkceRequired": True,
                         "redirectUris": ["https://app.example.com/callback",
                                          "http://localhost:8080/callback"]}],
    },
    "mfa_enforced_via_ca": {
        "conditionalAccessEnabled": True,
        "caPolicies": [{"name": "admin-mfa", "state": "enabled",
                        "includeRoles": ["Global Administrator"],
                        "grantControls": {"builtInControls": ["mfa"]}}],
        "mfa": {"legacyAuthEnabled": False,
                "allowedMethods": ["fido2", "push"],
                "numberMatchingRequired": True},
    },
    "saml_metadata_valid": (
        '<EntityDescriptor entityID="https://idp.example.com" '
        'validUntil="2099-01-01T00:00:00Z">'
        "<IDPSSODescriptor WantAuthnRequestsSigned=\"true\">"
        "<KeyDescriptor use=\"signing\"><KeyInfo><X509Data>"
        "<X509Certificate>FAKECERTDATA</X509Certificate>"
        "</X509Data></KeyInfo></KeyDescriptor>"
        "<NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
        "</NameIDFormat>"
        '<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:'
        'bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>'
        "</IDPSSODescriptor></EntityDescriptor>"
    ),
    "pim_eligible_assignment": {
        "roleAssignments": [{"role": "Global Administrator",
                             "assignmentType": "eligible",
                             "pimRequired": True}],
        "groups": [{"isAssignableToRole": False}],
    },
    "public_client_pkce_no_secret": {
        "oidcClients": [{"publicClient": True,
                         "clientSecretReference": "vault://kv/x",
                         "grantTypes": ["authorization_code"],
                         "pkceRequired": True,
                         "redirectUris": ["https://app.example.com/cb"]}],
    },
    "legacy_protocols_blocked": {
        "mfa": {"legacyAuthEnabled": False,
                "blockedProtocols": ["imap", "pop3", "smtpAuth"],
                "allowedMethods": ["fido2"]},
    },
}


@pytest.mark.parametrize("name", sorted(TRAPS))
def test_traps_no_medium_or_above(name):
    result = analyze_identity_sso(TRAPS[name], source=name)
    bad = at_least_medium(result)
    assert bad == [], [(f.metadata.get("check_id"), f.evidence) for f in bad]


def test_cert_expiring_soon_and_metadata_no_signing_cert():
    soon = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
    result = analyze_identity_sso(
        {"saml": {"signingCertExpires": soon, "wantAssertionsSigned": True,
                  "encryptAssertions": True}})
    assert "identity_sso.saml.metadata_cert_expiring" in check_ids(result)
    assert "identity_sso.saml.metadata_cert_expired" not in check_ids(result)

    meta = analyze_identity_sso(
        '<EntityDescriptor entityID="https://idp.example.com">'
        "<IDPSSODescriptor/></EntityDescriptor>")
    assert "identity_sso.saml.metadata_no_signing_cert" in check_ids(meta)


def test_oidc_discovery_and_yaml_text_inputs():
    discovery = {
        "issuer": "https://idp.example.com",
        "authorization_endpoint": "https://idp.example.com/authorize",
        "response_types_supported": ["code", "token"],
        "grant_types_supported": ["authorization_code"],
    }
    result = analyze_identity_sso(json.dumps(discovery))
    ids = check_ids(result)
    assert "identity_sso.oidc.implicit_flow_enabled" in ids
    # absence of code_challenge_methods_supported is POSSIBLE, never VERIFIED
    pkce = [f for f in result.findings
            if f.metadata["check_id"] == "identity_sso.oidc.pkce_not_required"]
    assert pkce and pkce[0].confidence == "POSSIBLE"

    yaml_text = (
        "saml:\n"
        "  wantAssertionsSigned: false\n"
        "  signatureAlgorithm: rsa-sha1\n"
        "oidc:\n"
        "  grantTypes:\n"
        "    - implicit\n"
        "  redirectUris:\n"
        "    - https://*.example.com/cb\n"
    )
    ids = check_ids(analyze_identity_sso(yaml_text))
    assert "identity_sso.saml.unsigned_assertions" in ids
    assert "identity_sso.saml.weak_signing_algorithm" in ids
    assert "identity_sso.oidc.implicit_flow_enabled" in ids
    assert "identity_sso.oidc.redirect_uri_wildcard" in ids


def test_secrets_never_echoed():
    result = analyze_identity_sso(PLANTED)
    blob = json.dumps(result.to_scan_result().to_dict(), default=str)
    blob += json.dumps(result.summary, default=str)
    blob += repr(result.errors)
    assert SECRET not in blob
    assert SCIM_TOKEN not in blob
    assert "[redacted]" in blob


def test_malformed_oversized_deep_inputs_no_crash():
    deep = cur = {}
    for _ in range(300):
        cur["a"] = {}
        cur = cur["a"]
    for bad in (None, 42, 3.14, b"\x00\xff", deep, ["x", {"a": [1, 2]}],
                "{not json", "<EntityDescriptor", "x" * 2_000_000,
                {"saml": "y" * 500_000}, {"a": object()}):
        result = analyze_identity_sso(bad)
        assert result is not None
        assert isinstance(result.findings, list)
        assert isinstance(result.summary, dict)
        assert isinstance(result.errors, list)


def test_paths_and_scanner_contract(tmp_path):
    planted = tmp_path / "idp.json"
    planted.write_text(json.dumps(PLANTED))
    clean = tmp_path / "clean.json"
    clean.write_text(json.dumps(CLEAN))
    big = tmp_path / "big.json"
    big.write_text("x" * 6_000_000)

    result = analyze_identity_sso_paths(
        [str(planted), str(tmp_path / "missing.json"), str(big)])
    assert EXPECTED_PLANTED <= check_ids(result)
    assert result.errors  # missing + oversized recorded, not raised
    assert SECRET not in json.dumps(result.to_scan_result().to_dict(),
                                     default=str)

    settings = SimpleNamespace(identity_sso_paths=[str(clean)])
    scan = IdentitySsoScanner(None, settings).scan()
    assert scan.scanner_name == "identity_sso"
    assert scan.metadata.get("enabled") is True
    assert [f for f in scan.findings if f.severity != Severity.INFO] == []

    empty = IdentitySsoScanner(None, SimpleNamespace()).scan()
    assert empty.scanner_name == "identity_sso"
    assert empty.findings == []
    assert empty.metadata.get("enabled") is False


def test_alternate_vendor_shapes():
    keycloak = {"clients": [{"protocol": "saml", "attributes": {
        "saml.assertion.signature": "false",
        "saml.encrypt": "false",
        "saml_name_id_format": "persistent"}}]}
    ids = check_ids(analyze_identity_sso(keycloak))
    assert "identity_sso.saml.unsigned_assertions" in ids
    assert "identity_sso.saml.assertion_encryption_absent" in ids
    assert "identity_sso.saml.nameid_persistent" in ids

    auth0 = {"clients": [{"grant_types": ["implicit"],
                          "token_lifetime": 86400,
                          "refresh_token": {"lifetime": 7776000,
                                            "rotation_type": "non-rotating"}}]}
    ids = check_ids(analyze_identity_sso(auth0))
    assert "identity_sso.oidc.implicit_flow_enabled" in ids
    assert "identity_sso.oidc.access_token_lifetime_long" in ids
    assert "identity_sso.oidc.refresh_token_lifetime_long" in ids

    graph_ca = {"conditionalAccessPolicies": [
        {"displayName": "mfa", "state": "enabledForReportingButNotEnforced",
         "conditions": {"users": {"includeRoles": ["admin"]}},
         "grantControls": {"builtInControls": ["mfa"]}}],
        "tokenLifetimePolicies": [{"accessTokenLifetime": "24:00:00"}]}
    ids = check_ids(analyze_identity_sso(graph_ca))
    assert "identity_sso.ca.report_only_policy" in ids
    assert "identity_sso.oidc.access_token_lifetime_long" in ids
    # MFA grant present, so no no-MFA-for-admins absence finding
    assert "identity_sso.mfa.no_mfa_for_admins" not in ids
