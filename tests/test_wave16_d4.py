"""Wave 16: identity_sso D4 (corpus discovery + snapshot differential).

Offline, synthetic tenant snapshots / sign-in aggregates only.
Discovery is corpus-seeded: it finds relationships inside supplied
directory snapshots, app-consent/credential registries and sign-in
aggregates, never crawls a directory.  Provided data never earns
VERIFIED.
"""
from __future__ import annotations

import copy
import json


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _tenant(name="acme", **over):
    tenant = {
        "tenant": name, "environment": "prod",
        "owned_domains": ["acme.example"],
        "users": [
            {"upn": "admin@acme.example", "type": "member",
             "roles": ["Global Administrator"],
             "mfa_methods": ["fido2"], "last_signin_days_ago": 1},
            {"upn": "alice@acme.example", "type": "member",
             "roles": [], "mfa_methods": ["authenticator"],
             "last_signin_days_ago": 1},
        ],
        "groups": [
            {"name": "helpdesk", "owners": ["admin@acme.example"],
             "members": ["alice@acme.example"], "roles": []},
        ],
        "service_principals": [
            {"name": "crm", "app_id": "crm-app",
             "owners": ["admin@acme.example"],
             "permissions": ["User.Read"], "consent": "admin",
             "verified_publisher": True,
             "assignment_required": True,
             "redirect_uris": ["https://app.acme.example/cb"],
             "credentials": [{"fingerprint": "11" * 32,
                              "expires_at": "2028-01-01",
                              "last_used_days_ago": 1,
                              "active": True}]},
        ],
        "federation_trusts": [
            {"partner": "partner.example", "mfa_trusted": False}],
        "conditional_access_policies": [
            {"name": "mfa-admins", "state": "enabled",
             "requires_mfa": True},
            {"name": "block-high-risk", "state": "enabled",
             "requires_mfa": False},
        ],
        "settings": {
            "mfa_for_admins": True, "legacy_auth_blocked": True,
            "user_consent": "admin_only",
            "guest_invite": "admins_only",
            "cross_tenant_sync": False,
            "password_min_length": 14, "banned_passwords": True,
            "smart_lockout": True, "session_lifetime_hours": 12,
            "refresh_token_days": 30, "access_token_minutes": 60,
            "saml_assertions_signed": True,
            "saml_signing_algorithm": "rsa-sha256",
            "oidc_implicit_enabled": False, "pkce_required": True,
        },
    }
    tenant.update(over)
    return tenant


def _signin(**over):
    rec = {"principal": "admin@acme.example", "result": "success",
           "protocol": "modern", "mfa_satisfied": True,
           "risk": "low", "conditional_access_applied": True,
           "app": "portal", "count": 10}
    rec.update(over)
    return rec


DISCOVERY_CHECKS = {
    "identity_sso.discovery." + name for name in (
        "guest_with_privileged_role", "dormant_privileged_account",
        "privileged_without_phishing_resistant_mfa",
        "service_principal_privileged_role",
        "orphaned_privileged_app",
        "unverified_publisher_high_privilege_consent",
        "app_credential_shared_across_tenants",
        "credential_shared_prod_nonprod",
        "stale_active_app_credential",
        "group_owner_privilege_escalation",
        "dynamic_group_privileged_broad_rule",
        "federation_mfa_claim_trusted",
        "privileged_app_foreign_redirect_host",
        "signin_legacy_protocol_success",
        "signin_privileged_without_mfa",
        "signin_unknown_principal",
        "signin_disabled_account_success",
        "high_risk_signin_success_without_ca")}

DIFF_CHECKS = {
    "identity_sso.diff." + name for name in (
        "new_privileged_assignment", "new_guest_privileged_access",
        "privileged_account_reenabled", "mfa_requirement_weakened",
        "legacy_auth_reenabled", "user_consent_relaxed",
        "guest_access_relaxed", "password_policy_weakened",
        "session_lifetime_increased",
        "new_high_privilege_app_consent",
        "app_credential_added_long_lived",
        "federation_trust_added_or_mfa_trusted",
        "conditional_access_policy_weakened",
        "group_privilege_escalation_added",
        "app_assignment_requirement_removed",
        "saml_oidc_flow_weakened", "new_shadow_signin_principal")}


def _planted_corpus():
    acme = _tenant(
        users=[
            {"upn": "admin@acme.example", "type": "member",
             "roles": ["Global Administrator"],
             "mfa_methods": ["fido2"], "last_signin_days_ago": 1},
            {"upn": "alice@acme.example", "type": "member",
             "roles": [], "last_signin_days_ago": 1},
            {"upn": "g@partner.example", "type": "guest",
             "roles": ["Global Administrator"],
             "mfa_methods": ["sms"], "last_signin_days_ago": 200},
            {"upn": "old@acme.example", "type": "member",
             "enabled": False, "roles": [],
             "last_signin_days_ago": 400},
        ],
        groups=[
            {"name": "tier0", "owners": ["alice@acme.example"],
             "members": ["admin@acme.example"],
             "roles": ["Privileged Role Administrator"]},
            {"name": "all-staff", "dynamic": True,
             "membership_rule": '(user.userType -eq "Guest")',
             "owners": ["admin@acme.example"], "members": [],
             "roles": ["User Administrator"]},
        ],
        service_principals=[
            {"name": "sp-admin", "app_id": "sp1",
             "owners": ["admin@acme.example"],
             "roles": ["Application Administrator"],
             "permissions": []},
            {"name": "orphan-sync", "app_id": "sp2", "owners": [],
             "permissions": ["Mail.ReadWrite"], "consent": "admin",
             "verified_publisher": True,
             "credentials": [{"fingerprint": "aa" * 32,
                              "expires_at": "2028-01-01",
                              "last_used_days_ago": 400,
                              "active": True}]},
            {"name": "shady-files", "app_id": "sp3",
             "owners": ["admin@acme.example"],
             "permissions": ["Files.ReadWrite.All"],
             "consent": "user", "verified_publisher": False,
             "publisher": "Shady Ltd",
             "redirect_uris": ["https://evil.example.net/cb"]},
            {"name": "shared-cred", "app_id": "sp4",
             "owners": ["admin@acme.example"],
             "permissions": ["User.Read"],
             "credentials": [{"fingerprint": "bb" * 32,
                              "last_used_days_ago": 1,
                              "active": True}]},
            {"name": "env-cred", "app_id": "sp5",
             "owners": ["admin@acme.example"],
             "permissions": ["User.Read"],
             "credentials": [{"fingerprint": "cc" * 32,
                              "last_used_days_ago": 1,
                              "active": True}]},
        ],
        federation_trusts=[
            {"partner": "partner.example", "mfa_trusted": True}],
    )
    other = _tenant(name="otherco", users=[], groups=[],
                    service_principals=[
                        {"name": "shared-cred-copy", "app_id": "sp9",
                         "owners": ["admin@otherco.example"],
                         "permissions": ["User.Read"],
                         "credentials": [{
                             "fingerprint": "bb" * 32,
                             "last_used_days_ago": 1,
                             "active": True}]}],
                    federation_trusts=[])
    dev = _tenant(name="acme-dev", environment="dev", users=[],
                  groups=[],
                  service_principals=[
                      {"name": "env-cred-dev", "app_id": "sp8",
                       "owners": ["admin@acme.example"],
                       "permissions": ["User.Read"],
                       "credentials": [{
                           "fingerprint": "cc" * 32,
                           "last_used_days_ago": 1,
                           "active": True}]}],
                  federation_trusts=[])
    signins = [
        _signin(),
        _signin(principal="alice@acme.example", protocol="imap",
                mfa_satisfied=False),
        _signin(principal="g@partner.example", mfa_satisfied=False),
        _signin(principal="ghost@nowhere.example"),
        _signin(principal="old@acme.example"),
        _signin(principal="alice@acme.example", risk="high",
                conditional_access_applied=False),
    ]
    return [acme, other, dev], signins


def test_discovery_fires_all_checks():
    from app.identity_sso import discover_identity_corpus
    corpus, signins = _planted_corpus()
    findings, inventory = discover_identity_corpus(
        corpus, signins=signins)
    assert DISCOVERY_CHECKS <= _ids(findings), (
        DISCOVERY_CHECKS - _ids(findings))
    assert inventory["tenants"] == 3
    assert inventory["corpus_seeded_offline"] is True
    assert all(f.tier == "observed" for f in findings)
    assert all(f.confidence != "VERIFIED" for f in findings)
    # credential fingerprints are truncated, never echoed whole
    assert "bb" * 32 not in " ".join(f.evidence for f in findings)


def test_discovery_clean_corpus_zero_fp():
    from app.identity_sso import discover_identity_corpus
    findings, _ = discover_identity_corpus([_tenant()],
                                           signins=[_signin()])
    assert findings == []


def test_discovery_traps():
    from app.identity_sso import discover_identity_corpus
    tenant = _tenant(
        users=[
            {"upn": "admin@acme.example", "type": "member",
             "roles": ["Global Administrator"],
             "mfa_methods": ["fido2"], "last_signin_days_ago": 1},
            # break-glass: dormant by design, FIDO2 registered
            {"upn": "breakglass@acme.example", "type": "member",
             "break_glass": True,
             "roles": ["Global Administrator"],
             "mfa_methods": ["fido2"], "never_signed_in": True},
            # PIM-eligible guest is not standing privilege
            {"upn": "g@partner.example", "type": "guest",
             "roles": [], "last_signin_days_ago": 1},
            # disabled privileged guest cannot sign in
            {"upn": "dead@partner.example", "type": "guest",
             "enabled": False, "roles": ["Global Administrator"],
             "mfa_methods": ["sms"], "last_signin_days_ago": 900},
        ],
        role_assignments=[
            {"principal": "g@partner.example",
             "role": "Global Administrator",
             "assignment_type": "eligible"}],
        groups=[
            # owner already privileged; narrow dynamic rule
            {"name": "tier0", "owners": ["admin@acme.example"],
             "members": ["admin@acme.example"],
             "roles": ["User Administrator"]},
            {"name": "eng", "dynamic": True,
             "membership_rule":
                 '(user.department -eq "Engineering")',
             "owners": ["admin@acme.example"], "members": [],
             "roles": ["User Administrator"]},
        ],
        service_principals=[
            # verified publisher, owned redirect, revoked stale cred
            {"name": "bigsaas", "app_id": "sp1",
             "owners": ["admin@acme.example"],
             "permissions": ["Mail.ReadWrite"], "consent": "admin",
             "verified_publisher": True,
             "redirect_uris": ["https://app.acme.example/cb"],
             "credentials": [{"fingerprint": "dd" * 32,
                              "last_used_days_ago": 900,
                              "active": False, "revoked": True}]},
        ],
    )
    signins = [
        _signin(),
        # failed legacy attempt is not a success
        _signin(principal="admin@acme.example", protocol="imap",
                result="failure", mfa_satisfied=False),
        # first-party sync account omitted from the export
        _signin(principal="sync_abc123@acme.example"),
        # high risk but CA applied and MFA satisfied
        _signin(risk="high", conditional_access_applied=True),
    ]
    findings, _ = discover_identity_corpus([tenant], signins=signins)
    assert findings == [], [(f.metadata["check_id"], f.title)
                            for f in findings]


def _diff_pair():
    baseline_tenant = _tenant(users=[
        {"upn": "admin@acme.example", "type": "member",
         "roles": ["Global Administrator"], "mfa_methods": ["fido2"],
         "last_signin_days_ago": 1},
        {"upn": "alice@acme.example", "type": "member", "roles": [],
         "last_signin_days_ago": 1},
        {"upn": "dormant-admin@acme.example", "type": "member",
         "enabled": False, "roles": ["Global Administrator"],
         "mfa_methods": ["fido2"], "last_signin_days_ago": 300},
    ])
    current_tenant = copy.deepcopy(baseline_tenant)
    current_tenant["users"][1]["roles"] = ["Global Administrator"]
    current_tenant["users"][2]["enabled"] = True
    current_tenant["users"].append(
        {"upn": "newguest@partner.example", "type": "guest",
         "roles": ["User Administrator"], "mfa_methods": ["fido2"],
         "last_signin_days_ago": 1})
    current_tenant["settings"].update({
        "mfa_for_admins": False, "legacy_auth_blocked": False,
        "user_consent": "all_users", "guest_invite": "anyone",
        "password_min_length": 8, "session_lifetime_hours": 720,
        "saml_assertions_signed": False})
    current_tenant["conditional_access_policies"][1]["state"] = \
        "report_only"
    app = current_tenant["service_principals"][0]
    app["permissions"] = ["User.Read", "Mail.ReadWrite"]
    app["assignment_required"] = False
    app["credentials"].append(
        {"fingerprint": "ee" * 32, "never_expires": True,
         "last_used_days_ago": 0, "active": True})
    current_tenant["groups"][0]["roles"] = ["User Administrator"]
    current_tenant["federation_trusts"].append(
        {"partner": "newpartner.example", "mfa_trusted": False})
    baseline = {"tenants": [baseline_tenant], "signins": [_signin()]}
    current = {"tenants": [current_tenant],
               "signins": [_signin(),
                           _signin(principal="shadow@nowhere.example")]}
    return baseline, current


def test_differential_fires_all_checks():
    from app.identity_sso import analyze_identity_differential
    baseline, current = _diff_pair()
    findings, summary = analyze_identity_differential(baseline,
                                                      current)
    assert DIFF_CHECKS <= _ids(findings), DIFF_CHECKS - _ids(findings)
    assert summary["corpus_seeded_offline"] is True
    assert all(f.tier == "observed" for f in findings)


def test_differential_identical_and_improvement_zero_fp():
    from app.identity_sso import analyze_identity_differential
    baseline, current = _diff_pair()
    same, _ = analyze_identity_differential(baseline, baseline)
    assert same == []
    improved, _ = analyze_identity_differential(current, baseline)
    assert improved == [], [(f.metadata["check_id"], f.title)
                            for f in improved]


def test_analyze_routes_corpus_and_differential():
    from app.identity_sso import analyze_identity_sso
    corpus, signins = _planted_corpus()
    result = analyze_identity_sso(
        {"identity_corpus": corpus, "signins": signins})
    assert DISCOVERY_CHECKS <= _ids(result.findings)
    assert result.discovery["tenants"] == 3
    assert "discovery" in result.summary["areas_present"]
    baseline, current = _diff_pair()
    result = analyze_identity_sso(
        {"baseline_snapshot": baseline,
         "current_snapshot": current})
    assert DIFF_CHECKS <= _ids(result.findings)
    assert result.differential["findings"] >= len(DIFF_CHECKS)
    # JSON text carrying a corpus routes the same way
    result = analyze_identity_sso(json.dumps(
        {"tenants": corpus, "signins": signins}))
    assert DISCOVERY_CHECKS <= _ids(result.findings)


def test_analyze_paths_corpus_file(tmp_path):
    from app.identity_sso import analyze_identity_sso_paths
    corpus, signins = _planted_corpus()
    path = tmp_path / "tenants.json"
    path.write_text(json.dumps(
        {"identity_corpus": corpus, "signins": signins}))
    result = analyze_identity_sso_paths([str(path)])
    assert DISCOVERY_CHECKS <= _ids(result.findings)


def test_check_ids_catalogued():
    from app.check_catalog import list_checks
    from app.identity_diff import CHECK_IDS
    catalogued = {c.id for c in list_checks()
                  if c.lane == "identity_sso"}
    assert set(CHECK_IDS) <= catalogued
    assert len(CHECK_IDS) == 35


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.identity_diff import CHECK_IDS
    from app.lane_depth import LANE_DEPTH

    catalog = {c.id: c for c in list_checks()}
    for check_id in CHECK_IDS:
        assert check_id in catalog, check_id
        assert catalog[check_id].lane == "identity_sso"
    entry = LANE_DEPTH["identity_sso"]
    assert entry.rating == "D4"
    assert entry.gt_planted >= 104
    assert {"discovery", "differential", "live", "intel"} <= set(
        entry.features)


def test_mcp_listing_shows_identity_d4():
    from app.mcp.server import _handle_list_specialist_lanes

    text = _handle_list_specialist_lanes({})
    line = next(l for l in text.splitlines()
                if l.startswith("identity_sso:"))
    assert "depth D4" in line
    assert "corpus" in line.lower()
