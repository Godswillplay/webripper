"""Wave 2 saas_posture lane tests: planted GT, clean, traps, bounds.

Local fixtures only (provided admin exports). Synthetic secret values are
assembled by concatenation and must never appear in evidence; emails must
be masked. Auth/MFA policy itself belongs to identity_sso -- this lane
owns app data/sharing posture (GitHub-org 2FA enforcement excepted, per
plan).
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from app.models import Severity

SECRET = "saas-secret-" + "do-not-echo-12345"
EMAIL = "jane.doe" + "@example.com"


def check_ids(result):
    return {f.metadata.get("check_id") for f in result.findings}


def non_info(result):
    return [f for f in result.findings if f.severity != Severity.INFO]


# ---------------------------------------------------------------- planted GT
# One planted export per check family; keys must cover CHECK_IDS exactly.
PLANTED = {
    "saas_posture.sharing_anyone_with_link": {
        "platform": "microsoft365",
        "sharepoint": {"default_link_type": "anyone_with_the_link",
                       "anyone_with_link_enabled": True},
    },
    "saas_posture.external_sharing_unrestricted": {
        "platform": "google_workspace",
        "drive_sharing": {"external_sharing": "any_domain",
                          "allowed_domains": ["*"]},
    },
    "saas_posture.sharing_consumer_domain_allowed": {
        "platform": "microsoft365",
        "sharing": {"external_sharing": "allowlist",
                    "allowed_domains": ["partner.example", "gmail.com"]},
    },
    "saas_posture.anonymous_access_enabled": {
        "platform": "microsoft365",
        "sharepoint": {"anonymous_access_enabled": True},
    },
    "saas_posture.guest_access_unrestricted": {
        "platform": "slack",
        "guest_access": "unrestricted",
        "guests_can_access_all_channels": True,
    },
    "saas_posture.guest_invite_anyone": {
        "platform": "microsoft365",
        "teams": {"anyone_can_invite_guests": True},
    },
    "saas_posture.public_invite_link": {
        "platform": "slack",
        "workspace_invite_link": "public",
        "anyone_can_join_via_link": True,
    },
    "saas_posture.marketplace_app_install_unrestricted": {
        "platform": "google_workspace",
        "marketplace": {"users_can_install_apps": True,
                        "third_party_app_access": "unrestricted"},
    },
    "saas_posture.oauth_grant_broad_scope": {
        "platform": "microsoft365",
        "oauth_grants": [
            {"app": "SyncTool", "scopes": ["Mail.ReadWrite",
                                           "Files.ReadWrite.All"]}],
    },
    "saas_posture.oauth_app_unverified": {
        "platform": "microsoft365",
        "oauth_grants": [
            {"app": "MysteryApp", "verified_publisher": False,
             "scopes": ["User.Read"]}],
    },
    "saas_posture.oauth_grant_stale": {
        "platform": "google_workspace",
        "oauth_grants": [
            {"app": "OldImporter", "scopes": ["drive.file"],
             "last_used_days_ago": 400}],
    },
    "saas_posture.domain_wide_delegation_broad": {
        "platform": "google_workspace",
        "domain_wide_delegation": [
            {"client": "BackupBot",
             "scopes": ["https://www.googleapis.com/auth/drive",
                        "https://www.googleapis.com/auth/gmail.modify"]}],
    },
    "saas_posture.audit_log_disabled": {
        "platform": "microsoft365",
        "audit": {"unified_audit_log_enabled": False},
    },
    "saas_posture.audit_log_retention_short": {
        "platform": "slack",
        "audit_logs": {"enabled": True, "retention_days": 30},
    },
    "saas_posture.audit_alerts_absent": {
        "platform": "microsoft365",
        "audit": {"enabled": True, "retention_days": 365,
                  "audit_alerts": []},
    },
    "saas_posture.dlp_absent": {
        "platform": "google_workspace",
        "dlp_policies": [],
    },
    "saas_posture.dlp_not_enforced": {
        "platform": "microsoft365",
        "dlp": {"enabled": True, "mode": "monitor_only"},
    },
    "saas_posture.retention_policy_absent": {
        "platform": "microsoft365",
        "retention_policies": [],
    },
    "saas_posture.legal_hold_absent": {
        "platform": "google_workspace",
        "legal_holds": [],
        "legal_hold_enabled": False,
    },
    "saas_posture.admin_role_sprawl": {
        "platform": "microsoft365",
        "global_admin_count": 14,
        "users": [{"email": f"admin{i}@example.com",
                   "role": "global_admin"} for i in range(8)],
    },
    "saas_posture.privileged_role_permanent": {
        "platform": "microsoft365",
        "privileged_roles": [
            {"role": "global_admin", "assignment_type": "permanent",
             "just_in_time_access": False}],
    },
    "saas_posture.inactive_accounts_enabled": {
        "platform": "google_workspace",
        "users": [
            {"email": EMAIL, "enabled": True, "last_login_days_ago": 210},
            {"email": "gone@example.com", "enabled": False,
             "last_login_days_ago": 500},
        ],
    },
    "saas_posture.forwarding_rule_external": {
        "platform": "microsoft365",
        "primary_domain": "example.com",
        "mailbox_rules": [
            {"owner": EMAIL, "action": "forward",
             "forward_to": "collector@evil.example.net"}],
    },
    "saas_posture.auto_forward_external_allowed": {
        "platform": "microsoft365",
        "exchange": {"external_auto_forwarding": "allowed",
                     "auto_forward_to_external_enabled": True},
    },
    "saas_posture.github_2fa_not_enforced": {
        "platform": "github_org",
        "organization": {"login": "acme",
                         "two_factor_requirement_enabled": False},
    },
    "saas_posture.github_outside_collaborators": {
        "platform": "github_org",
        "outside_collaborators": [
            {"login": "contractor-x", "permission": "write",
             "repo": "core"}],
    },
    "saas_posture.github_deploy_key_write": {
        "platform": "github_org",
        "deploy_keys": [{"repo": "core", "title": "ci",
                         "read_only": False}],
    },
    "saas_posture.github_actions_permissions_write": {
        "platform": "github_org",
        "actions": {"default_workflow_permissions": "write",
                    "can_approve_pull_request_reviews": True},
    },
    "saas_posture.github_actions_allow_all": {
        "platform": "github_org",
        "actions": {"allowed_actions": "all"},
    },
    "saas_posture.salesforce_connected_app_broad": {
        "platform": "salesforce",
        "connected_apps": [
            {"name": "DataSync", "permitted_users": "all_self_authorized",
             "scopes": ["full", "refresh_token"],
             "ip_relaxation": "relaxed"}],
    },
    "saas_posture.salesforce_guest_permissions_broad": {
        "platform": "salesforce",
        "guest_user_profile": {"public_access_enabled": True,
                               "permissions": ["ViewAllData",
                                               "ModifyAllData"]},
    },
    "saas_posture.salesforce_sharing_public": {
        "platform": "salesforce",
        "org_wide_defaults": {"account": "public_read_write",
                              "default_external_access": "public"},
    },
    "saas_posture.slack_connect_unrestricted": {
        "platform": "slack",
        "slack_connect": {"external_channels": "unrestricted",
                          "approval_required": False},
    },
    "saas_posture.data_export_unrestricted": {
        "platform": "slack",
        "data_export": {"workspace_export": "all_members",
                        "users_can_export_data": True},
    },
    "saas_posture.app_token_no_expiry": {
        "platform": "slack",
        "apps": [{"name": "Notifier", "token_expiry": "never",
                  "scopes": ["chat:write"]}],
    },
}

# A comprehensive, well-configured export: every absence area is present
# and every risky knob is restricted. Must yield zero findings (FP0).
CLEAN = {
    "platform": "microsoft365 google_workspace salesforce github_org slack",
    "primary_domain": "example.com",
    "exported_at": "2026-12-01",
    "sharing": {
        "default_link_type": "people_in_organization",
        "anyone_with_link_enabled": False,
        "anonymous_access_enabled": False,
        "external_sharing": "allowlist",
        "allowed_domains": ["partner.example"],
    },
    "guests": {"guest_access": "restricted_to_allowlist_domains",
               "anyone_can_invite_guests": False,
               "guest_invite_policy": "admins_only"},
    "workspace_invite_link": "disabled",
    "marketplace": {"users_can_install_apps": False,
                    "third_party_app_access": "admin_approved_only",
                    "app_approval_required": True},
    "oauth_grants": [
        {"app": "CalendarHelper", "verified_publisher": True,
         "scopes": ["openid", "User.Read", "Calendars.Read"],
         "last_used_days_ago": 3},
    ],
    "domain_wide_delegation": [
        {"client": "RoomBooker",
         "scopes": ["https://www.googleapis.com/auth/calendar.readonly"]},
    ],
    "audit": {"enabled": True, "unified_audit_log_enabled": True,
              "retention_days": 365,
              "audit_alerts": ["admin_role_granted", "mass_download"]},
    "dlp": {"enabled": True, "mode": "enforce",
            "dlp_policies": [{"name": "pci", "enforcement": "block"}]},
    "retention_policies": [{"name": "mail-7y", "retention_days": 2555}],
    "legal_holds": [{"name": "matter-1", "enabled": True}],
    "global_admin_count": 2,
    "users": [
        {"email": "admin1@example.com", "role": "global_admin",
         "enabled": True, "last_login_days_ago": 1},
        {"email": "admin2@example.com", "role": "global_admin",
         "enabled": True, "last_login_days_ago": 2},
        {"email": EMAIL, "role": "member", "enabled": True,
         "last_login_days_ago": 1},
        {"email": "alum@example.com", "role": "member", "enabled": False,
         "last_login_days_ago": 400},
    ],
    "privileged_roles": [
        {"role": "global_admin", "assignment_type": "eligible",
         "just_in_time_access": True}],
    "mailbox_rules": [
        {"owner": EMAIL, "action": "forward",
         "forward_to": "helpdesk@example.com"}],
    "exchange": {"external_auto_forwarding": "blocked",
                 "auto_forward_to_external_enabled": False},
    "github_org": {
        "two_factor_requirement_enabled": True,
        "outside_collaborators": [],
        "deploy_keys": [{"repo": "core", "read_only": True}],
        "actions": {"default_workflow_permissions": "read",
                    "allowed_actions": "selected",
                    "can_approve_pull_request_reviews": False},
    },
    "salesforce": {
        "connected_apps": [
            {"name": "CRM Sync", "permitted_users": "admin_approved",
             "scopes": ["api"], "ip_relaxation": "enforced"}],
        "guest_user_profile": {"public_access_enabled": False,
                               "permissions": []},
        "org_wide_defaults": {"account": "private",
                              "default_external_access": "private"},
    },
    "slack": {
        "slack_connect": {"external_channels": "approval_required",
                          "approval_required": True},
        "data_export": {"workspace_export": "admins_only",
                        "users_can_export_data": False},
        "apps": [{"name": "Notifier", "token_expiry_days": 90,
                  "scopes": ["chat:write"]}],
    },
}


def test_planted_per_family():
    from app.saas_posture import CHECK_IDS, analyze_saas_posture
    assert set(PLANTED) == set(CHECK_IDS), (
        set(CHECK_IDS) ^ set(PLANTED))
    for expected, data in PLANTED.items():
        result = analyze_saas_posture(data, source="planted.json")
        assert expected in check_ids(result), (
            f"{expected} not found, got {sorted(check_ids(result))}")
        for f in result.findings:
            assert f.category == "saas_posture"
            assert f.tier == "observed"
            assert str(getattr(f.confidence, "value", f.confidence)) \
                != "VERIFIED"
            assert f.metadata.get("check_id") in CHECK_IDS


def test_clean_export_fp0():
    from app.saas_posture import analyze_saas_posture
    result = analyze_saas_posture(CLEAN, source="clean.json")
    assert result.findings == [], [
        (f.metadata.get("check_id"), f.evidence) for f in result.findings]
    # also as JSON text
    result2 = analyze_saas_posture(json.dumps(CLEAN), source="clean.json")
    assert result2.findings == []


def test_traps():
    from app.saas_posture import analyze_saas_posture
    traps = [
        # sharing restricted to the domain / allowlist only
        {"platform": "google_workspace",
         "drive_sharing": {"sharing_scope": "domain_only",
                           "external_sharing": "allowlist",
                           "allowed_domains": ["partner.example"],
                           "default_link_type": "restricted"}},
        # OAuth grant: read-only, narrow scope, verified, recently used
        {"platform": "microsoft365",
         "oauth_grants": [{"app": "Reader", "verified_publisher": True,
                           "scopes": ["openid", "profile", "User.Read"],
                           "last_used_days_ago": 2}]},
        # GitHub org 2FA enforced + read-only deploy key + read actions
        {"platform": "github_org",
         "two_factor_requirement_enabled": True,
         "outside_collaborators": [{"login": "auditor",
                                    "permission": "read"}],
         "deploy_keys": [{"repo": "core", "read_only": True}],
         "actions": {"default_workflow_permissions": "read",
                     "allowed_actions": "local_only"}},
        # internal forwarding only
        {"platform": "microsoft365", "primary_domain": "example.com",
         "mailbox_rules": [{"action": "forward",
                            "forward_to": "team@example.com"}]},
        # disabled inactive account is not a finding
        {"platform": "google_workspace",
         "users": [{"email": "x@example.com", "enabled": False,
                    "last_login_days_ago": 900}]},
        # small snippet: absence checks must not fire on partial data
        {"platform": "slack", "workspace_name": "acme"},
        # org-scoped link / allowlisted openness is not public sharing
        {"sharepoint": {"default_link_type": "anyone_in_organization"}},
        {"sharing": {"external_sharing": "anyone_in_organization"}},
        {"guest_access": "open_to_allowlisted_domains"},
        {"workspace_invite_link": "enabled_for_domain"},
        {"third_party_app_access": "allow_all_approved"},
        {"settings": {"pim_enabled": False}},
    ]
    for data in traps:
        result = analyze_saas_posture(data, source="trap.json")
        assert non_info(result) == [], [
            (f.metadata.get("check_id"), f.evidence)
            for f in result.findings]


def test_absence_is_possible_and_comprehensive_export():
    from app.saas_posture import analyze_saas_posture
    # explicit empty lists -> POSSIBLE, never stronger
    result = analyze_saas_posture(
        {"platform": "microsoft365", "dlp_policies": [],
         "retention_policies": [], "audit_alerts": []},
        source="tenant.json")
    ids = check_ids(result)
    assert {"saas_posture.dlp_absent",
            "saas_posture.retention_policy_absent",
            "saas_posture.audit_alerts_absent"} <= ids
    for f in result.findings:
        if f.metadata["check_id"].endswith("_absent"):
            assert str(getattr(f.confidence, "value", f.confidence)) \
                == "POSSIBLE"
    # comprehensive export with no DLP/audit-alert/retention mention
    big = {"platform": "microsoft365",
           "sharing": {"external_sharing": "allowlist",
                       "allowed_domains": ["partner.example"]},
           "guests": {"guest_access": "restricted"},
           "users": [{"email": f"u{i}@example.com", "enabled": True,
                      "last_login_days_ago": 1} for i in range(6)],
           "oauth_grants": [{"app": "A", "scopes": ["User.Read"],
                             "verified_publisher": True}],
           "audit": {"enabled": True, "retention_days": 365},
           "admins": {"global_admin_count": 2},
           "forwarding": {"external_auto_forwarding": "blocked"}}
    ids2 = check_ids(analyze_saas_posture(big, source="tenant.json"))
    assert "saas_posture.dlp_absent" in ids2
    assert "saas_posture.audit_alerts_absent" in ids2
    assert "saas_posture.retention_policy_absent" in ids2


def test_text_yaml_and_csv_exports():
    from app.saas_posture import analyze_saas_posture
    yaml_text = """
platform: github_org
organization:
  two_factor_requirement_enabled: false
actions:
  default_workflow_permissions: write
  allowed_actions: all
"""
    ids = check_ids(analyze_saas_posture(yaml_text, source="org.yaml"))
    assert "saas_posture.github_2fa_not_enforced" in ids
    assert "saas_posture.github_actions_permissions_write" in ids
    assert "saas_posture.github_actions_allow_all" in ids

    m365 = """
platform: microsoft365
sharepoint:
  default_link_type: anyone_with_the_link
audit_logs:
  enabled: false
"""
    ids = check_ids(analyze_saas_posture(m365, source="m365.yaml"))
    assert "saas_posture.sharing_anyone_with_link" in ids
    assert "saas_posture.audit_log_disabled" in ids


def test_variant_shapes():
    from app.saas_posture import analyze_saas_posture
    cases = [
        ({"oauth_grants": [{"app": "X", "scopes": ["Mail.Read"]}]},
         "saas_posture.oauth_grant_broad_scope"),
        ({"oauth_grants": [{"app": "X", "scopes": [
            "https://www.googleapis.com/auth/drive.readonly"]}]},
         "saas_posture.oauth_grant_broad_scope"),
        ({"audit": {"retention_days": 0}},
         "saas_posture.audit_log_retention_short"),
        ({"sharing": {"allowed_domains": "gmail.com, partner.example"}},
         "saas_posture.sharing_consumer_domain_allowed"),
        ('sharing:\n  allowed_domains: ["*"]\n',
         "saas_posture.external_sharing_unrestricted"),
        ({"platform": "github_org",
          "actions": {"permissions": {"contents": "write"}}},
         "saas_posture.github_actions_permissions_write"),
        ({"platform": "salesforce",
          "sharing_rules": [{"object": "Account",
                             "access_level": "public_read_write"}]},
         "saas_posture.salesforce_sharing_public"),
        ({"platform": "slack", "app_approval_required": False},
         "saas_posture.marketplace_app_install_unrestricted"),
    ]
    for data, expected in cases:
        ids = check_ids(analyze_saas_posture(data, source="variant"))
        assert expected in ids, (expected, sorted(ids))


def test_redaction_secrets_and_emails():
    from app.saas_posture import analyze_saas_posture
    data = {"platform": "microsoft365", "primary_domain": "example.com",
            "client_secret": SECRET,
            "mailbox_rules": [{"owner": EMAIL, "action": "forward",
                               "forward_to": "collector@evil.example.net",
                               "note": f"password={SECRET} for {EMAIL}"}]}
    result = analyze_saas_posture(data, source="tenant.json")
    blob = json.dumps(result.to_dict())
    assert SECRET not in blob
    assert EMAIL not in blob
    assert "collector@evil.example.net" not in blob
    assert "@evil.example.net" in blob  # domain kept, local part masked


def test_api_summary_scan_result_and_scanner(tmp_path):
    from app.saas_posture import (CHECK_IDS, SaasPostureScanner,
                                  analyze_saas_posture,
                                  analyze_saas_posture_paths)
    assert CHECK_IDS and len(set(CHECK_IDS)) == len(CHECK_IDS)
    assert all(c.startswith("saas_posture.") for c in CHECK_IDS)

    result = analyze_saas_posture(PLANTED["saas_posture.github_2fa_not_enforced"],
                                  source="org.json")
    assert result.summary["findings"] == len(result.findings) >= 1
    from app.saas_posture_diff import CHECK_IDS as DIFF_CHECK_IDS
    assert result.summary["checks_total"] == len(CHECK_IDS) \
        + len(DIFF_CHECK_IDS)  # Wave 21 D4 discovery/diff checks
    assert result.summary["by_check_id"][
        "saas_posture.github_2fa_not_enforced"] >= 1
    scan = result.to_scan_result()
    assert scan.scanner_name == "saas_posture"
    assert scan.findings == result.findings
    assert result.to_dict()["findings"][0]["category"] == "saas_posture"

    # paths: explicit file + directory walk + missing path recorded
    export = tmp_path / "salesforce-admin-export.json"
    export.write_text(json.dumps(
        PLANTED["saas_posture.salesforce_sharing_public"]))
    ignored = tmp_path / "notes.txt"
    ignored.write_text("two_factor_requirement_enabled: false\n")
    by_dir = analyze_saas_posture_paths([str(tmp_path)])
    assert "saas_posture.salesforce_sharing_public" in check_ids(by_dir)
    assert str(ignored) not in by_dir.sources
    by_file = analyze_saas_posture_paths(
        [str(export), str(tmp_path / "missing.json")])
    assert "saas_posture.salesforce_sharing_public" in check_ids(by_file)
    assert by_file.errors

    scanner = SaasPostureScanner(
        settings=SimpleNamespace(saas_posture_paths=[str(export)]))
    assert scanner.name == "saas_posture"
    scan2 = scanner.scan()
    assert scan2.scanner_name == "saas_posture"
    assert scan2.metadata.get("enabled") is True
    disabled = SaasPostureScanner(settings=SimpleNamespace()).scan()
    assert disabled.findings == []
    assert disabled.metadata.get("enabled") is False


def test_malformed_and_bounded():
    from app.saas_posture import analyze_saas_posture
    for bad in (None, 42, 3.5, b"\x00\xff", "", "   ", "{not json",
                "[1,2", {"a": {"b": {"c": None}}}, [None, [[]]]):
        result = analyze_saas_posture(bad, source="bad")
        assert isinstance(result.findings, list)
    circular: dict = {"platform": "slack"}
    circular["self"] = circular
    assert analyze_saas_posture(circular, source="circ").findings == []
    huge = {"users": [{"email": f"u{i}@example.com", "enabled": True,
                       "last_login_days_ago": 999} for i in range(5000)]}
    result = analyze_saas_posture(huge, source="huge.json")
    assert len(result.findings) <= 1000
    long_text = "x" * 500_000
    assert analyze_saas_posture(long_text, source="long").findings == []
