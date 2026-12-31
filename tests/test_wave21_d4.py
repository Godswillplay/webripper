"""Wave 21 D4: saas_posture corpus discovery + differential.

Local fixtures only (provided tenant snapshots + activity
aggregates).  Discovery is corpus-seeded offline; activity
aggregates are provided data, never VERIFIED.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

from app.models import Severity
from app.saas_posture import (
    SaasPostureScanner, analyze_saas_differential,
    analyze_saas_posture, analyze_saas_posture_paths,
    discover_saas_corpus)

_FP = "fp-shared-" + "cd" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _tenant(name, **over):
    tenant = {
        "tenant": name, "tenant_id": f"id-{name}",
        "platform": "microsoft365", "environment": "standard",
        "criticality": "standard", "status": "active",
        "owner": "platform-team", "owner_status": "active",
        "anyone_with_link_enabled": False,
        "external_sharing": "allowlist",
        "allowed_domains": ["partner.example"],
        "guest_access": "allowlist", "invite_link": "restricted",
        "users_can_install_apps": False,
        "mfa_enforced": True, "sso_enforced": True,
        "audit_enabled": True, "audit_retention_days": 365,
        "dlp_mode": "enforced",
        "retention_policies": [{"name": "default"}],
        "admin_count": 2, "last_access_review_days_ago": 30,
        "oauth_grants": [{
            "app_id": f"app-{name}", "verified_publisher": True,
            "scopes": ["User.Read"],
            "fingerprint": f"fp-{name}-" + "12" * 8}],
    }
    tenant.update(over)
    return tenant


def _bad_corpus():
    tenants = [
        _tenant("acme-link", environment="production",
                anyone_with_link_enabled=True),
        _tenant("acme-share", criticality="critical",
                external_sharing="unrestricted"),
        _tenant("acme-guest", environment="production",
                guest_access="unrestricted"),
        _tenant("acme-invite", environment="production",
                invite_link="public"),
        _tenant("acme-market", environment="production",
                users_can_install_apps=True),
        _tenant("acme-app-a", oauth_grants=[{
            "app_id": "SyncBroad", "verified_publisher": True,
            "scopes": ["Mail.ReadWrite"]}]),
        _tenant("acme-app-b", oauth_grants=[{
            "app_id": "SyncBroad", "verified_publisher": True,
            "scopes": ["Files.ReadWrite.All"]}]),
        _tenant("acme-unverified", environment="production",
                oauth_grants=[{
                    "app_id": "MysteryApp",
                    "verified_publisher": False,
                    "scopes": ["User.Read"]}]),
        _tenant("acme-dwd", environment="production",
                platform="google_workspace",
                domain_wide_delegation=[{
                    "client": "BackupBot",
                    "scopes": ["https://www.googleapis.com"
                               "/auth/drive"]}]),
        _tenant("acme-cred-prod", environment="production",
                oauth_grants=[], credential_fingerprints=[_FP]),
        _tenant("acme-cred-lab", environment="dev",
                oauth_grants=[], credential_fingerprints=[_FP]),
        _tenant("acme-consumer", criticality="critical",
                allowed_domains=["partner.example", "gmail.com"]),
        _tenant("acme-mfa", environment="production",
                mfa_enforced=False),
        _tenant("acme-sso", criticality="critical",
                sso_enforced=False),
        _tenant("acme-audit", environment="production",
                audit_enabled=False),
        _tenant("acme-audit-ret", criticality="critical",
                audit_retention_days=30),
        _tenant("acme-dlp", criticality="critical",
                dlp_mode="monitor_only"),
        _tenant("acme-retention", criticality="critical",
                retention_policies=[]),
        _tenant("acme-admins", environment="production",
                admin_count=12),
        _tenant("acme-ownerless", environment="production",
                owner=""),
        _tenant("acme-legacy", owner_status="terminated"),
        _tenant("acme-archived", status="archived", enabled=True),
        _tenant("acme-twin-a", tenant_id="id-duplicate"),
        _tenant("acme-twin-b", tenant_id="id-duplicate"),
        _tenant("acme-stale", criticality="critical",
                last_access_review_days_ago=500),
    ]
    for i in range(4):
        tenants.append(_tenant(
            f"acme-drift-{i}", policy_group="acme-drift-policy",
            external_sharing="unrestricted" if i == 0
            else "allowlist"))
    events = [
        {"tenant": "acme-ghost", "action": "external_share",
         "actor": "outsider", "status": "success"},
        {"tenant": "acme-link", "action": "external_share",
         "actor_type": "guest", "actor": "guest-1",
         "external": True, "target_domain": "gmail.com",
         "status": "success"},
    ]
    return tenants, events


_DISCOVERY = {
    "anyone_link_sharing_prod_tenant",
    "external_sharing_unrestricted_critical_tenant",
    "guest_access_unrestricted_prod_tenant",
    "public_invite_link_prod_workspace",
    "marketplace_install_unrestricted_prod_tenant",
    "oauth_broad_scope_app_shared_across_tenants",
    "oauth_unverified_app_granted_prod",
    "domain_wide_delegation_broad_prod_tenant",
    "app_credential_fingerprint_shared_across_tenants",
    "app_credential_fingerprint_shared_prod_nonprod",
    "consumer_domain_in_sharing_allowlist_critical",
    "mfa_not_enforced_prod_tenant",
    "sso_not_enforced_critical_tenant",
    "audit_log_disabled_prod_tenant",
    "audit_retention_short_critical_tenant",
    "dlp_not_enforced_critical_tenant",
    "retention_policy_absent_critical_tenant",
    "admin_sprawl_prod_tenant",
    "sharing_policy_drift_outlier",
    "ownerless_prod_tenant",
    "terminated_owner_active_tenant",
    "archived_tenant_still_enabled",
    "duplicate_tenant_identity",
    "stale_access_review_critical_tenant",
    "activity_event_unknown_tenant",
    "activity_event_external_share_by_guest",
}


def test_discovery_corpus_all_checks():
    tenants, events = _bad_corpus()
    findings, inventory = discover_saas_corpus(tenants,
                                               events=events)
    assert _ids(findings) == {
        f"saas.discovery.{name}" for name in _DISCOVERY}
    assert inventory["tenants"] == len(tenants)
    assert inventory["corpus_seeded_offline"] is True
    # Severity/tier discipline: provided data, never VERIFIED.
    assert all(str(f.confidence) == "POSSIBLE" or
               getattr(f.confidence, "value", f.confidence)
               == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert all(f.metadata.get("cwe") for f in findings)
    by_id = {f.metadata["check_id"]: f for f in findings}
    assert by_id["saas.discovery.domain_wide_delegation_broad_"
                 "prod_tenant"].severity == Severity.CRITICAL
    assert by_id["saas.discovery.oauth_unverified_app_granted_"
                 "prod"].severity == Severity.MEDIUM
    assert by_id["saas.discovery.anyone_link_sharing_prod_"
                 "tenant"].metadata["attack"] == "T1567"


def test_discovery_clean_corpus_silent():
    tenants = [
        _tenant(f"clean-{i}",
                environment="production" if i == 0 else "standard",
                criticality="critical" if i == 1 else "standard")
        for i in range(4)]
    findings, _ = discover_saas_corpus(
        tenants, events=[{"tenant": "clean-0",
                          "action": "share", "actor_type": "member",
                          "external": False, "status": "success"}])
    assert findings == []


def test_discovery_traps_silent():
    # Non-prod/standard tenants with bad shapes are not prod findings.
    dev = _tenant(
        "trap-dev", environment="dev", anyone_with_link_enabled=True,
        guest_access="unrestricted", invite_link="public",
        users_can_install_apps=True, mfa_enforced=False,
        sso_enforced=False, audit_enabled=False, admin_count=20,
        owner="", dlp_mode="monitor_only", retention_policies=[],
        last_access_review_days_ago=900,
        oauth_grants=[{"app_id": "Mystery",
                       "verified_publisher": False,
                       "scopes": ["Mail.ReadWrite"]}])
    assert discover_saas_corpus([dev])[0] == []
    # Partial export invents no absence findings.
    assert discover_saas_corpus([{
        "tenant": "trap-partial", "environment": "production"}])[0] \
        == []
    # Failed/system events, guest internal share, member external
    # share are benign aggregates.
    clean = [_tenant("trap-clean", environment="production")]
    assert discover_saas_corpus(clean, events=[
        {"tenant": "ghost", "action": "external_share",
         "status": "failure"},
        {"tenant": "system-scanner-1", "action": "export",
         "status": "success"},
        {"tenant": "trap-clean", "action": "share",
         "actor_type": "guest", "external": False,
         "status": "success"},
        {"tenant": "trap-clean", "action": "external_share",
         "actor_type": "member", "external": True,
         "status": "success"},
    ])[0] == []
    # Two of four policy peers unrestricted is policy, not drift.
    split = [_tenant(f"split-{i}", policy_group="split-policy",
                     external_sharing="unrestricted" if i < 2
                     else "allowlist") for i in range(4)]
    assert discover_saas_corpus(split)[0] == []
    # Fingerprint repeated inside one tenant; narrow verified app
    # shared; broad app in a single tenant: no cross-tenant finding.
    same = [
        _tenant("same-a", oauth_grants=[{
            "app_id": "NarrowApp", "verified_publisher": True,
            "scopes": ["User.Read"], "fingerprint": _FP}],
            credential_fingerprints=[_FP, _FP]),
        _tenant("same-b", oauth_grants=[{
            "app_id": "NarrowApp", "verified_publisher": True,
            "scopes": ["User.Read"]}]),
    ]
    assert discover_saas_corpus(same)[0] == []
    # Archived disabled + terminated owner; ownerless standard.
    assert discover_saas_corpus([
        _tenant("trap-archived", status="archived", enabled=False,
                owner_status="terminated"),
        _tenant("trap-ownerless", owner=""),
    ])[0] == []


def _by_name(tenants, name):
    return next(t for t in tenants if t["tenant"] == name)


def _diff_pair():
    baseline_tenants = [
        _tenant("d-link", environment="production"),
        _tenant("d-share"), _tenant("d-guest"), _tenant("d-market"),
        _tenant("d-oauth", environment="production"),
        _tenant("d-cred-a", oauth_grants=[],
                credential_fingerprints=["fp-a-" + "11" * 8]),
        _tenant("d-cred-b", oauth_grants=[],
                credential_fingerprints=["fp-b-" + "22" * 8]),
        _tenant("d-consumer"),
        _tenant("d-controls", criticality="critical"),
        _tenant("d-owner"),
        _tenant("d-archived", status="archived", enabled=False),
    ]
    baseline = {"tenants": baseline_tenants,
                "activity_events": [{
                    "tenant": "d-link", "action": "share",
                    "status": "success"}]}
    current = copy.deepcopy(baseline)
    tenants = current["tenants"]
    _by_name(tenants, "d-link")["anyone_with_link_enabled"] = True
    _by_name(tenants, "d-share")["external_sharing"] = "unrestricted"
    _by_name(tenants, "d-guest")["guest_access"] = "unrestricted"
    _by_name(tenants, "d-market")["users_can_install_apps"] = True
    _by_name(tenants, "d-oauth")["oauth_grants"].append({
        "app_id": "BroadNew", "verified_publisher": True,
        "scopes": ["Mail.ReadWrite"]})
    _by_name(tenants, "d-cred-a")["credential_fingerprints"] = [_FP]
    _by_name(tenants, "d-cred-b")["credential_fingerprints"] = [_FP]
    _by_name(tenants, "d-consumer")["allowed_domains"] = [
        "partner.example", "gmail.com"]
    controls = _by_name(tenants, "d-controls")
    controls.update(mfa_enforced=False, sso_enforced=False,
                    audit_enabled=False, audit_retention_days=30,
                    dlp_mode="monitor_only", retention_policies=[],
                    admin_count=9, last_access_review_days_ago=500)
    _by_name(tenants, "d-owner")["owner"] = ""
    _by_name(tenants, "d-archived")["enabled"] = True
    current["activity_events"].append({
        "tenant": "d-ghost", "action": "external_share",
        "status": "success"})
    return baseline, current


_DIFF = {
    "anyone_link_sharing_introduced_prod",
    "external_sharing_broadened",
    "guest_access_broadened",
    "marketplace_install_unrestricted_introduced",
    "oauth_broad_scope_grant_introduced_prod",
    "app_credential_fingerprint_newly_shared",
    "consumer_domain_added_to_allowlist",
    "mfa_enforcement_removed",
    "sso_enforcement_removed",
    "audit_log_disabled_since_baseline",
    "audit_retention_shortened_below_threshold",
    "dlp_enforcement_weakened",
    "retention_policy_removed",
    "admin_sprawl_crossed_threshold",
    "tenant_became_ownerless_or_terminated",
    "archived_tenant_newly_enabled",
    "access_review_staleness_crossed_threshold",
    "new_shadow_activity_event",
}


def test_differential_regressions_all_checks():
    baseline, current = _diff_pair()
    findings, summary = analyze_saas_differential(baseline, current)
    assert _ids(findings) == {f"saas.diff.{name}" for name in _DIFF}
    assert summary["baseline_tenants"] == len(baseline["tenants"])
    assert all(f.tier == "observed" for f in findings)
    assert all(getattr(f.confidence, "value", f.confidence)
               == "POSSIBLE" for f in findings)


def test_differential_twins_silent():
    baseline, current = _diff_pair()
    assert analyze_saas_differential(baseline, baseline)[0] == []
    # Improvement direction is not a regression.
    assert analyze_saas_differential(current, baseline)[0] == []
    # Benign growth: new clean prod tenant.
    grown = copy.deepcopy(baseline)
    grown["tenants"].append(_tenant("d-new",
                                    environment="production"))
    assert analyze_saas_differential(baseline, grown)[0] == []
    # Benign changes: active owner change, narrower sharing, more
    # retention, small admin growth under threshold.
    benign = copy.deepcopy(baseline)
    tenant = _by_name(benign["tenants"], "d-share")
    tenant.update(owner="other-team", external_sharing="disabled",
                  audit_retention_days=730, admin_count=3,
                  allowed_domains=["partner.example",
                                   "partner2.example"])
    assert analyze_saas_differential(baseline, benign)[0] == []


def test_bundle_analyze_and_paths(tmp_path):
    tenants, events = _bad_corpus()
    bundle = {"tenant_corpus": tenants, "activity_events": events,
              "platform": "microsoft365",
              "sharepoint": {"anyone_with_link_enabled": True}}
    result = analyze_saas_posture(bundle)
    ids = _ids(result.findings)
    assert "saas.discovery.anyone_link_sharing_prod_tenant" in ids
    assert "saas_posture.sharing_anyone_with_link" in ids
    assert result.discovery["tenants"] == len(tenants)
    assert result.to_dict()["discovery"]["findings"] >= 26
    assert result.to_scan_result().metadata["discovery"]

    baseline, current = _diff_pair()
    result = analyze_saas_posture(
        {"baseline_snapshot": baseline,
         "current_snapshot": current})
    assert _ids(result.findings) == {
        f"saas.diff.{name}" for name in _DIFF}

    path = tmp_path / "tenant-corpus.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    via_paths = analyze_saas_posture_paths([str(path)])
    assert "saas.discovery.anyone_link_sharing_prod_tenant" in \
        _ids(via_paths.findings)
    scanner = SaasPostureScanner(
        None, SimpleNamespace(saas_posture_paths=[str(path)]))
    scan = scanner.scan()
    assert scan.metadata["discovery"]["tenants"] == len(tenants)
    via_text = analyze_saas_posture(json.dumps(
        {"saas_tenants": tenants, "activity_events": events}))
    assert "saas.discovery.anyone_link_sharing_prod_tenant" in \
        _ids(via_text.findings)


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.lane_depth import LANE_DEPTH
    from app.saas_posture_diff import CHECK_IDS
    ids = {c.id for c in list_checks("saas_posture")}
    assert set(CHECK_IDS) <= ids
    assert len(CHECK_IDS) == 44
    assert len(ids) == 79
    entry = LANE_DEPTH["saas_posture"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 10
    assert {"discovery", "differential", "intel"} <= set(
        entry.features)


def test_malformed_no_crash():
    deep = current = {}
    for _ in range(200):
        current["a"] = {}
        current = current["a"]
    for corpus in (None, 42, "text", [], [None, {"apps": "x"}],
                   {"tenants": [None, {"tenant": 1}]}, deep):
        findings, inventory = discover_saas_corpus(corpus)
        assert isinstance(findings, list)
        assert isinstance(inventory, dict)
    assert analyze_saas_differential(None, None)[0] == []
    result = analyze_saas_posture(
        {"tenant_corpus": deep, "activity_events": [None, {"x": 1}]})
    assert result.findings is not None
