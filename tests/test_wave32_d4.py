"""Wave 32 D4: network_ad corpus discovery + differential.

Local fixtures only (provided directory/domain/DC snapshots +
auth/directory-event aggregates).  Discovery is corpus-seeded
offline; aggregates are provided data, never VERIFIED; no
directory is contacted, no bind/authentication attempted and
no credential is used.
"""
from __future__ import annotations

import copy
import json

from app.models import RipReport, RipperSettings
from app.network_ad import (
    NetworkAdScanner, analyze_network_ad_data,
    analyze_network_ad_differential, discover_network_ad_corpus)

_FP = "fp-cred-" + "ab" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _domain(name, **over):
    domain = {
        "domain": name, "domain_id": f"id-{name}",
        "forest": f"forest-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "identity-team",
        "owner_status": "active", "enabled": True,
        "smb_signing_required": True,
        "smb_encryption_required": True,
        "ldap_signing_required": True,
        "ldap_channel_binding": "always",
        "anonymous_ldap_bind": False,
        "audit_logging_enabled": True,
        "audit_retention_days": 365,
        "password_policy": {
            "min_length": 14, "complexity_enabled": True,
            "lockout_threshold": 5, "max_password_age_days": 90,
            "password_history": 24},
        "privileged_group_member_count": 6,
        "kerberos_encryption_types": ["AES128", "AES256"],
        "last_review_days_ago": 30, "last_activity_days_ago": 0,
        "credential_fingerprints": [f"fp-{name}-" + "12" * 8],
    }
    domain.update(over)
    return domain


def _bad_corpus():
    prod = {"environment": "production"}
    adcs_export = {"adcs": {"templates": [{
        "name": "VulnUser", "schema_version": 2,
        "enrollee_supplies_subject": True,
        "ekus": ["1.3.6.1.5.5.7.3.2"],
        "manager_approval": False,
        "enrollment_permissions": [
            {"principal": "Domain Users",
             "rights": ["Enroll"]}]}]}}
    domains = [
        _domain("smb-off.example", smb_signing_required=False,
                **prod),
        _domain("ldap-off.example", ldap_channel_binding="never",
                **prod),
        _domain("anon.example", anonymous_ldap_bind=True, **prod),
        _domain("audit-off.example", audit_logging_enabled=False,
                **prod),
        _domain("retention.example", audit_retention_days=14,
                **prod),
        _domain("weak-policy.example",
                password_policy={"min_length": 7,
                                 "complexity_enabled": False,
                                 "lockout_threshold": 0},
                **prod),
        _domain("sprawl.example",
                privileged_group_member_count=45, **prod),
        _domain("rc4.example",
                kerberos_encryption_types=["RC4", "AES256"],
                **prod),
        _domain("delegation.example",
                unconstrained_delegation_accounts=["svc-web"],
                **prod),
        _domain("asrep.example",
                asrep_roastable_accounts=["legacy-user"], **prod),
        _domain("kerberoast.example",
                kerberoastable_accounts=["svc-sql"], **prod),
        _domain("stale-priv.example",
                stale_privileged_accounts=["old-admin"], **prod),
        _domain("dcsync.example",
                dcsync_holders=["helpdesk-lead"], **prod),
        # Base-analyzer driven: nested export carries ESC1.
        _domain("adcs.example", export=adcs_export, **prod),
        _domain("tiering.example",
                tiering_violations=[{"account": "da-user",
                                     "host": "ws-01"}], **prod),
        _domain("dns.example", dns_zone_transfer_allowed=True,
                **prod),
        _domain("legacy.example", llmnr_enabled=True,
                ntlmv1_enabled=True, **prod),
        _domain("cred-prod.example", credential_fingerprints=[_FP],
                **prod),
        _domain("cred-lab.example", environment="lab",
                credential_fingerprints=[_FP]),
        _domain("ownerless.example", owner="", **prod),
        _domain("legacy-owner.example",
                owner_status="terminated"),
        _domain("retired.example", status="decommissioned",
                enabled=True),
        _domain("dup-a.example", domain_id="id-duplicate"),
        _domain("dup-b.example", domain_id="id-duplicate"),
        _domain("stale-review.example", criticality="critical",
                last_review_days_ago=500),
        _domain("silent.example", criticality="critical",
                last_replication_days_ago=45),
    ]
    for i in range(4):
        domains.append(_domain(
            f"drift-{i}.example", policy_group="acme-directory",
            ldap_signing_required=(i != 0)))
    events = [
        {"domain": "ghost.example", "status": "success",
         "kind": "auth"},
        {"domain": "smb-off.example", "status": "success",
         "action": "dcsync"},
    ]
    return domains, events


_DISCOVERY_EXPECTED = {
    "network_ad.discovery.smb_signing_or_encryption_disabled_prod_domain",
    "network_ad.discovery.ldap_signing_or_channel_binding_disabled_prod_domain",
    "network_ad.discovery.anonymous_ldap_bind_prod_domain",
    "network_ad.discovery.audit_logging_disabled_prod_domain",
    "network_ad.discovery.short_audit_retention_prod_domain",
    "network_ad.discovery.weak_password_policy_prod_domain",
    "network_ad.discovery.privileged_group_sprawl_prod_domain",
    "network_ad.discovery.kerberos_weak_encryption_indicator_prod_domain",
    "network_ad.discovery.unconstrained_delegation_indicator_prod_domain",
    "network_ad.discovery.asrep_roastable_indicator_prod_domain",
    "network_ad.discovery.kerberoastable_spn_indicator_prod_domain",
    "network_ad.discovery.stale_privileged_account_indicator_prod_domain",
    "network_ad.discovery.dcsync_shadow_credential_indicator_prod_domain",
    "network_ad.discovery.adcs_esc_indicator_prod_domain",
    "network_ad.discovery.tiering_attack_path_indicator_prod_domain",
    "network_ad.discovery.dns_zone_transfer_unsigned_indicator_prod_domain",
    "network_ad.discovery.legacy_auth_name_resolution_indicator_prod_domain",
    "network_ad.discovery.credential_fingerprint_shared_across_domains",
    "network_ad.discovery.credential_fingerprint_shared_prod_nonprod",
    "network_ad.discovery.policy_drift_outlier",
    "network_ad.discovery.ownerless_prod_domain",
    "network_ad.discovery.terminated_owner_active_domain",
    "network_ad.discovery.decommissioned_domain_still_active",
    "network_ad.discovery.duplicate_domain_identity",
    "network_ad.discovery.stale_review_critical_domain",
    "network_ad.discovery.silent_critical_domain",
    "network_ad.discovery.activity_unknown_domain",
    "network_ad.discovery.activity_privileged_auth_aggregate",
}


def test_discovery_bad_corpus_all_checks_possible_ceiling():
    domains, events = _bad_corpus()
    findings, inventory = discover_network_ad_corpus(
        domains, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert inventory["domains"] == len(domains)
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["provided_data_only"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert all(f.metadata["tier"] == "observed" for f in findings)
    assert _FP not in " ".join(
        f.title + f.evidence + f.description for f in findings)


def test_discovery_clean_corpus_quiet():
    domains = [_domain(
        f"clean-{i}.example",
        environment="production" if i == 0 else "standard",
        criticality="critical" if i == 1 else "standard")
        for i in range(4)]
    events = [{"domain": "clean-0.example", "status": "success",
               "kind": "auth"}]
    findings, _ = discover_network_ad_corpus(
        domains, events=events)
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_domains = [
        _domain("controls.example", environment="production"),
        _domain("cred-a.example",
                credential_fingerprints=["fp-a-" + "34" * 8]),
        _domain("cred-b.example",
                credential_fingerprints=["fp-b-" + "56" * 8]),
        _domain("owner-src.example"),
        _domain("retired.example", status="decommissioned",
                enabled=False),
        _domain("review-src.example", last_review_days_ago=200),
    ]
    baseline = {"domains": baseline_domains,
                "activity_aggregates": [{
                    "domain": "controls.example",
                    "status": "success", "kind": "auth"}]}
    current = copy.deepcopy(baseline)
    by_name = {d["domain"]: d for d in current["domains"]}
    by_name["controls.example"].update(
        smb_signing_required=False,
        ldap_signing_required=False,
        anonymous_ldap_bind=True,
        audit_logging_enabled=False,
        audit_retention_days=7,
        password_policy={"min_length": 7,
                         "complexity_enabled": False,
                         "lockout_threshold": 0},
        privileged_group_member_count=45,
        kerberos_encryption_types=["DES"],
        unconstrained_delegation_accounts=["svc-web"],
        asrep_roastable_accounts=["legacy-user"],
        stale_privileged_accounts=["old-admin"],
        dcsync_holders=["helpdesk-lead"],
        adcs_esc_indicators=["ESC1"],
        attack_paths=[{"source": "user", "target": "da"}],
        ntlmv1_enabled=True)
    by_name["cred-a.example"]["credential_fingerprints"] = [_FP]
    by_name["cred-b.example"]["credential_fingerprints"] = [_FP]
    by_name["owner-src.example"]["owner"] = ""
    by_name["retired.example"]["enabled"] = True
    by_name["review-src.example"]["last_review_days_ago"] = 700
    current["activity_aggregates"].append(
        {"domain": "shadow.example", "status": "success",
         "kind": "auth"})
    return baseline, current


_DIFF_EXPECTED = {
    "network_ad.diff.smb_signing_or_encryption_disabled",
    "network_ad.diff.ldap_signing_or_channel_binding_disabled",
    "network_ad.diff.anonymous_ldap_bind_enabled",
    "network_ad.diff.audit_logging_disabled",
    "network_ad.diff.retention_crossed_threshold",
    "network_ad.diff.password_policy_weakened",
    "network_ad.diff.privileged_group_count_crossed_threshold",
    "network_ad.diff.kerberos_weak_encryption_indicator_appeared",
    "network_ad.diff.unconstrained_delegation_indicator_appeared",
    "network_ad.diff.roastable_account_indicator_appeared",
    "network_ad.diff.stale_privileged_account_indicator_appeared",
    "network_ad.diff.dcsync_shadow_credential_indicator_appeared",
    "network_ad.diff.adcs_esc_indicator_appeared",
    "network_ad.diff.tiering_attack_path_indicator_appeared",
    "network_ad.diff.legacy_dns_auth_indicator_appeared",
    "network_ad.diff.credential_fingerprint_newly_shared",
    "network_ad.diff.domain_became_ownerless_or_terminated",
    "network_ad.diff.decommissioned_domain_newly_active",
    "network_ad.diff.review_staleness_crossed_threshold",
    "network_ad.diff.new_shadow_activity_source",
}


def test_differential_regressions():
    baseline, current = _diff_pair()
    findings, inventory = analyze_network_ad_differential(
        baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert inventory["baseline_domains"] == 6
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_network_ad_differential(
        baseline, baseline)[0] == []
    assert analyze_network_ad_differential(
        current, baseline)[0] == []


def test_traps_nonprod_partial_failed_known_domain_events():
    domains = [
        _domain("trap-dev.example", environment="dev",
                smb_signing_required=False,
                ldap_signing_required=False, owner="",
                audit_logging_enabled=False,
                audit_retention_days=1,
                kerberos_encryption_types=["RC4"]),
        _domain("trap-retired.example", status="decommissioned",
                enabled=False, owner_status="terminated"),
        {"domain": "trap-partial.example",
         "environment": "production"},
        # Expected shapes: DC delegation/DCSync holders and a
        # gMSA AES-only SPN account are not indicators.
        _domain("trap-expected.example",
                environment="production",
                unconstrained_delegation_accounts=["dc01"],
                dcsync_holders=["krbtgt",
                                "Enterprise Domain Controllers"],
                accounts=[{
                    "name": "gmsa-sql$", "gmsa": True,
                    "spn": ["MSSQLSvc/db.example:1433"],
                    "encryption_types": ["AES256"],
                    "password_age_days": 30}]),
    ]
    events = [
        {"domain": "trap-ghost.example", "status": "failed",
         "action": "dcsync"},
        {"domain": "krbtgt", "status": "success", "kind": "auth"},
        {"domain": "trap-dev.example", "status": "denied",
         "action": "add_to_domain_admins"},
    ]
    findings, _ = discover_network_ad_corpus(
        domains, events=events)
    assert findings == [], _ids(findings)


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    domains, events = _bad_corpus()
    bundle = {"network_ad_corpus": domains,
              "network_ad_activity_aggregates": events,
              "hosts": [{
                  "host": "dc01.example",
                  "smb": {"signing_required": False}}]}
    result = analyze_network_ad_data(None, bundle)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    # Base findings are untouched by the additive bundle merge.
    assert any("SMB signing" in f.title for f in result.findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert result.metadata["discovery"]["domains"] == len(domains)
    # Generic corpus/events/baseline/current keys route too.
    baseline, current = _diff_pair()
    result2 = analyze_network_ad_data(
        None, {"baseline": baseline, "current": current})
    assert _DIFF_EXPECTED <= _ids(result2.findings)
    assert result2.metadata["differential"][
        "baseline_domains"] == 6
    result3 = analyze_network_ad_data(
        None, {}, network_ad_baseline_snapshot=baseline,
        network_ad_current_snapshot=current)
    assert _DIFF_EXPECTED <= _ids(result3.findings)
    (tmp_path / "network-ad-bundle.json").write_text(
        json.dumps({"corpus": domains, "events": events}),
        encoding="utf-8")
    scanner = NetworkAdScanner(
        RipReport(url="http://127.0.0.1:8080"),
        RipperSettings(url="http://127.0.0.1:8080",
                       network_ad_paths=[str(tmp_path)]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= {
        f.metadata.get("check_id") for f in scan.findings}
    assert scan.metadata["discovery"]["domains"] == len(domains)
    assert all(f.confidence != "VERIFIED" for f in scan.findings)
    assert all(f.tier == "observed" for f in scan.findings
               if (f.metadata.get("check_id") or "")
               .startswith("network_ad.discovery."))


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.lane_depth import LANE_DEPTH
    from app.network_ad_diff import CHECK_IDS as DIFF_IDS
    catalog = {c.id for c in list_checks("network_ad")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 67
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["network_ad"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 12
