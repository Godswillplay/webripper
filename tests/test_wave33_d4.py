"""Wave 33 D4: privacy corpus discovery + differential.

Local fixtures only (provided processing-system snapshots +
data-activity aggregates).  Discovery is corpus-seeded
offline; aggregates are provided data, never VERIFIED; no
consent flow is crawled, no third party contacted and raw
personal data is masked only, never shown.
"""
from __future__ import annotations

import copy
import json

from app.models import RipReport, RipperSettings
from app.privacy import (
    PrivacyScanner, analyze_privacy,
    analyze_privacy_differential, discover_privacy_corpus)

_FP = "fp-subject-" + "cd" * 16
_RAW_EMAIL = "alice.person@acme-corp.com"
_RAW_CARD = "4539 1488 0343 6467"


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _system(name, **over):
    system = {
        "system": name, "system_id": f"id-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "privacy-team",
        "owner_status": "active", "enabled": True,
        "consent_default": "denied",
        "pre_consent_tracking": False,
        "post_reject_tracking": False,
        "gpc_honored": True,
        "reject_option_available": True,
        "retention_days": 365, "retention_indefinite": False,
        "deletion_mechanism": True, "dsr_mechanism": True,
        "sale_share": False, "opt_out_available": True,
        "data_categories": ["email", "account"],
        "limit_use_available": True,
        "parental_consent": True,
        "tracker_count": 3, "sdk_consent_gate": True,
        "international_transfer": False,
        "transfer_safeguard": True,
        "dsar_response_days": 20,
        "last_review_days_ago": 30, "last_activity_days_ago": 0,
        "subject_fingerprints": [f"fp-{name}-" + "34" * 8],
    }
    system.update(over)
    return system


def _bad_corpus():
    prod = {"environment": "production"}
    systems = [
        _system("consent-default", consent_default="granted",
                **prod),
        _system("pre-consent", pre_consent_tracking=True, **prod),
        _system("post-reject", post_reject_tracking=True, **prod),
        _system("gpc-ignored", gpc_honored=False, **prod),
        _system("dark-pattern", reject_option_available=False,
                bundled_consent=True, **prod),
        _system("retention", retention_indefinite=True, **prod),
        _system("rights-absent", deletion_mechanism=False,
                **prod),
        _system("sale-share", sale_share=True,
                opt_out_available=False, **prod),
        _system("sensitive", data_categories=["health"],
                limit_use_available=False, **prod),
        _system("biometric", emotion_recognition=True, **prod),
        # Base-analyzer driven: nested export carries replay.
        _system("replay", export=(
            "session_replay = enabled (record all keystrokes "
            "and form input)"), **prod),
        _system("tracker-sprawl", tracker_count=45, **prod),
        _system("transfer", international_transfer=True,
                transfer_safeguard=False, **prod),
        _system("egress", pii_egress_third_party=True, **prod),
        _system("reidentification", k_anonymity=2, **prod),
        _system("dsar-overdue", dsar_response_days=90, **prod),
        _system("precise-geo", precise_geolocation=True, **prod),
        _system("subject-prod", subject_fingerprints=[_FP],
                **prod),
        _system("subject-lab", environment="lab",
                subject_fingerprints=[_FP]),
        _system("ownerless", owner="", **prod),
        _system("legacy-owner", owner_status="terminated"),
        _system("retired", status="decommissioned",
                enabled=True),
        _system("dup-a", system_id="id-duplicate"),
        _system("dup-b", system_id="id-duplicate"),
        _system("stale-review", criticality="critical",
                last_review_days_ago=500),
        _system("silent", criticality="critical",
                last_activity_days_ago=45),
    ]
    for i in range(4):
        systems.append(_system(
            f"drift-{i}", policy_group="acme-privacy",
            gpc_honored=(i != 0)))
    events = [
        {"system": "ghost-collector", "status": "success",
         "kind": "collection"},
        {"system": "egress", "status": "success",
         "action": "bulk_export"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
    "privacy.discovery.consent_default_granted_prod_system",
    "privacy.discovery.pre_consent_tracking_indicator_prod_system",
    "privacy.discovery.post_reject_tracking_indicator_prod_system",
    "privacy.discovery.gpc_not_honored_prod_system",
    "privacy.discovery.consent_dark_pattern_prod_system",
    "privacy.discovery.indefinite_or_excessive_retention_prod_system",
    "privacy.discovery.deletion_or_dsr_mechanism_absent_prod_system",
    "privacy.discovery.sale_share_without_opt_out_prod_system",
    "privacy.discovery.sensitive_or_childrens_data_unprotected_prod_system",
    "privacy.discovery.biometric_emotion_or_inferred_sensitive_prod_system",
    "privacy.discovery.session_replay_or_fingerprinting_prod_system",
    "privacy.discovery.tracker_sprawl_or_ungated_sdk_prod_system",
    "privacy.discovery.international_transfer_without_safeguard_prod_system",
    "privacy.discovery.pii_egress_or_bulk_dataset_prod_system",
    "privacy.discovery.reidentification_risk_prod_system",
    "privacy.discovery.dsar_response_overdue_prod_system",
    "privacy.discovery.precise_geolocation_or_ad_id_prod_system",
    "privacy.discovery.subject_fingerprint_shared_across_systems",
    "privacy.discovery.subject_fingerprint_shared_prod_nonprod",
    "privacy.discovery.policy_drift_outlier",
    "privacy.discovery.ownerless_prod_system",
    "privacy.discovery.terminated_owner_active_system",
    "privacy.discovery.decommissioned_system_still_active",
    "privacy.discovery.duplicate_system_identity",
    "privacy.discovery.stale_review_critical_system",
    "privacy.discovery.silent_critical_system",
    "privacy.discovery.activity_unknown_system",
    "privacy.discovery.activity_sensitive_export_aggregate",
}


def test_discovery_bad_corpus_all_checks_possible_ceiling():
    systems, events = _bad_corpus()
    findings, inventory = discover_privacy_corpus(
        systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert inventory["systems"] == len(systems)
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["provided_data_only"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert all(f.metadata["tier"] == "observed" for f in findings)
    blob = " ".join(
        f.title + f.evidence + f.description
        + json.dumps(f.metadata) for f in findings)
    assert _FP not in blob
    assert _RAW_EMAIL not in blob and _RAW_CARD not in blob
    by_id = {f.metadata["check_id"]: f for f in findings}
    assert by_id[
        "privacy.discovery.gpc_not_honored_prod_system"
    ].severity.value == "HIGH"
    assert by_id[
        "privacy.discovery.consent_dark_pattern_prod_system"
    ].severity.value == "MEDIUM"


def test_discovery_clean_corpus_quiet():
    systems = [_system(
        f"clean-{i}",
        environment="production" if i == 0 else "standard",
        criticality="critical" if i == 1 else "standard")
        for i in range(4)]
    events = [{"system": "clean-0", "status": "success",
               "kind": "collection"}]
    findings, _ = discover_privacy_corpus(
        systems, events=events)
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_systems = [
        _system("controls", environment="production"),
        _system("subject-a",
                subject_fingerprints=["fp-a-" + "56" * 8]),
        _system("subject-b",
                subject_fingerprints=["fp-b-" + "78" * 8]),
        _system("owner-src"),
        _system("retired", status="decommissioned",
                enabled=False),
        _system("review-src", last_review_days_ago=200),
    ]
    baseline = {"systems": baseline_systems,
                "activity_aggregates": [{
                    "system": "controls", "status": "success",
                    "kind": "collection"}]}
    current = copy.deepcopy(baseline)
    by_name = {s["system"]: s for s in current["systems"]}
    by_name["controls"].update(
        consent_default="granted",
        pre_consent_tracking=True,
        post_reject_tracking=True,
        gpc_honored=False,
        reject_option_available=False,
        retention_days=3650,
        deletion_mechanism=False,
        sale_share=True, opt_out_available=False,
        data_categories=["health"], limit_use_available=False,
        emotion_recognition=True,
        session_replay=True,
        tracker_count=60,
        international_transfer=True,
        transfer_safeguard=False,
        pii_egress_third_party=True,
        reidentification_risk=True)
    by_name["subject-a"]["subject_fingerprints"] = [_FP]
    by_name["subject-b"]["subject_fingerprints"] = [_FP]
    by_name["owner-src"]["owner"] = ""
    by_name["retired"]["enabled"] = True
    by_name["review-src"]["last_review_days_ago"] = 700
    current["activity_aggregates"].append(
        {"system": "shadow-collector", "status": "success",
         "kind": "collection"})
    return baseline, current


_DIFF_EXPECTED = {
    "privacy.diff.consent_default_granted",
    "privacy.diff.pre_consent_tracking_appeared",
    "privacy.diff.post_reject_tracking_appeared",
    "privacy.diff.gpc_honoring_lost",
    "privacy.diff.consent_dark_pattern_appeared",
    "privacy.diff.retention_crossed_threshold",
    "privacy.diff.rights_mechanism_removed",
    "privacy.diff.sale_share_without_opt_out_appeared",
    "privacy.diff.sensitive_childrens_unprotected_appeared",
    "privacy.diff.biometric_emotion_appeared",
    "privacy.diff.session_replay_fingerprinting_appeared",
    "privacy.diff.tracker_sprawl_appeared",
    "privacy.diff.transfer_safeguard_lost",
    "privacy.diff.pii_egress_bulk_appeared",
    "privacy.diff.reidentification_appeared",
    "privacy.diff.subject_fingerprint_newly_shared",
    "privacy.diff.system_became_ownerless_or_terminated",
    "privacy.diff.decommissioned_system_newly_active",
    "privacy.diff.review_staleness_crossed_threshold",
    "privacy.diff.new_shadow_activity_source",
}


def test_differential_regressions():
    baseline, current = _diff_pair()
    findings, inventory = analyze_privacy_differential(
        baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert inventory["baseline_systems"] == 6
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in " ".join(
        f.title + f.evidence + f.description for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_privacy_differential(
        baseline, baseline)[0] == []
    assert analyze_privacy_differential(
        current, baseline)[0] == []


def test_traps_nonprod_partial_failed_known_system_events():
    systems = [
        _system("trap-dev", environment="dev",
                consent_default="granted",
                pre_consent_tracking=True, owner="",
                gpc_honored=False, retention_indefinite=True,
                tracker_count=99),
        _system("trap-retired", status="decommissioned",
                enabled=False, owner_status="terminated"),
        {"system": "trap-partial", "environment": "production"},
        # Expected shapes: sensitive data with limit-use,
        # children's data with parental consent, sale/share
        # with opt-out and transfer with safeguard are not
        # indicators.
        _system("trap-expected", environment="production",
                data_categories=["health", "children"],
                limit_use_available=True,
                parental_consent=True,
                sale_share=True, opt_out_available=True,
                international_transfer=True,
                transfer_safeguards=["SCCs"],
                transfer_safeguard=True),
    ]
    events = [
        {"system": "trap-ghost", "status": "failed",
         "action": "bulk_export"},
        {"system": "cmp-consent", "status": "success",
         "kind": "collection"},
        {"system": "trap-dev", "status": "denied",
         "action": "sell_personal_data"},
    ]
    findings, _ = discover_privacy_corpus(
        systems, events=events)
    assert findings == [], _ids(findings)


def test_masking_raw_pii_in_system_label():
    systems = [_system(
        _RAW_EMAIL, environment="production",
        gpc_honored=False)]
    findings, _ = discover_privacy_corpus(systems)
    assert findings
    blob = json.dumps(
        [{"title": f.title, "evidence": f.evidence,
          "description": f.description,
          "metadata": f.metadata} for f in findings])
    assert _RAW_EMAIL not in blob
    assert "a***@acme-corp.com" in blob


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    systems, events = _bad_corpus()
    bundle = {"privacy_corpus": systems,
              "privacy_activity_aggregates": events,
              "records": f"customer {_RAW_EMAIL} "
                         f"card {_RAW_CARD}\n"}
    result = analyze_privacy(bundle)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    # Base findings are untouched by the additive bundle merge
    # and stay masked.
    assert any(f.metadata.get("kind")
               == "privacy-pii-payment-card"
               for f in result.findings)
    assert all(f.confidence != "VERIFIED"
               for f in result.findings)
    assert _RAW_EMAIL not in json.dumps(result.to_dict())
    assert _RAW_CARD not in json.dumps(result.to_dict())
    assert result.summary["discovery"]["systems"] == len(systems)
    # Generic corpus/events/baseline/current keys route too.
    baseline, current = _diff_pair()
    result2 = analyze_privacy(
        {"baseline": baseline, "current": current})
    assert _DIFF_EXPECTED <= _ids(result2.findings)
    assert result2.summary["differential"][
        "baseline_systems"] == 6
    result3 = analyze_privacy(
        {}, privacy_baseline_snapshot=baseline,
        privacy_current_snapshot=current)
    assert _DIFF_EXPECTED <= _ids(result3.findings)
    (tmp_path / "privacy-bundle.json").write_text(
        json.dumps({"corpus": systems, "events": events}),
        encoding="utf-8")
    scanner = PrivacyScanner(
        RipReport(url="http://127.0.0.1:8080"),
        RipperSettings(url="http://127.0.0.1:8080",
                       privacy_paths=[str(tmp_path)]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= {
        f.metadata.get("check_id") for f in scan.findings}
    assert scan.metadata["discovery"]["systems"] == len(systems)
    assert all(f.confidence != "VERIFIED" for f in scan.findings)
    assert all(f.tier == "observed" for f in scan.findings
               if (f.metadata.get("check_id") or "")
               .startswith("privacy.discovery."))


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.lane_depth import LANE_DEPTH
    from app.privacy_diff import CHECK_IDS as DIFF_IDS
    catalog = {c.id for c in list_checks("privacy")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 145
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["privacy"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 12
