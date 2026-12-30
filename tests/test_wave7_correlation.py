"""Wave 7 lane 3: cross-lane correlation chain families 18-23.

GT-style planted chain cases (must chain) + traps (must not chain):
unrelated findings, single-hop only, title-only lookalikes without a
real check_id, wrong-lane spoofed check_ids, sub-MEDIUM weakest hops,
and duplicate floods (dedup/bounds). Weakest-hop severity/confidence/
tier: a chain never upgrades any hop.
"""
from __future__ import annotations

import json

from app.correlator import correlate
from app.models import Finding, ReconReport, ScanResult, Severity


def f(cat, check, title, sev=Severity.HIGH, conf="LIKELY",
      tier="observed", **meta):
    m = {"check_id": check, "kind": check, "tier": tier}
    m.update(meta)
    return Finding(severity=sev, category=cat, title=title,
                   description="", evidence=title, confidence=conf,
                   tier=tier, metadata=m)


def names(chains):
    return [c.name for c in chains]


def by_family(chains, family):
    return [c for c in chains
            if (c.metadata or {}).get("family") == family]


# ---------------------------------------------------------------- planted

def test_chain18_identity_to_cloud():
    chains = correlate([
        f("identity_sso", "identity_sso.saml.unsigned_assertions",
          "SAML unsigned assertions"),
        f("cloud_ciem", "cloud_ciem.aws_privesc_path",
          "Cloud privilege escalation path", sev=Severity.CRITICAL),
    ])
    got = by_family(chains, "identity_to_cloud")
    assert len(got) == 1, names(chains)
    c = got[0]
    assert c.metadata["chain_id"] == 18
    assert [s.source for s in c.steps] == ["identity_sso", "cloud_ciem"]
    # weakest hop: HIGH identity caps CRITICAL cloud hop
    assert c.severity == Severity.HIGH
    assert c.metadata["weakest_hop"]["check_id"] == \
        "identity_sso.saml.unsigned_assertions"


def test_chain19_cicd_supply_container_three_hop():
    chains = correlate([
        f("cicd_pipeline", "cicd_pipeline.pwn_request", "pwn request"),
        f("supply_chain", "supply_chain.attestation_missing",
          "Attestation missing", sev=Severity.MEDIUM),
        f("container_image", "container_image.root_user",
          "Container runs as root", sev=Severity.MEDIUM),
    ])
    got = by_family(chains, "cicd_supply_container")
    assert len(got) == 1, names(chains)
    assert len(got[0].steps) == 3
    assert got[0].severity == Severity.MEDIUM  # weakest hop
    assert got[0].metadata["lanes"] == [
        "cicd_pipeline", "supply_chain", "container_image"]


def test_chain19_two_hop_without_container():
    chains = correlate([
        f("cicd_pipeline", "cicd_pipeline.unpinned_action_tag",
          "Unpinned action", sev=Severity.MEDIUM),
        f("supply_chain", "dependency-confusion-public-overlap",
          "Dependency confusion overlap"),
    ])
    got = by_family(chains, "cicd_supply_container")
    assert len(got) == 1 and len(got[0].steps) == 2, names(chains)


def test_chain20_email_osint_to_identity():
    chains = correlate([
        f("osint_defense", "dmarc-missing", "No DMARC record",
          sev=Severity.MEDIUM),
        f("identity_sso", "identity_sso.mfa.legacy_auth_enabled",
          "Legacy auth enabled"),
    ])
    got = by_family(chains, "email_osint_to_identity")
    assert len(got) == 1, names(chains)
    assert got[0].severity == Severity.MEDIUM


def test_chain20_email_lane_kind_variant():
    chains = correlate([
        f("email_security", "mail-open-relay", "Open relay"),
        f("identity_sso", "identity_sso.mfa.no_mfa_for_admins",
          "No MFA for admins"),
    ])
    assert len(by_family(chains, "email_osint_to_identity")) == 1


def test_chain21_mobile_to_api():
    chains = correlate([
        f("mobile", "mobile.crypto.hardcoded_key_material",
          "Hardcoded key in app", lane="mobile"),
        f("api_security", "api_security.bola_differential",
          "BOLA differential", sev=Severity.MEDIUM),
    ])
    got = by_family(chains, "mobile_to_api")
    assert len(got) == 1, names(chains)
    assert got[0].severity == Severity.MEDIUM


def test_chain22_network_host_to_ad():
    chains = correlate([
        f("network_infra", "network_infra.segmentation_guest_to_corp",
          "Guest to corp path"),
        f("host_endpoint", "host_endpoint.wdigest_plaintext_credentials",
          "WDigest plaintext credentials"),
        f("network_ad", "network_ad.dcsync_holder", "DCSync holder",
          sev=Severity.CRITICAL),
    ])
    got = by_family(chains, "network_host_to_ad")
    assert len(got) == 1, names(chains)
    assert len(got[0].steps) == 3
    assert got[0].severity == Severity.HIGH  # weakest, not CRITICAL


def test_chain23_container_to_cloud():
    chains = correlate([
        f("container_image", "container_image.netpol_metadata_egress",
          "Metadata egress allowed"),
        f("cloud", "aws.iam.privilege_escalation",
          "IAM privilege escalation"),
    ])
    got = by_family(chains, "container_to_cloud")
    assert len(got) == 1, names(chains)


# ------------------------------------------------- weakest hop / no upgrade

def test_no_tier_or_confidence_upgrade():
    chains = correlate([
        f("identity_sso", "identity_sso.oidc.redirect_uri_wildcard",
          "Wildcard redirect", conf="POSSIBLE", tier="simulated"),
        f("cloud_ciem", "cloud_ciem.aws_effective_admin",
          "Effective admin", sev=Severity.CRITICAL, conf="VERIFIED",
          tier="proof-gated"),
    ])
    c = by_family(chains, "identity_to_cloud")[0]
    assert str(c.confidence).upper().endswith("POSSIBLE")
    assert c.metadata["tier"] == "simulated"
    assert c.metadata["hypothetical"] is True
    assert c.severity == Severity.HIGH
    # step confidences copied, never raised
    assert str(c.steps[0].confidence).upper().endswith("POSSIBLE")


def test_all_verified_proof_hops_not_hypothetical():
    chains = correlate([
        f("mobile", "mobile.deeplink.wildcard_host", "Wildcard deeplink",
          sev=Severity.MEDIUM, conf="VERIFIED", tier="proof-gated",
          lane="mobile"),
        f("api_security", "api_security.unauthenticated_write_operation",
          "Unauthenticated write", conf="VERIFIED", tier="proof-gated"),
    ])
    c = by_family(chains, "mobile_to_api")[0]
    assert c.metadata["hypothetical"] is False
    assert c.metadata["tier"] == "proof-gated"


# ------------------------------------------------------------------- traps

def test_trap_single_hop_never_chains():
    for findings in (
        [f("identity_sso", "identity_sso.saml.unsigned_assertions", "x")],
        [f("cloud_ciem", "cloud_ciem.aws_privesc_path", "x")],
        [f("mobile", "mobile.crypto.hardcoded_key_material", "x",
           lane="mobile")],
        [f("osint_defense", "dmarc-missing", "x", sev=Severity.MEDIUM)],
    ):
        chains = correlate(findings)
        assert not [c for c in chains if (c.metadata or {}).get("family")], \
            names(chains)


def test_trap_unrelated_findings_do_not_chain():
    chains = correlate([
        f("identity_sso", "identity_sso.saml.nameid_persistent",
          "Persistent NameID", sev=Severity.LOW),
        f("cloud_ciem", "cloud_ciem.aws_strong_condition_grant",
          "Strong condition grant", sev=Severity.LOW),
        f("mobile", "mobile.sdk.tracker", "Tracker SDK",
          sev=Severity.LOW, lane="mobile"),
        f("api_security", "api_security.verbose_errors", "Verbose errors",
          sev=Severity.LOW),
        f("cicd_pipeline", "cicd_pipeline.codeowners_workflow_uncovered",
          "CODEOWNERS gap", sev=Severity.LOW),
        f("supply_chain", "supply_chain.license_risk", "License risk",
          sev=Severity.LOW),
    ])
    assert not [c for c in chains if (c.metadata or {}).get("family")], \
        names(chains)


def test_trap_title_lookalike_without_check_id():
    lookalike = Finding(
        severity=Severity.CRITICAL, category="identity_sso",
        title="SAML assertion signature validation off or absent",
        description="", evidence="unsigned assertions privesc",
        confidence="LIKELY", metadata={})
    chains = correlate([
        lookalike,
        f("cloud_ciem", "cloud_ciem.aws_privesc_path", "privesc"),
    ])
    assert not by_family(chains, "identity_to_cloud"), names(chains)


def test_trap_spoofed_check_id_wrong_lane():
    chains = correlate([
        # right check_id, wrong category/lane: not an identity finding
        f("headers", "identity_sso.saml.unsigned_assertions", "spoof"),
        f("cloud_ciem", "cloud_ciem.aws_privesc_path", "privesc"),
    ])
    assert not by_family(chains, "identity_to_cloud"), names(chains)


def test_trap_sub_medium_weakest_hop():
    chains = correlate([
        f("identity_sso", "identity_sso.saml.unsigned_assertions", "x",
          sev=Severity.LOW),
        f("cloud_ciem", "cloud_ciem.aws_privesc_path", "y",
          sev=Severity.CRITICAL),
    ])
    assert not by_family(chains, "identity_to_cloud"), names(chains)


def test_trap_same_finding_cannot_be_both_hops():
    both = f("container_image", "container_image.rbac_secrets_read", "x")
    chains = correlate([both])
    assert not by_family(chains, "container_to_cloud"), names(chains)


# ------------------------------------------------------------- dedup/bounds

def test_duplicate_flood_dedups_to_one_chain_per_family():
    findings = []
    for i in range(60):
        findings.append(f(
            "identity_sso", "identity_sso.saml.unsigned_assertions",
            f"SAML unsigned {i}"))
        findings.append(f(
            "cloud_ciem", "cloud_ciem.aws_privesc_path", f"privesc {i}"))
    chains = correlate(findings)
    assert len(by_family(chains, "identity_to_cloud")) == 1, names(chains)
    assert len(chains) <= 64


def test_strongest_representative_wins_deterministically():
    weak = f("identity_sso", "identity_sso.saml.unsigned_assertions",
             "weak copy", sev=Severity.MEDIUM, conf="POSSIBLE")
    strong = f("identity_sso", "identity_sso.saml.unsigned_assertions",
               "strong copy", sev=Severity.HIGH, conf="LIKELY")
    cloud = f("cloud_ciem", "cloud_ciem.aws_privesc_path", "privesc")
    for order in ([weak, strong, cloud], [strong, weak, cloud],
                  [cloud, weak, strong]):
        c = by_family(correlate(order), "identity_to_cloud")[0]
        assert c.steps[0].finding.title == "strong copy"
        assert c.severity == Severity.HIGH


def test_chain_output_bounded_and_sorted():
    findings = []
    # plant every family at once plus noise
    findings += [
        f("identity_sso", "identity_sso.saml.unsigned_assertions", "a"),
        f("cloud_ciem", "cloud_ciem.aws_privesc_path", "b"),
        f("cicd_pipeline", "cicd_pipeline.pwn_request", "c"),
        f("supply_chain", "supply_chain.vuln_reachable", "d"),
        f("osint_defense", "spf-plus-all", "e"),
        f("mobile", "mobile.webview.ssl_error_proceed", "g",
          lane="mobile"),
        f("api_security", "api_security.bola_differential", "h"),
        f("network_infra", "network_infra.exposed_admin_service", "i"),
        f("network_ad", "network_ad.shadow_credential_writer", "j"),
        f("container_image", "container_image.rbac_pods_exec", "k"),
    ]
    findings += [f("headers", f"headers.noise_{i}", f"noise {i}",
                   sev=Severity.LOW) for i in range(300)]
    chains = correlate(findings)
    fams = [(c.metadata or {}).get("family") for c in chains
            if (c.metadata or {}).get("family")]
    assert len(fams) == len(set(fams))  # one per family
    assert set(fams) >= {
        "identity_to_cloud", "cicd_supply_container",
        "email_osint_to_identity", "mobile_to_api",
        "network_host_to_ad", "container_to_cloud"}, fams
    assert all(len(c.steps) <= 4 for c in chains)


# ---------------------------------------------------------- report/priority

def _report_with_chain():
    findings = [
        f("identity_sso", "identity_sso.saml.unsigned_assertions",
          "SAML unsigned assertions"),
        f("cloud_ciem", "cloud_ciem.aws_privesc_path",
          "Cloud privilege escalation path", sev=Severity.CRITICAL),
        f("headers", "headers.missing_x_frame", "Missing X-Frame",
          sev=Severity.LOW),
    ]
    report = ReconReport(url="https://example.test")
    report.scan_results = [
        ScanResult(scanner_name="identity_sso", description="",
                   findings=findings[:1]),
        ScanResult(scanner_name="cloud_ciem", description="",
                   findings=findings[1:2]),
        ScanResult(scanner_name="headers", description="",
                   findings=findings[2:]),
    ]
    report.attack_chains = correlate(report)
    return report


def test_chains_in_json_and_html_report():
    from app.report import generate_html_report, generate_json_report
    report = _report_with_chain()
    data = json.loads(generate_json_report(report))
    chains = data["attack_chains"]
    fam = [c for c in chains
           if (c.get("metadata") or {}).get("family")
           == "identity_to_cloud"]
    assert len(fam) == 1, chains
    assert fam[0]["metadata"]["weakest_hop"]["severity"] == "HIGH"
    assert fam[0]["severity"] == "HIGH"
    html = generate_html_report(report)
    assert "Identity" in html and "weakest" in html.lower()
    assert "identity_sso" in html and "cloud_ciem" in html


def test_priority_queue_boosts_chain_members():
    from app.report import build_priority_queue
    report = _report_with_chain()
    queue = build_priority_queue(report)
    by_title = {e["title"]: e for e in queue["entries"]}
    member = by_title["SAML unsigned assertions"]
    assert member["in_attack_chain"] is True
    assert any(fac["name"] == "attack_chain"
               for fac in member["factors"])
    assert member.get("attack_chains"), member
    assert by_title["Missing X-Frame"]["in_attack_chain"] is False
