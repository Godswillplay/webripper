"""Wave 14: email_security D4 (corpus discovery + snapshot differential).

Offline, synthetic snapshots/reports only.  Discovery is
corpus-seeded: it finds relationships inside supplied domain
snapshots and DMARC aggregate reports, never crawls DNS.
"""
from __future__ import annotations

import json


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _strong(domain="acme.example", **over):
    snap = {
        "domain": domain,
        "mx": [{"host": f"mail.{domain}", "starttls": True,
                "auth_cleartext": False}],
        "spf": "v=spf1 include:_spf.esp.example -all",
        "dmarc": "v=DMARC1; p=reject; sp=reject; pct=100; "
                 f"rua=mailto:dmarc@{domain}",
        "dkim": {"s1": {"bits": 2048, "key_hash": "ab" * 32}},
        "mta_sts": {"mode": "enforce", "mx": [f"mail.{domain}"],
                    "max_age": 604800},
        "tls_rpt": f"v=TLSRPTv1; rua=mailto:tls@{domain}",
        "known_senders": ["203.0.113.9"],
    }
    snap.update(over)
    return snap


AGGREGATE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata><org_name>receiver.example</org_name></report_metadata>
  <policy_published><domain>acme.example</domain></policy_published>
  <record>
    <row><source_ip>198.51.100.7</source_ip><count>42</count>
      <policy_evaluated><disposition>reject</disposition>
        <dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>acme.example</header_from></identifiers>
  </record>
  <record>
    <row><source_ip>203.0.113.9</source_ip><count>100</count>
      <policy_evaluated><disposition>none</disposition>
        <dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
    <identifiers><header_from>acme.example</header_from></identifiers>
  </record>
</feedback>"""


# ------------------------------------------------------------- discovery
def test_discovery_aggregate_xml_sender_graph():
    from app.email_security import discover_email_corpus

    findings, inventory = discover_email_corpus(
        [_strong()], dmarc_reports=[AGGREGATE_XML])
    assert _ids(findings) == {
        "email_security.discovery.unauthorized_sender_source"}
    assert inventory["senders"][0]["domain"] == "acme.example"
    assert "corpus-seeded" in inventory["discovery_scope"]
    assert all(f.tier == "observed" for f in findings)


def test_discovery_aggregate_xml_with_dtd_refused():
    from app.email_diff import parse_dmarc_aggregate

    evil = ('<!DOCTYPE feedback [<!ENTITY x "y">]>' + AGGREGATE_XML)
    assert parse_dmarc_aggregate(evil) == []


def test_discovery_portfolio_graph():
    from app.email_security import discover_email_corpus

    corpus = [
        _strong(spf="v=spf1 include:oldvendor.example -all",
                dmarc="v=DMARC1; p=none; "
                      "rua=mailto:r@processor.example",
                bimi="v=BIMI1; l=https://acme.example/logo.svg",
                mx=[{"host": "mail.acme.example", "starttls": False}]),
        {"domain": "oldvendor.example", "spf": "v=spf1 -all"},
        {"domain": "acme-old.example", "parked": True,
         "mx": ["mail.acme-old.example"], "spf": "v=spf1 ~all",
         "dmarc": "v=DMARC1; p=none"},
        {"domain": "foreign.example", "mx": ["mail.acme.example"],
         "dkim": {"s1": {"bits": 2048, "key_hash": "ab" * 32}}},
        {"domain": "alerts.acme.example", "mx": ["mail.acme.example"],
         "spf": "v=spf1 -all"},
    ]
    findings, inventory = discover_email_corpus(
        corpus, owned_domains=["acme.example", "acme-old.example",
                               "alerts.acme.example"])
    found = _ids(findings)
    assert {
        "email_security.discovery.stale_spf_include",
        "email_security.discovery.dmarc_report_recipient_unauthorized",
        "email_security.discovery.bimi_without_dmarc_enforcement",
        "email_security.discovery.mx_host_no_starttls",
        "email_security.discovery.parked_domain_mail_capable",
        "email_security.discovery.shared_dedicated_mx_foreign_domain",
        "email_security.discovery.dkim_key_reused_across_domains",
        "email_security.discovery.subdomain_without_dmarc_coverage",
    } <= found
    assert inventory["intel_version"]
    assert "mail.acme.example" in inventory["mx_hosts"]


def test_discovery_records_shape_snapshot():
    from app.email_security import discover_email_corpus

    corpus = [{
        "domain": "acme.example",
        "records": [
            {"type": "MX", "name": "acme.example",
             "value": "10 mail.acme.example"},
            {"type": "TXT", "name": "acme.example",
             "value": "v=spf1 -all"},
            {"type": "TXT", "name": "_dmarc.acme.example",
             "value": "v=DMARC1; p=reject; "
                      "rua=mailto:r@processor.example"},
            {"type": "TXT", "name": "acme.example._report._dmarc."
                                     "processor.example",
             "value": "v=DMARC1"},
        ],
    }]
    findings, _ = discover_email_corpus(corpus)
    assert findings == []


def test_discovery_clean_and_traps_silent():
    from app.email_security import discover_email_corpus

    corpus = [
        _strong(mx=[{"host": "aspmx.l.google.com", "starttls": True}],
                bimi="v=BIMI1; l=https://acme.example/logo.svg"),
        {"domain": "foreign.example", "mx": ["aspmx.l.google.com"]},
        {"domain": "acme-old.example", "parked": True, "mx": ["0 ."],
         "spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject"},
    ]
    findings, _ = discover_email_corpus(
        corpus,
        dmarc_reports=[{"domain": "acme.example",
                        "source_ip": "203.0.113.9", "count": 50,
                        "spf_aligned": True, "dkim_aligned": True}],
        owned_domains=["acme.example", "acme-old.example"])
    assert [f for f in findings if f.severity.value != "INFO"] == []


# ----------------------------------------------------------- differential
def test_differential_regressions():
    from app.email_security import analyze_email_differential

    current = _strong(
        mx=[{"host": "mail.acme.example", "starttls": False,
             "auth_cleartext": True},
            {"host": "mail2.acme.example", "starttls": True}],
        spf="v=spf1 include:_spf.esp.example include:new.example ~all",
        dmarc="v=DMARC1; p=quarantine; pct=50; "
              "rua=mailto:r@newprocessor.example",
        dkim={"s1": {"bits": 1024, "key_hash": "ab" * 32}},
        mta_sts={"mode": "testing", "mx": ["*.acme.example"],
                 "max_age": 86400},
        tls_rpt="", caa=['0 issue "digicert.com"'])
    baseline = _strong(caa=['0 issue "letsencrypt.org"'],
                       bimi="v=BIMI1; l=https://acme.example/logo.svg",
                       dkim={"s1": {"bits": 2048, "key_hash": "ab" * 32},
                             "s2": {"bits": 2048, "key_hash": "cd" * 32}},
                       dmarc="v=DMARC1; p=reject; sp=reject; pct=100; "
                             "adkim=s; rua=mailto:dmarc@acme.example")
    findings, summary = analyze_email_differential(baseline, current)
    found = _ids(findings)
    assert {
        "email_security.diff.dmarc_policy_weakened",
        "email_security.diff.dmarc_alignment_relaxed",
        "email_security.diff.spf_policy_weakened",
        "email_security.diff.spf_new_sender_authorized",
        "email_security.diff.dkim_selector_removed",
        "email_security.diff.dkim_key_weakened",
        "email_security.diff.mx_host_added",
        "email_security.diff.mx_transport_weakened",
        "email_security.diff.mta_sts_weakened",
        "email_security.diff.tls_rpt_removed",
        "email_security.diff.bimi_removed",
        "email_security.diff.caa_policy_weakened",
        "email_security.diff.report_recipient_moved_foreign",
    } <= found
    assert summary["regressions"] == len(findings)


def test_differential_identical_and_improvement_silent():
    from app.email_security import analyze_email_differential

    base = _strong()
    findings, _ = analyze_email_differential(base, _strong())
    assert findings == []
    weak = _strong(spf="v=spf1 include:_spf.esp.example ~all", dmarc="v=DMARC1; p=none",
                   mta_sts={"mode": "testing", "max_age": 86400},
                   tls_rpt="")
    findings, _ = analyze_email_differential(weak, base)
    assert findings == []


def test_differential_new_sender_and_parked_activation():
    from app.email_security import analyze_email_differential

    baseline = {"domains": [_strong(),
                            {"domain": "acme-old.example",
                             "parked": True, "mx": ["0 ."],
                             "spf": "v=spf1 -all",
                             "dmarc": "v=DMARC1; p=reject"}],
                "dmarc_reports": []}
    current = {"domains": [_strong(mx=[]),
                           {"domain": "acme-old.example",
                            "parked": True,
                            "mx": ["mail.acme-old.example"],
                            "spf": "v=spf1 -all",
                            "dmarc": "v=DMARC1; p=reject"}],
               "dmarc_reports": [{"domain": "acme.example",
                                  "source_ip": "198.51.100.99",
                                  "count": 5, "spf_aligned": False,
                                  "dkim_aligned": False}]}
    findings, _ = analyze_email_differential(baseline, current)
    assert _ids(findings) == {
        "email_security.diff.mx_all_removed_or_null",
        "email_security.diff.parked_domain_activated",
        "email_security.diff.new_unauthorized_sender_source"}


# ------------------------------------------------------------- integration
def test_bundle_keys_and_result_fields():
    from app.email_security import analyze_email_security

    result = analyze_email_security({
        "owned_domains": ["acme.example"],
        "domain_corpus": [_strong()],
        "dmarc_reports": [AGGREGATE_XML],
        "baseline_snapshot": _strong(),
        "current_snapshot": _strong(dmarc="v=DMARC1; p=none"),
    })
    found = _ids(result.findings)
    assert "email_security.discovery.unauthorized_sender_source" in found
    assert "email_security.diff.dmarc_policy_weakened" in found
    assert {"discovery", "differential"} <= set(
        result.summary["areas_present"])
    assert result.discovery["domains"] == ["acme.example"]
    assert result.differential["regressions"] >= 1
    payload = json.loads(json.dumps(result.to_dict()))
    assert payload["discovery"]["intel_version"]
    scan = result.to_scan_result()
    assert scan.metadata["differential"]["check_ids"]


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.email_diff import CHECK_IDS
    from app.lane_depth import LANE_DEPTH

    catalog = {c.id: c for c in list_checks()}
    for check_id in CHECK_IDS:
        assert check_id in catalog, check_id
        assert catalog[check_id].lane == "email_security"
    entry = LANE_DEPTH["email_security"]
    assert entry.rating == "D4"
    assert entry.gt_planted >= 100
    assert {"discovery", "differential", "live", "intel"} <= set(
        entry.features)


def test_mcp_listing_shows_email_d4():
    from app.mcp.server import _handle_list_specialist_lanes

    text = _handle_list_specialist_lanes({})
    line = next(l for l in text.splitlines()
                if l.startswith("email_security:"))
    assert "depth D4" in line
    assert "corpus" in line.lower()
