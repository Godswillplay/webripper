"""Wave 25 D4: crypto_tls corpus discovery + differential.

Local fixtures only (provided TLS endpoint/cert snapshots + handshake-
event aggregates).  Discovery is corpus-seeded offline; handshake
aggregates are provided data, never VERIFIED; nothing probes beyond
the existing authorized live lane.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

from app.crypto_tls import (
    CryptoTlsScanner, analyze_crypto_tls,
    analyze_crypto_tls_differential, discover_crypto_tls_corpus)

_FP = "fp-key-" + "cd" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _endpoint(name, **over):
    endpoint = {
        "endpoint": name, "endpoint_id": f"id-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "tls-team",
        "owner_status": "active", "scheme": "https",
        "protocols": ["TLSv1.2", "TLSv1.3"],
        "ciphers": ["ECDHE-RSA-AES256-GCM-SHA384"],
        "forward_secrecy": True, "cleartext_http_enabled": False,
        "days_to_expiry": 200, "self_signed": False,
        "subject": f"CN={name}", "issuer": "CN=Acme Public CA",
        "signature_algorithm": "sha256WithRSAEncryption",
        "key_algorithm": "RSA", "key_bits": 2048, "san": [name],
        "chain_complete": True, "compression": False,
        "secure_renegotiation": True, "dh_bits": 2048,
        "hsts_enabled": True, "ocsp_stapling": True,
        "last_cert_review_days_ago": 30,
        "key_fingerprints": [f"fp-{name}-" + "12" * 8],
    }
    endpoint.update(over)
    return endpoint


def _bad_corpus():
    prod = {"environment": "production"}
    endpoints = [
        # Base-analyzer driven: nested posture export says SSLv3.
        _endpoint("eol.example.com", export={
            "protocols": ["SSLv3", "TLSv1.2"],
            "ciphers": ["ECDHE-RSA-AES256-GCM-SHA384"]}, **prod),
        _endpoint("cipher.example.com", export={
            "protocols": ["TLSv1.2"], "ciphers": ["RC4-SHA"]}, **prod),
        _endpoint("static.example.com",
                  ciphers=["TLS_RSA_WITH_AES_256_CBC_SHA256"], **prod),
        _endpoint("plain.example.com", scheme="http", **prod),
        # Base-analyzer driven: nested certificate already expired.
        _endpoint("expired.example.com", export={"certificates": [{
            "subject": "CN=expired.example.com",
            "issuer": "CN=Acme Public CA",
            "not_before": "2019-01-01", "not_after": "2020-01-01",
            "signature_algorithm": "sha256WithRSAEncryption",
            "public_key": {"algorithm": "RSA", "bits": 2048},
            "san": ["expired.example.com"]}]}, **prod),
        _endpoint("soon.example.com", criticality="critical",
                  days_to_expiry=10),
        _endpoint("self.example.com", self_signed=True, **prod),
        _endpoint("sig.example.com",
                  signature_algorithm="sha1WithRSAEncryption", **prod),
        _endpoint("key.example.com", key_bits=1024, **prod),
        _endpoint("san.example.com", san=["other.example.com"],
                  **prod),
        _endpoint("wild.example.com", san=["*.com"], **prod),
        _endpoint("ca.example.com", issuer="CN=DigiNotar CA", **prod),
        _endpoint("chain.example.com", chain_complete=False, **prod),
        _endpoint("zip.example.com", compression=True, **prod),
        _endpoint("reneg.example.com", secure_renegotiation=False,
                  **prod),
        _endpoint("dh.example.com", dh_bits=1024, **prod),
        _endpoint("hsts.example.com", hsts_enabled=False, **prod),
        _endpoint("ocsp.example.com", ocsp_stapling=False, **prod),
        _endpoint("cred-prod.example.com",
                  key_fingerprints=[_FP], **prod),
        _endpoint("cred-lab.example.com", environment="lab",
                  key_fingerprints=[_FP]),
        _endpoint("ownerless.example.com", owner="", **prod),
        _endpoint("legacy.example.com", owner_status="terminated"),
        _endpoint("retired.example.com", status="decommissioned",
                  enabled=True),
        _endpoint("twin-a.example.com", endpoint_id="id-duplicate"),
        _endpoint("twin-b.example.com", endpoint_id="id-duplicate"),
        _endpoint("stale.example.com", criticality="critical",
                  last_cert_review_days_ago=500),
    ]
    for i in range(4):
        endpoints.append(_endpoint(
            f"drift-{i}.example.com", policy_group="acme-tls-policy",
            protocols=["TLSv1.0", "TLSv1.2"] if i == 0
            else ["TLSv1.2", "TLSv1.3"]))
    events = [
        {"endpoint": "ghost.example.com", "status": "success",
         "negotiated_protocol": "TLSv1.3"},
        {"endpoint": "eol.example.com", "status": "success",
         "negotiated_protocol": "TLSv1.0",
         "negotiated_cipher": "ECDHE-RSA-AES128-SHA"},
    ]
    return endpoints, events


_DISCOVERY_EXPECTED = {
    "crypto.discovery.eol_protocol_prod_endpoint",
    "crypto.discovery.weak_cipher_prod_endpoint",
    "crypto.discovery.no_forward_secrecy_prod_endpoint",
    "crypto.discovery.cleartext_http_prod_endpoint",
    "crypto.discovery.expired_cert_prod_endpoint",
    "crypto.discovery.expiring_soon_critical_endpoint",
    "crypto.discovery.self_signed_prod_endpoint",
    "crypto.discovery.weak_signature_prod_endpoint",
    "crypto.discovery.weak_key_prod_endpoint",
    "crypto.discovery.san_mismatch_prod_endpoint",
    "crypto.discovery.wildcard_too_broad_prod_endpoint",
    "crypto.discovery.weak_ca_issuer_prod_endpoint",
    "crypto.discovery.chain_incomplete_prod_endpoint",
    "crypto.discovery.compression_prod_endpoint",
    "crypto.discovery.insecure_renegotiation_prod_endpoint",
    "crypto.discovery.weak_dh_curve_prod_endpoint",
    "crypto.discovery.hsts_missing_prod_endpoint",
    "crypto.discovery.ocsp_stapling_missing_prod_endpoint",
    "crypto.discovery.key_fingerprint_shared_across_endpoints",
    "crypto.discovery.key_fingerprint_shared_prod_nonprod",
    "crypto.discovery.tls_policy_drift_outlier",
    "crypto.discovery.ownerless_prod_endpoint",
    "crypto.discovery.terminated_owner_active_endpoint",
    "crypto.discovery.decommissioned_endpoint_still_enabled",
    "crypto.discovery.duplicate_endpoint_identity",
    "crypto.discovery.stale_cert_review_critical_endpoint",
    "crypto.discovery.handshake_event_unknown_endpoint",
    "crypto.discovery.handshake_event_weak_negotiated",
}


def test_discovery_bad_corpus_all_checks_possible_ceiling():
    endpoints, events = _bad_corpus()
    findings, inventory = discover_crypto_tls_corpus(
        endpoints, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert inventory["endpoints"] == len(endpoints)
    assert inventory["corpus_seeded_offline"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    # Full key fingerprint value never echoed in text fields.
    assert _FP not in " ".join(
        f.title + f.evidence + f.description for f in findings)


def test_discovery_clean_corpus_quiet():
    endpoints = [_endpoint(
        f"clean-{i}.example.com",
        environment="production" if i == 0 else "standard",
        criticality="critical" if i == 1 else "standard")
        for i in range(4)]
    events = [{"endpoint": "clean-0.example.com", "status": "success",
               "negotiated_protocol": "TLSv1.3",
               "negotiated_cipher": "TLS_AES_256_GCM_SHA384"}]
    findings, _ = discover_crypto_tls_corpus(endpoints, events=events)
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_endpoints = [
        _endpoint("wan.example.com", environment="production"),
        _endpoint("controls.example.com", environment="production"),
        _endpoint("cred-a.example.com",
                  key_fingerprints=["fp-a-" + "34" * 8]),
        _endpoint("cred-b.example.com",
                  key_fingerprints=["fp-b-" + "56" * 8]),
        _endpoint("owner.example.com"),
        _endpoint("retired.example.com", status="decommissioned",
                  enabled=False),
        _endpoint("review.example.com",
                  last_cert_review_days_ago=200),
    ]
    baseline = {"endpoints": baseline_endpoints,
                "handshake_events": [{
                    "endpoint": "wan.example.com", "status": "success",
                    "negotiated_protocol": "TLSv1.3"}]}
    current = copy.deepcopy(baseline)
    by_name = {e["endpoint"]: e for e in current["endpoints"]}
    by_name["wan.example.com"]["protocols"] = ["TLSv1.0", "TLSv1.2"]
    by_name["controls.example.com"].update(
        ciphers=["RC4-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA"],
        scheme="http", days_to_expiry=-1, self_signed=True,
        signature_algorithm="sha1WithRSAEncryption", key_bits=1024,
        san=["other.example.com"], issuer="CN=DigiNotar CA",
        chain_complete=False, compression=True,
        secure_renegotiation=False, hsts_enabled=False,
        ocsp_stapling=False)
    by_name["cred-a.example.com"]["key_fingerprints"] = [_FP]
    by_name["cred-b.example.com"]["key_fingerprints"] = [_FP]
    by_name["owner.example.com"]["owner"] = ""
    by_name["retired.example.com"]["enabled"] = True
    by_name["review.example.com"]["last_cert_review_days_ago"] = 700
    current["handshake_events"].append(
        {"endpoint": "shadow.example.com", "status": "success",
         "negotiated_protocol": "TLSv1.2"})
    return baseline, current


_DIFF_EXPECTED = {
    "crypto.diff.eol_protocol_introduced_prod",
    "crypto.diff.weak_cipher_introduced",
    "crypto.diff.forward_secrecy_lost",
    "crypto.diff.cleartext_http_introduced",
    "crypto.diff.cert_expired_since_baseline",
    "crypto.diff.self_signed_introduced",
    "crypto.diff.weak_signature_introduced",
    "crypto.diff.weak_key_introduced",
    "crypto.diff.san_mismatch_introduced",
    "crypto.diff.weak_ca_issuer_introduced",
    "crypto.diff.chain_incomplete_introduced",
    "crypto.diff.compression_introduced",
    "crypto.diff.renegotiation_weakened",
    "crypto.diff.hsts_removed",
    "crypto.diff.ocsp_stapling_removed",
    "crypto.diff.key_fingerprint_newly_shared",
    "crypto.diff.endpoint_became_ownerless_or_terminated",
    "crypto.diff.decommissioned_endpoint_newly_enabled",
    "crypto.diff.cert_review_staleness_crossed_threshold",
    "crypto.diff.new_shadow_handshake_event",
}


def test_differential_regressions():
    baseline, current = _diff_pair()
    findings, inventory = analyze_crypto_tls_differential(
        baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert inventory["baseline_endpoints"] == 7
    assert all(f.confidence == "POSSIBLE" for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_crypto_tls_differential(baseline, baseline)[0] == []
    assert analyze_crypto_tls_differential(current, baseline)[0] == []


def test_traps_nonprod_partial_failed_system_events():
    endpoints = [
        _endpoint("trap-dev.example.com", environment="dev",
                  protocols=["TLSv1.0"], ciphers=["RC4-SHA"],
                  scheme="http", days_to_expiry=-5, owner="",
                  hsts_enabled=False, self_signed=True),
        _endpoint("trap-retired.example.com",
                  status="decommissioned", enabled=False,
                  owner_status="terminated"),
        {"endpoint": "trap-partial.example.com",
         "environment": "production"},
    ]
    events = [
        {"endpoint": "trap-ghost.example.com", "status": "failed",
         "negotiated_protocol": "TLSv1.0"},
        {"endpoint": "monitoring-1.example.com", "status": "success",
         "negotiated_protocol": "TLSv1.3"},
        {"endpoint": "trap-dev.example.com", "status": "failed",
         "negotiated_protocol": "TLSv1.0"},
    ]
    findings, _ = discover_crypto_tls_corpus(endpoints, events=events)
    assert findings == [], _ids(findings)


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    endpoints, events = _bad_corpus()
    bundle = {"crypto_corpus": endpoints, "handshake_events": events}
    findings = analyze_crypto_tls(tls=bundle)
    assert _DISCOVERY_EXPECTED <= _ids(findings)
    assert all(f.confidence != "VERIFIED" for f in findings)
    findings2 = analyze_crypto_tls(corpus=endpoints, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings2)
    baseline, current = _diff_pair()
    findings3 = analyze_crypto_tls(
        tls={"baseline_snapshot": baseline,
             "current_snapshot": current})
    assert _DIFF_EXPECTED <= _ids(findings3)
    path = tmp_path / "crypto-bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    scanner = CryptoTlsScanner(settings=SimpleNamespace(
        crypto_tls_paths=[str(path)], live_crypto_tls_targets=[]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= _ids(scan.findings)
    assert scan.metadata["discovery"]["endpoints"] == len(endpoints)
    assert scan.metadata["summary"]["checks_total"] == 121


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.crypto_diff import CHECK_IDS as DIFF_IDS
    from app.lane_depth import LANE_DEPTH
    catalog = {c.id for c in list_checks("crypto_tls")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 121
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["crypto_tls"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 12
