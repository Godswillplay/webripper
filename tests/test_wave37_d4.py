"""Wave 37 D4: binary_malware corpus discovery + differential.

Local fixtures only (provided sample snapshots + analysis
aggregates).  Discovery is corpus-seeded offline; aggregates
are provided data, never VERIFIED; nothing is executed or
detonated and signer fingerprints are hashed only, never shown.
"""
from __future__ import annotations

import copy

from app.binary_malware import (BinaryMalwareScanner,
                               analyze_binary_malware,
                               analyze_binary_malware_differential,
                               discover_binary_malware_corpus)
from app.check_catalog import list_checks
from app.lane_depth import LANE_DEPTH
from app.models import RipReport, RipperSettings

_FP = "fp-signer-" + "cd" * 16
_BAD_EXPORT = "powershell -enc AAAA downloadstring"


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _sample(name, **over):
    sample = {
        "sample": name, "sample_id": f"id-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "platform-team",
        "owner_status": "active", "enabled": True,
        "signed": True, "signature_status": "valid",
        "signing_expired": False, "signing_revoked": False,
        "signing_algorithm": "sha256",
        "entropy": 5.5, "packer_detected": False,
        "packer_entropy_reviewed": True,
        "imports": ["CreateFileW", "ReadFile"],
        "crypto_reviewed": True,
        "rwx_section": False, "overlay_size": 0,
        "debug_symbols_exposed": False, "pdb_path": "",
        "aslr": True, "dep": True, "cfg": True,
        "compile_timestamp": 1700000000,
        "signing_required": True,
        "last_review_days_ago": 30, "last_activity_days_ago": 0,
        "signer_fingerprints": [f"fp-{name}-" + "37" * 8],
    }
    sample.update(over)
    return sample


def _bad_corpus():
    prod = {"environment": "production"}
    systems = [
        _sample("unsigned", signed=False, **prod),
        _sample("expired", signing_expired=True, **prod),
        _sample("revoked", signing_revoked=True, **prod),
        _sample("weak-algo", signing_algorithm="sha1", **prod),
        _sample("packed", entropy=7.8,
                packer_entropy_reviewed=False, **prod),
        _sample("injector", imports=["VirtualAllocEx",
                                     "WriteProcessMemory"],
                **prod),
        _sample("credaccess", imports=["MiniDumpWriteDump"],
                **prod),
        _sample("downloader",
                imports=["URLDownloadToFileW", "WinExec"],
                **prod),
        _sample("crypto", imports=["CryptEncrypt"],
                crypto_reviewed=False, **prod),
        _sample("rwx", rwx_section=True, **prod),
        _sample("overlay", overlay_size=2_000_000, **prod),
        _sample("pdb", pdb_path="C:\\build\\app.pdb", **prod),
        _sample("no-aslr", aslr=False, **prod),
        _sample("no-dep", dep=False, **prod),
        _sample("no-cfg", cfg=False, **prod),
        _sample("timestamp", compile_timestamp=0, **prod),
        _sample("badexport", export=_BAD_EXPORT, **prod),
        _sample("key-prod", signer_fingerprints=[_FP], **prod),
        _sample("key-lab", environment="lab",
                signer_fingerprints=[_FP]),
        _sample("ownerless", owner="", **prod),
        _sample("legacy-owner", owner_status="terminated"),
        _sample("retired", status="decommissioned", enabled=True),
        _sample("dup-a", sample_id="id-duplicate"),
        _sample("dup-b", sample_id="id-duplicate"),
        _sample("stale-review", criticality="critical",
                last_review_days_ago=500),
        _sample("silent", criticality="critical",
                last_activity_days_ago=120),
    ]
    for i in range(4):
        systems.append(_sample(
            f"drift-{i}", policy_group="acme-signing",
            signing_required=(i != 0)))
    events = [
        {"sample": "ghost-sample", "status": "success",
         "action": "scan"},
        {"sample": "unsigned", "status": "success",
         "action": "quarantine_release"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
    "binary_malware.discovery.unsigned_prod_sample",
    "binary_malware.discovery.signing_expired_prod_sample",
    "binary_malware.discovery.signing_revoked_prod_sample",
    "binary_malware.discovery.weak_signing_algorithm_prod_sample",
    "binary_malware.discovery.packer_entropy_unreviewed_prod_sample",
    "binary_malware.discovery.injection_imports_prod_sample",
    "binary_malware.discovery.credential_access_imports_prod_sample",
    "binary_malware.discovery.downloader_exec_imports_prod_sample",
    "binary_malware.discovery.crypto_imports_unreviewed_prod_sample",
    "binary_malware.discovery.rwx_section_prod_sample",
    "binary_malware.discovery.overlay_anomaly_prod_sample",
    "binary_malware.discovery.debug_pdb_leakage_prod_sample",
    "binary_malware.discovery.aslr_absent_prod_sample",
    "binary_malware.discovery.dep_absent_prod_sample",
    "binary_malware.discovery.cfg_absent_prod_sample",
    "binary_malware.discovery.timestamp_anomaly_prod_sample",
    "binary_malware.discovery.analysis_indicator_prod_sample",
    "binary_malware.discovery.signer_fingerprint_shared_across_samples",
    "binary_malware.discovery.signer_fingerprint_shared_prod_nonprod",
    "binary_malware.discovery.policy_drift_outlier",
    "binary_malware.discovery.ownerless_prod_sample",
    "binary_malware.discovery.terminated_owner_active_sample",
    "binary_malware.discovery.decommissioned_sample_still_active",
    "binary_malware.discovery.duplicate_sample_identity",
    "binary_malware.discovery.stale_review_critical_sample",
    "binary_malware.discovery.silent_critical_sample",
    "binary_malware.discovery.activity_unknown_sample",
    "binary_malware.discovery.activity_privileged_aggregate",
}


def _diff_pair():
    base = [_sample("main", environment="production",
                    packer_entropy_reviewed=False,
                    crypto_reviewed=False,
                    signer_fingerprints=["fp-main-" + "11" * 8]),
            _sample("peer",
                    signer_fingerprints=["fp-peer-" + "22" * 8]),
            _sample("gone-owner"), _sample("retired2")]
    cur = copy.deepcopy(base)
    cur[0].update(
        signed=False, signing_expired=True,
        signing_revoked=True, signing_algorithm="md5",
        entropy=7.9,
        imports=["VirtualAllocEx", "MiniDumpWriteDump",
                 "URLDownloadToFileW", "WinExec",
                 "CryptEncrypt"],
        rwx_section=True, overlay_size=2_000_000,
        pdb_path="C:\\build\\main.pdb",
        aslr=False, dep=False, cfg=False,
        export=_BAD_EXPORT,
        signer_fingerprints=["fp-shared-" + "33" * 8])
    cur[1]["signer_fingerprints"] = ["fp-shared-" + "33" * 8]
    cur[2]["owner"] = ""
    cur[3].update(status="decommissioned", enabled=True)
    cur.append(_sample("shadow-new"))
    return base, cur


_DIFF_EXPECTED = {
    "binary_malware.diff.signing_lost",
    "binary_malware.diff.signing_expired_appeared",
    "binary_malware.diff.signing_revoked_appeared",
    "binary_malware.diff.weak_signing_algorithm_appeared",
    "binary_malware.diff.packer_entropy_appeared",
    "binary_malware.diff.injection_imports_appeared",
    "binary_malware.diff.credential_access_imports_appeared",
    "binary_malware.diff.downloader_exec_imports_appeared",
    "binary_malware.diff.crypto_imports_appeared",
    "binary_malware.diff.rwx_section_appeared",
    "binary_malware.diff.overlay_anomaly_appeared",
    "binary_malware.diff.debug_pdb_leakage_appeared",
    "binary_malware.diff.aslr_removed",
    "binary_malware.diff.dep_removed",
    "binary_malware.diff.cfg_removed",
    "binary_malware.diff.analysis_indicator_appeared",
    "binary_malware.diff.signer_fingerprint_newly_shared",
    "binary_malware.diff.sample_became_ownerless_or_terminated",
    "binary_malware.diff.decommissioned_sample_newly_active",
    "binary_malware.diff.new_shadow_activity_source",
}


def test_discovery_finds_all():
    systems, events = _bad_corpus()
    findings, summary = discover_binary_malware_corpus(
        systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings)
    assert summary["samples"] == len(systems)
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in str([f.evidence for f in findings])


def test_differential_finds_all():
    base, cur = _diff_pair()
    findings, _ = analyze_binary_malware_differential(base, cur)
    assert _DIFF_EXPECTED <= _ids(findings)
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)


def test_clean_corpus_silent():
    systems = [_sample(f"clean-{i}", environment="production",
                       policy_group="acme-signing")
               for i in range(4)]
    findings, _ = discover_binary_malware_corpus(systems, events=[
        {"sample": "clean-0", "status": "success",
         "action": "scan"},
        {"sample": "ghost", "status": "failed",
         "action": "detonate"}])
    assert findings == []


def test_nonprod_and_partial_traps_silent():
    systems = [_sample("lab-bad", environment="lab",
                       signed=False, signing_revoked=True),
               {"sample": "partial", "environment": "production"}]
    findings, _ = discover_binary_malware_corpus(systems)
    assert findings == []


def test_identical_and_improvement_diff_silent():
    base, cur = _diff_pair()
    findings, _ = analyze_binary_malware_differential(base, base)
    assert findings == []
    findings, _ = analyze_binary_malware_differential(cur, base)
    assert not (_DIFF_EXPECTED & _ids(findings))


def test_bundle_routing_and_scanner():
    systems, events = _bad_corpus()
    result = analyze_binary_malware({
        "binary_malware_corpus": systems,
        "binary_malware_activity_aggregates": events})
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert result.summary["discovery"]["samples"] == len(systems)
    base, cur = _diff_pair()
    result = analyze_binary_malware(
        {}, binary_malware_baseline_snapshot=base,
        binary_malware_current_snapshot=cur)
    assert _DIFF_EXPECTED <= _ids(result.findings)
    scanner = BinaryMalwareScanner(RipReport(), RipperSettings())
    assert scanner.name == "binary_malware"


def test_catalog_and_depth():
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    lane = LANE_DEPTH["binary_malware"]
    assert lane.rating == "D4"
    assert lane.gt_planted == 104
    checks = [c for c in list_checks()
              if c.lane == "binary_malware"]
    assert _DISCOVERY_EXPECTED | _DIFF_EXPECTED <= {
        c.id for c in checks}
