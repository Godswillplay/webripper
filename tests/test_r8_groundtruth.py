"""Round 8 lane 3: measured ground truth for the specialist modules.

Thresholds below are the scores measured when this harness landed
(127/127 planted issues found, 1 clean-control finding).  Wave 1
fixed that clean finding by SPN crackability scoring (gMSA / long
password / AES-only + young password scores clean), so the budget
is now 0 for every module at 127/127.  If a future change drops detection
or adds clean-control noise, this fails with the missed/false-positive
labels instead of silently drifting.

Run the harness directly for the table:
    python -m tests.groundtruth_specialists
"""
from __future__ import annotations

import pytest

from tests.groundtruth_specialists import (
    CLEAN, MODULES, PLANTED, format_report, run_groundtruth)

# Measured 2026-12-30 on base aab2b65 + the small detector fixes in
# this lane (mobile minSdk, web3 pre-0.8 pragma, supply-chain unpinned
# git manifest dep, physical underscore key forms, osint exposed-file
# listing + DKIM-missing on complete inventory).  Before those fixes
# the same harness measured 116/126 with the same 1 clean finding.
EXPECTED_MODULES = {
    "cloud", "mobile", "supply_chain", "network_ad", "container_k8s",
    "crypto_tls", "forensics", "iot_ot", "wireless", "osint_defense",
    "physical", "privacy", "web3", "database", "email_security",
    "identity_sso", "host_endpoint", "cicd_pipeline", "api_security",
    "saas_posture", "iac",  # Wave 2
    "sast_whitebox",  # Wave 3 (22nd lane)
    "network_infra",  # Wave 4
    "detection_soc",  # Wave 5
    "binary_malware",  # Wave 5
    "backup_resilience", "ai_llm_mcp",  # Wave 5
    "voip_uc",  # Wave 6
    "counterfactual",  # Wave 7 flagship (not a specialist lane)
}
# Per-module clean-control false-positive budget (measured).
FP_BUDGET = {m: 0 for m in EXPECTED_MODULES}
# network_ad budget was 1 (LOW SPN-presence); Wave 1 scoring fixed it.
FP_BUDGET["network_ad"] = 0


@pytest.fixture(scope="module")
def scores():
    return run_groundtruth()


def test_all_specialist_modules_covered():
    assert set(MODULES) == EXPECTED_MODULES
    assert {c.module for c in PLANTED} == EXPECTED_MODULES
    assert {c.module for c in CLEAN} == EXPECTED_MODULES
    # every module plants a meaningful number of distinct issues;
    # Wave 6 ratchet: thinnest lanes lifted to >=21, floor is 14
    floors = {"wireless": 27, "web3": 21, "physical": 54,
              "iot_ot": 34, "network_ad": 24, "voip_uc": 34,
              # Wave 7 GT lift: thinnest lanes 14 -> >=45 each
              "mobile": 57, "osint_defense": 58,
              "email_security": 57, "sast_whitebox": 45,
              "counterfactual": 4}
    for module in EXPECTED_MODULES:
        planted = sum(len(c.expected) for c in PLANTED
                      if c.module == module)
        assert planted >= floors.get(module, 14), module


@pytest.mark.parametrize("module", sorted(EXPECTED_MODULES))
def test_module_detection_meets_measured_threshold(scores, module):
    score = scores[module]
    assert score.missed == [], (
        f"{module} missed planted issues: {score.missed}")
    assert score.detection_rate == 1.0, format_report(scores)


@pytest.mark.parametrize("module", sorted(EXPECTED_MODULES))
def test_module_clean_control_false_positives(scores, module):
    score = scores[module]
    assert score.clean_findings <= FP_BUDGET[module], (
        f"{module} clean-control findings: {score.false_positives}")


def test_groundtruth_totals(scores):
    planted = sum(s.planted for s in scores.values())
    found = sum(s.found for s in scores.values())
    assert planted >= 924  # Wave 7 GT-lift measured total
    assert found == planted, format_report(scores)
    # Wave 7 trap ratchet: 103 traps, zero trap false positives
    assert sum(s.traps for s in scores.values()) >= 103
    assert sum(s.trap_findings for s in scores.values()) == 0
    for module in ("wireless", "physical", "iot_ot", "network_ad",
                   "web3", "mobile", "osint_defense", "email_security",
                   "sast_whitebox"):
        assert scores[module].traps >= 3, module
    report = format_report(scores)
    assert "TOTAL" in report and "100%" in report


# ------------------------------------------------- small fixes from misses
def test_physical_underscore_key_forms():
    from app.physical import analyze_physical
    kinds = {f.metadata.get("kind") for f in analyze_physical(
        "card_only_access=true\ndisk_encryption=disabled\n"
        "full_disk_encryption=false\n").findings}
    assert "physical-card-only-auth" in kinds
    assert "physical-disk-protection-off" in kinds
    assert analyze_physical(
        "card_only_access=false\ndisk_encryption=enabled\n").findings == []


def test_mobile_old_minsdk_flagged(tmp_path):
    from app.mobile import analyze_mobile_artifact
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
        ' package="com.example.gt">'
        '<uses-sdk android:minSdkVersion="19"'
        ' android:targetSdkVersion="34"/>'
        '<application android:debuggable="false"/></manifest>',
        encoding="utf-8")
    titles = [f.title for f in analyze_mobile_artifact(str(tmp_path)).findings]
    assert any("minSdkVersion below 23" in t for t in titles)


def test_web3_pre08_pragma_flagged():
    from app.web3 import analyze_contract_source
    kinds = {f.metadata.get("kind") for f in analyze_contract_source(
        "pragma solidity ^0.7.6;\ncontract C { uint256 public t; }\n",
        source="C.sol")}
    assert "web3-old-solidity-pragma" in kinds
    kinds = {f.metadata.get("kind") for f in analyze_contract_source(
        "pragma solidity ^0.8.24;\ncontract C { uint256 public t; }\n",
        source="C.sol")}
    assert "web3-old-solidity-pragma" not in kinds


def test_supply_chain_unpinned_git_manifest_dep():
    from app.supply_chain import analyse_supply_chain_files
    files = {
        "package.json": '{"name": "gt", "dependencies": '
                        '{"left-pad": "git+https://github.com/example/lp.git"}}',
        "package-lock.json": '{"lockfileVersion": 3, "packages": '
                             '{"": {"name": "gt"}}}',
    }
    kinds = {i.kind for i in
             analyse_supply_chain_files(files, use_intel_db=False).issues}
    assert "manifest-unpinned-git-dependency" in kinds
    files["package.json"] = (
        '{"name": "gt", "dependencies": {"left-pad": '
        '"git+https://github.com/example/lp.git#'
        '0123456789abcdef0123456789abcdef01234567"}}')
    kinds = {i.kind for i in
             analyse_supply_chain_files(files, use_intel_db=False).issues}
    assert "manifest-unpinned-git-dependency" not in kinds


def test_osint_exposed_files_and_dkim_missing_on_complete_inventory():
    from app.osint_defense import analyze_email_auth, analyze_file_listing
    kinds = {f.metadata.get("kind") for f in analyze_file_listing(
        [".git/config", ".env", "backup.sql", "index.html",
         "public_html/about.html"])}
    assert kinds == {"exposed-sensitive-file"}
    findings, _ = analyze_email_auth({
        "domain": "example.com", "inventory_complete": True,
        "records": [
            {"type": "MX", "name": "example.com",
             "value": "10 mail.example.com"},
            {"type": "TXT", "name": "example.com", "value": "v=spf1 -all"},
            {"type": "TXT", "name": "_dmarc.example.com",
             "value": "v=DMARC1; p=reject; rua=mailto:d@example.com"}]})
    assert "dkim-missing" in {f.metadata.get("kind") for f in findings}
    # partial dump without inventory signal: no invented absence claim
    findings, _ = analyze_email_auth({
        "domain": "example.com",
        "records": [{"type": "TXT", "name": "example.com",
                     "value": "v=spf1 -all"}]})
    assert "dkim-missing" not in {f.metadata.get("kind") for f in findings}
