"""Wave 34 D4: web3 corpus discovery + differential.

Local fixtures only (provided contract/deployment snapshots
+ contract-activity aggregates).  Discovery is corpus-seeded
offline; aggregates are provided data, never VERIFIED; no
chain, node or wallet is contacted and key material is
redacted/hashed only, never shown.
"""
from __future__ import annotations

import copy
import json

from app.models import RipReport, RipperSettings
from app.web3 import (
    Web3Scanner, analyze_web3, analyze_web3_differential,
    discover_web3_corpus)

_FP = "fp-admin-" + "cd" * 16
_RAW_KEY = "0x" + "ab" * 32


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _contract(name, **over):
    contract = {
        "contract": name, "contract_id": f"id-{name}",
        "environment": "standard", "chain": "sepolia",
        "criticality": "standard", "status": "active",
        "owner": "protocol-team", "owner_status": "active",
        "enabled": True, "admin_type": "multisig",
        "multisig_threshold": 3,
        "multisig_owners": [f"0x{name}-signer-{i}"
                            for i in range(3)],
        "timelock_enabled": True,
        "timelock_delay_seconds": 604800,
        "oracle_type": "chainlink",
        "oracle_staleness_check": True,
        "proxy_admin": f"0x{name}-proxyadmin",
        "logic_owner": f"0x{name}-logicowner",
        "implementation_verified": True, "audited": True,
        "pause_available": True,
        "upgrade_access_control": True,
        "mint_access_control": True,
        "pause_access_control": True,
        "quorum_percent": 10, "key_custody": "hsm",
        "rpc_modules": ["eth", "net", "web3"],
        "rpc_bind": "localhost",
        "last_audit_days_ago": 60, "last_activity_days_ago": 0,
        "admin_key_fingerprints": [f"fp-{name}-" + "34" * 8],
    }
    contract.update(over)
    return contract


def _bad_corpus():
    prod = {"environment": "production",
            "chain": "ethereum-mainnet"}
    systems = [
        _contract("upgrade", unprotected_upgrade=True, **prod),
        _contract("mint", mint_unprotected=True, **prod),
        _contract("eoa-admin", admin_type="eoa", **prod),
        _contract("multisig", multisig_threshold=1, **prod),
        _contract("timelock", timelock_delay_seconds=3600,
                  **prod),
        _contract("oracle", oracle_type="spot", **prod),
        _contract("proxy", proxy_admin="0xshared-admin",
                  logic_owner="0xshared-admin", **prod),
        _contract("impl", implementation_verified=False, **prod),
        _contract("testkey", known_test_key=True, **prod),
        _contract("rpc", rpc_modules=["eth", "personal",
                                      "debug"], **prod),
        _contract("custody", key_custody="plaintext", **prod),
        _contract("quorum", quorum_percent=0, **prod),
        _contract("initializer", unprotected_initialize=True,
                  **prod),
        _contract("nopause", pause_available=False, **prod),
        # Base-analyzer driven: nested export carries a
        # reentrancy-shaped withdraw.
        _contract("reentrant", export=(
            "contract Vault { mapping(address=>uint) public "
            "balances; function withdraw() external { "
            "(bool ok,) = msg.sender.call{value: "
            "balances[msg.sender]}(\"\"); "
            "balances[msg.sender] = 0; } }"), **prod),
        _contract("signature", tx_origin_auth=True, **prod),
        _contract("defi", slippage_unprotected=True, **prod),
        _contract("key-prod", admin_key_fingerprints=[_FP],
                  **prod),
        _contract("key-lab", environment="lab",
                  admin_key_fingerprints=[_FP]),
        _contract("ownerless", owner="", **prod),
        _contract("legacy-owner", owner_status="terminated"),
        _contract("retired", status="decommissioned",
                  enabled=True),
        _contract("dup-a", contract_id="id-duplicate"),
        _contract("dup-b", contract_id="id-duplicate"),
        _contract("stale-review", criticality="critical",
                  last_audit_days_ago=500),
        _contract("silent", criticality="critical",
                  last_activity_days_ago=45),
    ]
    for i in range(4):
        systems.append(_contract(
            f"drift-{i}", policy_group="acme-web3",
            oracle_type="spot" if i == 0 else "chainlink"))
    events = [
        {"contract": "ghost-deployment", "status": "success",
         "kind": "transfer"},
        {"contract": "defi", "status": "success",
         "action": "upgrade"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
    "web3.discovery.unprotected_upgrade_prod_contract",
    "web3.discovery.unprotected_pause_mint_prod_contract",
    "web3.discovery.single_eoa_admin_prod_contract",
    "web3.discovery.multisig_threshold_weak_prod_contract",
    "web3.discovery.timelock_absent_or_short_prod_contract",
    "web3.discovery.oracle_stale_or_spot_prod_contract",
    "web3.discovery.proxy_admin_logic_owner_overlap_prod_contract",
    "web3.discovery.implementation_unverified_or_unaudited_prod_contract",
    "web3.discovery.key_material_exposed_prod_contract",
    "web3.discovery.rpc_open_or_privileged_api_prod_contract",
    "web3.discovery.key_custody_weak_prod_contract",
    "web3.discovery.governance_quorum_weak_prod_contract",
    "web3.discovery.initializer_unprotected_prod_contract",
    "web3.discovery.pause_mechanism_absent_prod_contract",
    "web3.discovery.contract_vulnerability_indicator_prod_contract",
    "web3.discovery.signature_auth_weak_prod_contract",
    "web3.discovery.defi_economic_indicator_prod_contract",
    "web3.discovery.admin_key_fingerprint_shared_across_contracts",
    "web3.discovery.admin_key_fingerprint_shared_prod_nonprod",
    "web3.discovery.policy_drift_outlier",
    "web3.discovery.ownerless_prod_contract",
    "web3.discovery.terminated_owner_active_contract",
    "web3.discovery.decommissioned_contract_still_active",
    "web3.discovery.duplicate_contract_identity",
    "web3.discovery.stale_review_critical_contract",
    "web3.discovery.silent_critical_contract",
    "web3.discovery.activity_unknown_contract",
    "web3.discovery.activity_privileged_aggregate",
}


def test_discovery_bad_corpus_all_checks_possible_ceiling():
    systems, events = _bad_corpus()
    findings, inventory = discover_web3_corpus(
        systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert inventory["contracts"] == len(systems)
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["provided_data_only"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert all(f.metadata["tier"] == "observed" for f in findings)
    blob = " ".join(
        f.title + f.evidence + f.description
        + json.dumps(f.metadata) for f in findings)
    assert _FP not in blob
    assert _RAW_KEY not in blob
    by_id = {f.metadata["check_id"]: f for f in findings}
    assert by_id[
        "web3.discovery.unprotected_upgrade_prod_contract"
    ].severity.value == "CRITICAL"
    assert by_id[
        "web3.discovery.pause_mechanism_absent_prod_contract"
    ].severity.value == "MEDIUM"


def test_discovery_clean_corpus_quiet():
    systems = [_contract(
        f"clean-{i}",
        environment="production" if i == 0 else "standard",
        chain="ethereum-mainnet" if i == 0 else "sepolia",
        criticality="critical" if i == 1 else "standard")
        for i in range(4)]
    events = [{"contract": "clean-0", "status": "success",
               "kind": "transfer"}]
    findings, _ = discover_web3_corpus(
        systems, events=events)
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_systems = [
        _contract("controls", environment="production",
                  chain="ethereum-mainnet"),
        _contract("key-a",
                  admin_key_fingerprints=["fp-a-" + "56" * 8]),
        _contract("key-b",
                  admin_key_fingerprints=["fp-b-" + "78" * 8]),
        _contract("owner-src"),
        _contract("retired", status="decommissioned",
                  enabled=False),
        _contract("review-src", last_audit_days_ago=200),
    ]
    baseline = {"contracts": baseline_systems,
                "activity_aggregates": [{
                    "contract": "controls",
                    "status": "success", "kind": "transfer"}]}
    current = copy.deepcopy(baseline)
    by_name = {s["contract"]: s for s in current["contracts"]}
    by_name["controls"].update(
        unprotected_upgrade=True,
        mint_unprotected=True,
        admin_type="eoa",
        multisig_threshold=1,
        timelock_enabled=False,
        oracle_type="spot",
        proxy_admin="0xcontrols-shared",
        logic_owner="0xcontrols-shared",
        implementation_verified=False,
        known_test_key=True,
        rpc_modules=["eth", "personal"],
        quorum_percent=0,
        unprotected_initialize=True,
        reentrancy_indicator=True,
        tx_origin_auth=True,
        slippage_unprotected=True)
    by_name["key-a"]["admin_key_fingerprints"] = [_FP]
    by_name["key-b"]["admin_key_fingerprints"] = [_FP]
    by_name["owner-src"]["owner"] = ""
    by_name["retired"]["enabled"] = True
    by_name["review-src"]["last_audit_days_ago"] = 700
    current["activity_aggregates"].append(
        {"contract": "shadow-deployment",
         "status": "success", "kind": "transfer"})
    return baseline, current


_DIFF_EXPECTED = {
    "web3.diff.unprotected_upgrade_appeared",
    "web3.diff.unprotected_pause_mint_appeared",
    "web3.diff.admin_became_single_eoa",
    "web3.diff.multisig_threshold_lowered_or_weakened",
    "web3.diff.timelock_removed_or_shortened",
    "web3.diff.oracle_became_stale_or_spot",
    "web3.diff.proxy_admin_overlap_appeared",
    "web3.diff.implementation_became_unverified_or_unaudited",
    "web3.diff.key_exposure_or_custody_weak_appeared",
    "web3.diff.rpc_privileged_api_appeared",
    "web3.diff.governance_quorum_weakened",
    "web3.diff.initializer_or_pause_protection_lost",
    "web3.diff.contract_vulnerability_appeared",
    "web3.diff.signature_auth_weak_appeared",
    "web3.diff.defi_economic_indicator_appeared",
    "web3.diff.admin_key_fingerprint_newly_shared",
    "web3.diff.contract_became_ownerless_or_terminated",
    "web3.diff.decommissioned_contract_newly_active",
    "web3.diff.review_staleness_crossed_threshold",
    "web3.diff.new_shadow_activity_source",
}


def test_differential_regressions():
    baseline, current = _diff_pair()
    findings, inventory = analyze_web3_differential(
        baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert inventory["baseline_contracts"] == 6
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in " ".join(
        f.title + f.evidence + f.description for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_web3_differential(
        baseline, baseline)[0] == []
    assert analyze_web3_differential(
        current, baseline)[0] == []


def test_differential_numeric_regressions_above_floor():
    # Threshold 3->2, timelock 7d->3d and quorum 10->5 stay
    # above the discovery floors but are still regressions.
    baseline = {"contracts": [_contract(
        "numeric", environment="production",
        chain="ethereum-mainnet")]}
    current = copy.deepcopy(baseline)
    current["contracts"][0].update(
        multisig_threshold=2, timelock_delay_seconds=259200,
        quorum_percent=5)
    findings, _ = analyze_web3_differential(baseline, current)
    assert _ids(findings) == {
        "web3.diff.multisig_threshold_lowered_or_weakened",
        "web3.diff.timelock_removed_or_shortened",
        "web3.diff.governance_quorum_weakened"}
    assert analyze_web3_differential(current, baseline)[0] == []


def test_traps_nonprod_partial_failed_known_contract_events():
    systems = [
        _contract("trap-dev", environment="dev", chain="sepolia",
                  admin_type="eoa", unprotected_upgrade=True,
                  owner="", timelock_enabled=False,
                  known_test_key=True,
                  rpc_modules=["personal"]),
        _contract("trap-retired", status="decommissioned",
                  enabled=False, owner_status="terminated"),
        {"contract": "trap-partial",
         "environment": "production"},
        # Expected shapes: multisig admin, timelock, verified
        # and audited implementation, pause and hardware
        # custody are not indicators.
        _contract("trap-expected", environment="production",
                  chain="ethereum-mainnet",
                  multisig_threshold=2, key_custody="hardware",
                  rpc_modules=["eth", "net"]),
    ]
    events = [
        {"contract": "trap-ghost", "status": "failed",
         "action": "upgrade"},
        {"contract": "keeper-acme", "status": "success",
         "kind": "transfer"},
        {"contract": "trap-dev", "status": "denied",
         "action": "mint"},
    ]
    findings, _ = discover_web3_corpus(
        systems, events=events)
    assert findings == [], _ids(findings)


def test_redaction_raw_key_in_contract_label():
    systems = [_contract(
        _RAW_KEY, environment="production",
        chain="ethereum-mainnet", admin_type="eoa")]
    findings, _ = discover_web3_corpus(systems)
    assert findings
    blob = json.dumps(
        [{"title": f.title, "evidence": f.evidence,
          "description": f.description,
          "metadata": f.metadata} for f in findings])
    assert _RAW_KEY not in blob
    assert "[redacted-64hex]" in blob


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    systems, events = _bad_corpus()
    bundle = {"web3_corpus": systems,
              "web3_activity_aggregates": events,
              "contracts": {"Vault.sol": (
                  "contract Vault { mapping(address=>uint) "
                  "public balances; function withdraw() "
                  "external { (bool ok,) = msg.sender.call"
                  "{value: balances[msg.sender]}(\"\"); "
                  "balances[msg.sender] = 0; } }")}}
    result = analyze_web3(bundle)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    # Base findings are untouched by the additive bundle merge.
    assert any(f.metadata.get("kind") == "web3-reentrancy"
               for f in result.findings)
    assert all(f.confidence != "VERIFIED"
               for f in result.findings)
    assert _FP not in json.dumps(result.to_dict())
    assert result.summary["discovery"]["contracts"] == \
        len(systems)
    # Generic corpus/events/baseline/current keys route too.
    baseline, current = _diff_pair()
    result2 = analyze_web3(
        {"baseline": baseline, "current": current})
    assert _DIFF_EXPECTED <= _ids(result2.findings)
    assert result2.summary["differential"][
        "baseline_contracts"] == 6
    result3 = analyze_web3(
        {}, web3_baseline_snapshot=baseline,
        web3_current_snapshot=current)
    assert _DIFF_EXPECTED <= _ids(result3.findings)
    (tmp_path / "web3-bundle.json").write_text(
        json.dumps({"corpus": systems, "events": events}),
        encoding="utf-8")
    scanner = Web3Scanner(
        RipReport(url="http://127.0.0.1:8080"),
        RipperSettings(url="http://127.0.0.1:8080",
                       web3_paths=[str(tmp_path)]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= {
        f.metadata.get("check_id") for f in scan.findings}
    assert scan.metadata["discovery"]["contracts"] == \
        len(systems)
    assert all(f.confidence != "VERIFIED" for f in scan.findings)
    assert all(f.tier == "observed" for f in scan.findings
               if (f.metadata.get("check_id") or "")
               .startswith("web3.discovery."))


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.lane_depth import LANE_DEPTH
    from app.web3_diff import CHECK_IDS as DIFF_IDS
    catalog = {c.id for c in list_checks("web3")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 101
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["web3"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 16
