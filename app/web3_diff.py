"""Web3 corpus discovery + snapshot differential (Wave 34 D4).

Single-surface analysis (``app.web3``) scores one provided
contract source, wallet/key config or node RPC config in
isolation.  Dedicated Web3 programmes also answer two
cross-contract questions, offline, from data the operator
already holds (contract/deployment snapshots -- contract,
chain/environment, owner, proxy/implementation, admin and
multisig, oracle, token, governance/timelock, pause and
upgrade authority, RPC endpoints, key-custody signals,
audit/review dates, admin-key fingerprints and the nested
Web3 export itself -- plus contract-activity aggregates):

* **Discovery** -- given a corpus of contract/deployment
  snapshots plus activity aggregates, discover the
  contract/admin/key graph inside it.  Each snapshot's nested
  export is run through the real base analyzer
  (``app.web3.analyze_web3``), then correlated across the
  corpus: unprotected upgrade or pause/mint/privileged
  functions, single-EOA admin, weak multisig threshold,
  absent or short timelock, stale or spot oracle, proxy
  admin overlapping the logic owner, unverified or unaudited
  implementation, exposed/test key material, open or
  privileged-API RPC, weak key custody, weak governance
  quorum, unprotected initializer, absent pause mechanism,
  contract-vulnerability, signature-auth and DeFi-economic
  indicators in prod contracts, silent or stale-reviewed
  critical contracts, admin-key fingerprints shared across
  contracts (and between prod and non-prod), posture-policy
  drift outliers, ownerless/terminated-owner/decommissioned-
  but-active contracts, duplicate identities, and activity
  aggregates for unknown contracts or recording a successful
  privileged action (upgrade, mint, pause, admin change or
  large withdrawal).
* **Differential** -- given baseline and current snapshots,
  prove what regressed: admin changed to a single EOA,
  multisig threshold lowered or weakened, timelock removed
  or shortened, pause protection removed, oracle changed to
  spot/stale, upgrade authority gained by an EOA or anyone,
  implementation became unverified/unaudited, exposure
  indicators appearing, admin-key fingerprints newly shared,
  owners lost, decommissioned contracts newly active, review
  staleness crossing threshold and new shadow activity
  sources.  Identical snapshots and improvements produce no
  findings (twin controls).

Nothing is fetched, probed or contacted; no chain, node, RPC
endpoint or wallet is reached and no transaction is built.
Key material is never read into a finding: admin keys match
only as operator-supplied fingerprints (stored hashed, never
echoed) and every title/evidence string passes the base
lane's redaction, so only masked shapes can appear.
Findings are static observations at POSSIBLE confidence
(``tier="observed"``), never VERIFIED -- activity aggregates
are provided data, not live chain collection by this lane.
Absence findings require explicit fields: a partial export
that omits admin, timelock or pause settings invents
nothing.  Discovery is corpus-seeded offline by design: it
finds relationships inside supplied snapshots/aggregates, it
does not contact a chain, and a contract absent from the
supplied corpus is invisible to it.  That limit is published
in ``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .models import Finding, Severity

WEB3_INTEL_VERSION = "2027-01-01.1"
MAX_CONTRACTS = 500
MAX_EVENTS = 20000
MAX_COMPONENTS = 1000
REVIEW_STALE_DAYS = 365
TIMELOCK_MIN_SECONDS = 172800  # 48 hours
ORACLE_MAX_AGE_SECONDS = 86400
LARGE_WITHDRAWAL_USD = 1000000
SILENT_MAX_DAYS = 14

CHECK_IDS: Tuple[str, ...] = (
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
)

# Own intel: environment/chain/criticality tokens,
# decommissioned and terminated-owner states, successful
# aggregate statuses, privileged activity actions, weak
# custody/oracle/admin tokens and first-party sources whose
# activity is expected even when a snapshot export omits them.
_PROD = {"prod", "production", "critical", "tier0", "mainnet"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox",
            "trial", "demo", "testnet"}
_MAINNET_CHAINS = {"mainnet", "ethereum", "ethereummainnet",
                   "ethmainnet", "polygon", "arbitrum", "optimism",
                   "base", "bsc", "bnbchain", "avalanche",
                   "gnosis", "zksync", "linea", "scroll"}
_TESTNET_TOKENS = ("testnet", "sepolia", "goerli", "holesky",
                   "mumbai", "amoy", "fuji", "devnet", "localnet",
                   "anvil", "hardhat", "ganache")
_CRITICALITY = {"critical", "high", "tier0", "production", "prod",
                "mainnet"}
_DECOMMISSIONED = {"decommissioned", "archived", "retired",
                   "sunset", "closed", "deleted", "suspended",
                   "deprecated", "pausedforever"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "successful", "allowed",
            "completed", "accepted", "observed", "recorded",
            "detected", "permitted", "active", "granted",
            "applied", "created", "executed", "confirmed",
            "mined"}
_FAILED = {"failed", "failure", "denied", "rejected", "error",
           "blocked", "prevented", "reverted"}
_EOA_TYPES = {"eoa", "singleeoa", "externallyowned",
              "externallyownedaccount", "singlekey", "single",
              "hotwallet", "hot", "individual"}
_ANYONE = {"anyone", "public", "everyone", "permissionless",
           "unrestricted", "any"}
_SPOT_ORACLES = {"spot", "spotprice", "amm", "ammreserve",
                 "reserves", "uniswapspot", "dexspot", "twapless"}
_WEAK_CUSTODY = {"plaintext", "browser", "localstorage",
                 "browserstorage", "envfile", "dotenv",
                 "unencrypted", "sharedpassword", "paperphoto"}
_PRIVILEGED_RPC_MODULES = {"personal", "debug", "admin", "miner",
                           "txpooladmin"}
PRIVILEGED_ACTIONS = frozenset({
    "upgrade", "upgradeto", "proxyupgrade", "implementationchange",
    "changeimplementation", "mint", "minttokens", "pause",
    "pausecontract", "unpause", "adminchange", "changeadmin",
    "ownershiptransfer", "transferownership", "setowner",
    "emergencywithdraw", "emergencywithdrawal", "sweep",
    "sweepfunds", "drain", "rescuefunds", "withdrawall",
    "largewithdrawal", "setoracle", "oraclechange",
    "settimelock", "thresholdchange", "addowner", "removeowner",
})
_WITHDRAWAL_ACTIONS = {"withdraw", "withdrawal", "transferout",
                       "redeem", "exit"}
_PRIVILEGED_KINDS = {"privilegedaction", "adminaction",
                     "upgradeactivity", "privilegedactivity",
                     "largewithdrawal"}
KNOWN_SOURCE_PREFIXES = (
    "system-", "platform-", "monitoring-", "indexer-",
    "keeper-", "relayer-", "oracle-", "governance-",
    "chainlink-",
)


def _known_source(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SOURCE_PREFIXES)


def _redact(text: Any, limit: int = 400) -> str:
    """Masked-only evidence: the base lane's key redaction, so
    raw key material in a contract label can never reach a
    finding unmasked."""
    from .web3 import redact_text
    return redact_text(str(text or ""), limit)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "", contract: str = "") -> Finding:
    return Finding(
        severity=sev, category="web3",
        title=_redact(title, 200), description=_redact(desc, 600),
        evidence=_redact(evidence, 400),
        file_path="web3-corpus", remediation=remediation,
        confidence="POSSIBLE",
        metadata={"check_id": check_id, "kind": check_id,
                  "web3_kind": check_id,
                  "lane": "web3", "mode_lane": "web3",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": _redact(subject, 200),
                  "resource": _redact(contract, 200),
                  "contract": _redact(contract, 200),
                  "source": "wave34:provided-data",
                  **({"cwe": cwe} if cwe else {}),
                  **({"attack": attack} if attack else {})},
        tier="observed")


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "",
            attack: str = "", contract: str = "") -> None:
        check_id = f"web3.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, attack=attack,
            subject=subject, contract=contract))


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _dicts(value: Any) -> List[Dict[str, Any]]:
    return [v for v in _as_list(value) if isinstance(v, dict)]


def _first(entry: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in entry and entry[key] not in (None, ""):
            return entry[key]
    return None


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes", "1", "enabled", "on", "required",
                 "allowed", "present", "complete", "active",
                 "enforced", "always", "verified", "audited",
                 "available", "protected", "guarded"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "absent", "missing", "incomplete", "inactive",
                 "not_enforced", "never", "not required",
                 "optional", "unverified", "unaudited",
                 "unavailable", "unprotected", "unguarded"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(str(value).strip().rstrip("%").replace(",", ""))
    except (TypeError, ValueError, OverflowError):
        return None


def _norm_token(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _merged(raw: Dict[str, Any], *sections: str) -> Dict[str, Any]:
    out = dict(raw)
    for section in sections:
        sub = raw.get(section)
        if isinstance(sub, dict):
            for key, value in sub.items():
                out.setdefault(key, value)
    return out


def _flag(src: Dict[str, Any], pos: Tuple[str, ...],
          neg: Tuple[str, ...] = ()) -> Optional[bool]:
    """Explicit boolean posture: positive keys state the control,
    negative keys state its absence.  Unstated stays None.  When
    aliases conflict, an explicit disable wins over a stale
    enable (exports merge fields from several collectors)."""
    values = []
    for key in pos:
        if key in src and src[key] is not None:
            parsed = _bool(src[key])
            if parsed is not None:
                values.append(parsed)
    for key in neg:
        if key in src and src[key] is not None:
            parsed = _bool(src[key])
            if parsed is not None:
                values.append(not parsed)
    if not values:
        return None
    return all(values)


def _num_worst(src: Dict[str, Any], keys: Tuple[str, ...],
               mode: str) -> Optional[float]:
    """Numeric posture across aliases: worst explicit value wins
    (shortest timelock/threshold, largest staleness/age)."""
    values = [v for v in (_num(src.get(k)) for k in keys)
              if v is not None]
    if not values:
        return None
    if mode == "min":
        return min(values)
    return max(values)


_BUNDLE_KEYS = ("web3_corpus", "contract_corpus",
                "deployment_snapshots", "contract_snapshots",
                "web3_snapshots", "corpus",
                "web3_activity_aggregates",
                "contract_activity_aggregates",
                "activity_aggregates", "events",
                "baseline_snapshot", "current_snapshot",
                "web3_baseline_snapshot",
                "web3_current_snapshot", "baseline", "current")


def _export_data(raw: Dict[str, Any]) -> Any:
    """Nested Web3 export as a base-analyzer payload, bounded;
    bundle-shaped exports are not re-routed."""
    for key in ("export", "web3_export", "contract_export",
                "surface_export"):
        value = raw.get(key)
        if isinstance(value, dict) and value and not any(
                k in value for k in _BUNDLE_KEYS):
            return value
        if isinstance(value, str) and value.strip():
            return value[:200000]
    return None


# Base-analyzer kind -> indicator family.  The simulated kinds
# are deliberately unmapped: a local simulation verdict inside
# a nested export must not be re-labelled as a corpus
# observation.
_BASE_KIND_FAMILY = {
    "web3-unprotected-upgrade": "upgrade_unprotected",
    "web3-uups-authorize-unguarded": "upgrade_unprotected",
    "web3-access-control-gap": "privileged_unprotected",
    "web3-multisig-threshold": "multisig_weak",
    "web3-multisig-owner-overlap": "multisig_weak",
    "web3-governance-no-timelock": "timelock_weak",
    "web3-oracle-spot-price": "oracle_weak",
    "web3-oracle-stale-answer": "oracle_weak",
    "web3-proxy-admin-separation": "proxy_overlap",
    "web3-hardcoded-private-key": "key_exposed",
    "web3-private-key-in-env": "key_exposed",
    "web3-hardcoded-mnemonic": "key_exposed",
    "web3-mnemonic-in-env": "key_exposed",
    "web3-known-test-key": "key_exposed",
    "web3-known-test-mnemonic": "key_exposed",
    "web3-rpc-open": "rpc_privileged",
    "web3-rpc-no-auth": "rpc_privileged",
    "web3-rpc-personal-api": "rpc_privileged",
    "web3-rpc-debug-api": "rpc_privileged",
    "web3-rpc-admin-api": "rpc_privileged",
    "web3-rpc-miner-api": "rpc_privileged",
    "web3-rpc-unlocked-accounts": "rpc_privileged",
    "web3-rpc-cors-wildcard": "rpc_privileged",
    "web3-rpc-vhosts-wildcard": "rpc_privileged",
    "web3-rpc-engine-no-jwt": "rpc_privileged",
    "web3-insecure-key-storage": "custody_weak",
    "web3-env-not-gitignored": "custody_weak",
    "web3-governance-quorum": "quorum_weak",
    "web3-unprotected-initialize": "initializer_weak",
    "web3-initializer-not-disabled": "initializer_weak",
    "web3-reentrancy": "contract_vuln",
    "web3-unchecked-call-return": "contract_vuln",
    "web3-delegatecall-user-input": "contract_vuln",
    "web3-delegatecall-settable-target": "contract_vuln",
    "web3-storage-layout-collision": "contract_vuln",
    "web3-selfdestruct": "contract_vuln",
    "web3-weak-randomness": "contract_vuln",
    "web3-timestamp-dependence": "contract_vuln",
    "web3-integer-overflow": "contract_vuln",
    "web3-old-solidity-pragma": "contract_vuln",
    "web3-eip712-domain-separator": "signature_weak",
    "web3-signature-replay": "signature_weak",
    "web3-signature-malleability": "signature_weak",
    "web3-tx-origin-auth": "signature_weak",
    "web3-flashloan-single-block": "defi_economic",
    "web3-slippage-unprotected": "defi_economic",
    "web3-deadline-unprotected": "defi_economic",
    "web3-erc20-unchecked-return": "defi_economic",
    "web3-erc20-fee-on-transfer": "defi_economic",
    "web3-erc20-transferfrom-no-allowance": "defi_economic",
    "web3-erc20-approve-race": "defi_economic",
}


def _base_signals(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Run the real base analyzer over the nested export and map
    its findings onto indicator signals.  Only kinds are read;
    base evidence (already redacted) is never copied across."""
    signals: Dict[str, Any] = {"kinds": set(), "families": set()}
    export = _export_data(raw)
    if export is None:
        return signals
    from .web3 import analyze_web3
    try:
        result = analyze_web3(export)
    except Exception:
        return signals
    for issue in result.findings:
        meta = issue.metadata if isinstance(
            issue.metadata, dict) else {}
        kind = str(meta.get("kind") or meta.get("check_id") or "")
        if not kind:
            continue
        signals["kinds"].add(kind)
        family = _BASE_KIND_FAMILY.get(kind)
        if family:
            signals["families"].add(family)
    return signals


def _fingerprints(raw: Dict[str, Any], *keys: str) -> Set[str]:
    """Fingerprint values for matching only; never echoed.  Stored
    hashed so a stray repr of the normalised record cannot leak
    the operator-supplied value either."""
    fps: Set[str] = set()
    for key in keys:
        for value in _as_list(raw.get(key)):
            if isinstance(value, str) and value.strip():
                fps.add(hashlib.sha256(
                    value.strip().encode("utf-8")).hexdigest())
    return fps


def _names(value: Any) -> List[str]:
    out = []
    for item in _as_list(value):
        if isinstance(item, dict):
            item = _first(item, "name", "address", "value",
                          "module", "owner")
        if item not in (None, ""):
            out.append(str(item))
    return out


def _bad_flag(src: Dict[str, Any],
              keys: Tuple[str, ...]) -> bool:
    """Bad-state indicator flag: any explicit enable wins over
    a stale disable alias from another collector."""
    return any(_bool(src.get(k)) is True for k in keys
               if src.get(k) is not None)


def _indicator(src: Dict[str, Any], flag_keys: Tuple[str, ...],
               list_keys: Tuple[str, ...] = (),
               count_keys: Tuple[str, ...] = ()) -> bool:
    if _bad_flag(src, flag_keys):
        return True
    for key in list_keys:
        if [v for v in _as_list(src.get(key))
                if v not in (None, "")]:
            return True
    for key in count_keys:
        if (_num(src.get(key)) or 0) > 0:
            return True
    return False


def _addr(value: Any) -> str:
    if isinstance(value, dict):
        value = _first(value, "address", "name", "id")
    return str(value or "").strip().lower()


def _type_of(src: Dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = src.get(key)
        if isinstance(value, dict):
            value = _first(value, "type", "kind")
        token = _norm_token(value)
        if token:
            return token
    return ""


def _threshold(src: Dict[str, Any]) -> Optional[float]:
    return _num_worst(
        src, ("multisig_threshold", "threshold",
              "confirmations_required", "required_signatures",
              "signatures_required"), "min")


def _owners(src: Dict[str, Any]) -> List[str]:
    for key in ("multisig_owners", "signers", "owners",
                "multisig_signers"):
        names = [n.strip().lower() for n in _names(src.get(key))
                 if n.strip()]
        if names:
            return names
    return []


def _timelock_delay(src: Dict[str, Any]) -> Optional[float]:
    return _num_worst(
        src, ("timelock_delay_seconds", "timelock_delay",
              "timelockDelay", "min_delay_seconds", "min_delay",
              "minDelay", "delay_seconds", "execution_delay"),
        "min")


def _indicators(src: Dict[str, Any],
                base_families: Set[str]) -> Dict[str, bool]:
    """Indicator families from explicit fields only.  A stated
    control (multisig admin, verified implementation, gated
    RPC) defeats the paired exposure; an omitted control
    invents nothing."""
    admin_type = _type_of(
        src, "admin_type", "owner_type", "upgrade_authority_type",
        "admin_kind", "controller_type")
    upgrade_authority = _norm_token(_first(
        src, "upgrade_authority", "upgrader"))
    threshold = _threshold(src)
    owners = _owners(src)
    unique_owners = set(owners)
    signer_count = _num_worst(
        src, ("signer_count", "owner_count", "multisig_owner_count"),
        "min")
    timelock_delay = _timelock_delay(src)
    oracle_type = _type_of(src, "oracle_type", "price_source",
                           "oracle_kind")
    oracle_age = _num_worst(
        src, ("oracle_age_seconds", "oracle_staleness_seconds",
              "price_age_seconds"), "max")
    oracle_heartbeat = _num_worst(
        src, ("oracle_heartbeat_seconds", "heartbeat_seconds"),
        "min")
    proxy_admin = _addr(_first(src, "proxy_admin",
                               "proxy_admin_address"))
    logic_owners = {_addr(_first(src, key)) for key in (
        "logic_owner", "owner_address", "implementation_owner",
        "logic_admin")} - {""}
    rpc_modules = {_norm_token(m) for m in _names(_first(
        src, "rpc_modules", "rpc_apis", "enabled_apis",
        "http_api"))}
    rpc_bind = _norm_token(_first(src, "rpc_bind", "rpc_host",
                                  "bind_address", "http_addr"))
    custody = _type_of(src, "key_custody", "custody_type",
                       "key_storage", "key_storage_type",
                       "signing_custody")
    quorum_percent = _num_worst(
        src, ("quorum_percent", "quorum_percentage"), "min")
    quorum_bps = _num_worst(src, ("quorum_bps",), "min")
    audit_status = _norm_token(_first(
        src, "audit_status", "verification_status",
        "implementation_status"))
    found = {
        "upgrade_unprotected": bool(
            _indicator(src, (
                "unprotected_upgrade", "upgrade_unprotected",
                "uups_authorize_unguarded",
                "upgrade_indicator"))
            or _flag(src, ("upgrade_access_control",
                           "upgrade_guarded"),
                     ("upgrade_without_access_control",))
            is False
            or upgrade_authority in _ANYONE),
        "privileged_unprotected": bool(
            _indicator(src, (
                "unprotected_pause", "pause_unprotected",
                "unprotected_mint", "mint_unprotected",
                "unprotected_burn", "unprotected_withdraw",
                "privileged_function_unprotected",
                "access_control_gap",
                "privileged_unprotected_indicator"))
            or _flag(src, ("pause_access_control",
                           "mint_access_control",
                           "burn_access_control",
                           "withdraw_access_control"),
                     ()) is False),
        "single_eoa": bool(
            _indicator(src, (
                "single_eoa_admin", "admin_is_eoa",
                "owner_is_eoa", "single_key_admin",
                "single_eoa_indicator"))
            or admin_type in _EOA_TYPES
            or (signer_count is not None and signer_count <= 1)),
        "multisig_weak": bool(
            _indicator(src, (
                "multisig_threshold_weak", "weak_multisig",
                "multisig_owner_overlap",
                "multisig_weak_indicator"))
            or (threshold is not None and threshold <= 0)
            or (threshold is not None and threshold <= 1
                and len(unique_owners) > 1)
            or (threshold is not None and unique_owners
                and threshold > len(unique_owners))
            or len(owners) != len(unique_owners)),
        "timelock_weak": bool(
            _indicator(src, (
                "timelock_absent", "no_timelock",
                "governance_no_timelock",
                "execute_immediately",
                "timelock_weak_indicator"))
            or _flag(src, ("timelock_enabled", "has_timelock"),
                     ("timelock_disabled",)) is False
            or (timelock_delay is not None
                and timelock_delay < TIMELOCK_MIN_SECONDS)),
        "oracle_weak": bool(
            _indicator(src, (
                "oracle_spot_price", "spot_oracle",
                "oracle_stale", "stale_oracle",
                "oracle_weak_indicator"))
            or oracle_type in _SPOT_ORACLES
            or _flag(src, ("oracle_staleness_check",
                           "staleness_check"),
                     ("no_staleness_check",)) is False
            or (oracle_age is not None
                and oracle_heartbeat is not None
                and oracle_age > oracle_heartbeat)
            or (oracle_age is not None
                and oracle_age > ORACLE_MAX_AGE_SECONDS)),
        "proxy_overlap": bool(
            _indicator(src, (
                "proxy_admin_overlap",
                "proxy_admin_logic_owner_overlap",
                "proxy_separation_missing",
                "proxy_overlap_indicator"))
            or (proxy_admin and proxy_admin in logic_owners)),
        "impl_unverified": bool(
            _indicator(src, (
                "implementation_unverified",
                "contract_unverified", "unaudited",
                "implementation_unaudited",
                "impl_unverified_indicator"))
            or _flag(src, ("implementation_verified",
                           "contract_verified", "verified",
                           "audited", "audit_complete"),
                     ("implementation_not_verified",
                      "not_audited")) is False
            or audit_status in ("unverified", "unaudited",
                                "none", "missing")),
        "key_exposed": _indicator(src, (
            "known_test_key", "known_test_mnemonic",
            "test_key_in_prod", "test_mnemonic_in_prod",
            "hardcoded_private_key", "hardcoded_mnemonic",
            "private_key_exposed", "mnemonic_exposed",
            "key_material_exposed", "key_exposed_indicator")),
        "rpc_privileged": bool(
            _indicator(src, (
                "rpc_open", "rpc_no_auth", "rpc_personal_api",
                "rpc_debug_api", "rpc_admin_api",
                "rpc_unlocked_accounts",
                "rpc_privileged_indicator"))
            or bool(rpc_modules & _PRIVILEGED_RPC_MODULES)
            or rpc_bind in ("0000", "public", "allinterfaces",
                            "internet")),
        "custody_weak": bool(
            _indicator(src, (
                "insecure_key_storage", "weak_key_custody",
                "key_custody_weak", "custody_weak_indicator"))
            or custody in _WEAK_CUSTODY),
        "quorum_weak": bool(
            _indicator(src, (
                "governance_quorum_weak", "quorum_zero",
                "quorum_weak_indicator"))
            or (quorum_percent is not None
                and quorum_percent <= 0)
            or (quorum_bps is not None and quorum_bps <= 0)),
        "initializer_weak": bool(
            _indicator(src, (
                "unprotected_initialize",
                "initializer_unprotected",
                "initializer_not_disabled",
                "initializer_weak_indicator"))
            or _flag(src, ("initializer_guarded",
                           "initialize_access_control",
                           "initializers_disabled"),
                     ()) is False),
        "pause_absent": bool(
            _indicator(src, (
                "pause_mechanism_absent", "no_pause_mechanism",
                "pause_absent_indicator"))
            or _flag(src, ("pause_available", "pausable",
                           "circuit_breaker",
                           "emergency_pause"),
                     ("pause_disabled",)) is False),
        "contract_vuln": _indicator(src, (
            "reentrancy_indicator", "reentrancy_risk",
            "delegatecall_user_input", "selfdestruct_reachable",
            "unchecked_call_return", "weak_randomness",
            "storage_layout_collision",
            "contract_vulnerability_indicator")),
        "signature_weak": _indicator(src, (
            "tx_origin_auth", "signature_replay",
            "signature_malleability", "eip712_domain_missing",
            "signature_weak_indicator")),
        "defi_economic": bool(
            _indicator(src, (
                "flashloan_single_block", "slippage_unprotected",
                "deadline_unprotected", "unbounded_mint",
                "token_supply_unbounded",
                "defi_economic_indicator"))
            or _flag(src, ("mint_capped", "supply_capped"),
                     ("mint_uncapped",)) is False),
    }
    for family in base_families:
        if family in found:
            found[family] = True
    # Component blocks (proxy, oracle, governance, multisig,
    # token, RPC, custody modules) carry the same explicit
    # fields; an ungated component inside the snapshot counts
    # for the contract.  Bounded, explicit fields only.
    components: List[Dict[str, Any]] = []
    for key in ("components", "modules"):
        components.extend(_dicts(src.get(key)))
    for component in components[:MAX_COMPONENTS]:
        merged = _merged(component, "posture", "controls",
                         "metadata")
        sub = _indicators_shallow(merged)
        for family, value in sub.items():
            if value:
                found[family] = True
    return found


def _indicators_shallow(src: Dict[str, Any]) -> Dict[str, bool]:
    """Component-level indicators without recursing into nested
    components again."""
    stripped = {k: v for k, v in src.items()
                if k not in ("components", "modules", "export",
                             "web3_export")}
    return _indicators(stripped, set())


def _normalise_contract(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "controls", "metadata",
                  "proxy", "oracle", "governance", "multisig",
                  "token", "rpc", "custody", "admin_config")
    name = str(_first(src, "contract", "name", "contract_name",
                      "deployment", "service", "contract_id",
                      "id", "address") or "unnamed-contract")
    contract_id = str(_first(src, "contract_id", "id", "address",
                             "deployment_id") or name)
    env = _norm_token(_first(src, "environment", "env", "tier"))
    chain = _norm_token(_first(src, "chain", "network",
                               "chain_name"))
    chain_raw = str(_first(src, "chain", "network",
                           "chain_name") or "").lower()
    criticality = _norm_token(_first(src, "criticality",
                                     "classification"))
    status = _norm_token(_first(src, "status", "state",
                                "lifecycle"))
    owner_present = "owner" in src or "owner_team" in src
    owner_value = _first(src, "owner", "owner_team")
    owner = _addr(owner_value) if isinstance(
        owner_value, dict) else str(owner_value or "")
    testnet = any(t in chain_raw for t in _TESTNET_TOKENS) or \
        env in _NONPROD
    prod = env in _PROD or (
        env not in _NONPROD and not testnet
        and chain in _MAINNET_CHAINS)
    base = _base_signals(raw)
    return {
        "name": name, "id": contract_id,
        "key": contract_id.lower(),
        "env": env, "chain": chain,
        "criticality": criticality, "status": status,
        "prod": prod,
        "nonprod": testnet and not prod,
        "critical": criticality in _CRITICALITY or prod,
        "decommissioned": status in _DECOMMISSIONED,
        "owner": owner, "owner_present": owner_present,
        "owner_status": _norm_token(_first(src, "owner_status")),
        "enabled": _flag(src, ("enabled", "active", "running",
                               "deployed", "live")),
        "admin_type": _type_of(
            src, "admin_type", "owner_type",
            "upgrade_authority_type", "admin_kind",
            "controller_type"),
        "upgrade_authority_type": _type_of(
            src, "upgrade_authority_type"),
        "threshold": _threshold(src),
        "owner_count": len(set(_owners(src))) or None,
        "timelock_delay": _timelock_delay(src),
        "quorum_percent": _num_worst(
            src, ("quorum_percent", "quorum_percentage"), "min"),
        "review_days": _num_worst(
            src, ("last_audit_days_ago", "last_review_days_ago",
                  "review_days_ago", "audit_days_ago",
                  "last_assessment_days_ago"), "max"),
        "silent_days": _num_worst(
            src, ("last_activity_days_ago", "silent_days",
                  "days_since_last_activity",
                  "last_seen_days_ago",
                  "last_transaction_days_ago"), "max"),
        "policy_group": str(_first(src, "policy_group",
                                   "posture_policy", "policy")
                            or ""),
        "key_fps": _fingerprints(
            src, "admin_key_fingerprints", "key_fingerprints",
            "signer_fingerprints", "custody_fingerprints",
            "admin_fingerprints", "fingerprints"),
        "indicators": _indicators(src, base.get("families", set())),
        "base_kinds": base.get("kinds", set()),
    }


def _normalise_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "contract", "source", "name",
                      "contract_id", "address", "service") or "")
    status = _norm_token(_first(raw, "status", "outcome",
                                "result"))
    kind = _norm_token(_first(raw, "kind", "event", "event_type",
                              "type"))
    action = _norm_token(_first(raw, "action", "operation",
                                "verb", "function"))
    amount = _num_worst(
        raw, ("amount_usd", "value_usd", "usd_value", "amount"),
        "max")
    privileged = kind in _PRIVILEGED_KINDS or \
        action in PRIVILEGED_ACTIONS or (
            action in _WITHDRAWAL_ACTIONS
            and amount is not None
            and amount >= LARGE_WITHDRAWAL_USD)
    return {"source": name, "key": name.lower(), "status": status,
            "kind": kind, "action": action, "amount": amount,
            "privileged": privileged,
            "successful": status in _SUCCESS or not status,
            "failed": status in _FAILED}


_CONTRACT_KEYS = ("web3_corpus", "contract_corpus",
                  "deployment_snapshots", "contract_snapshots",
                  "web3_snapshots", "corpus", "contracts",
                  "deployments")
_EVENT_KEYS = ("web3_activity_aggregates",
               "contract_activity_aggregates",
               "activity_aggregates", "events",
               "activity_events", "contract_events")


def _split_corpus(corpus: Any, events: Sequence[Any]
                  ) -> Tuple[List[Dict[str, Any]],
                             List[Dict[str, Any]]]:
    raw_contracts: List[Dict[str, Any]] = []
    raw_events: List[Dict[str, Any]] = _dicts(list(events or ()))
    if isinstance(corpus, dict):
        for key in _CONTRACT_KEYS:
            if corpus.get(key):
                raw_contracts = _dicts(corpus[key])
                break
        if not raw_events:
            for key in _EVENT_KEYS:
                if corpus.get(key):
                    raw_events = _dicts(corpus[key])
                    break
    elif isinstance(corpus, (list, tuple)):
        raw_contracts = _dicts(list(corpus))
    contracts = [_normalise_contract(c)
                 for c in raw_contracts[:MAX_CONTRACTS]]
    normalised_events = [_normalise_event(e)
                         for e in raw_events[:MAX_EVENTS]]
    return contracts, normalised_events


def _inventory(contracts: List[Dict[str, Any]],
               events: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "contracts": len(contracts),
        "events": len(events),
        "activity_aggregates": len(events),
        "prod_contracts": sum(1 for c in contracts if c["prod"]),
        "critical_contracts": sum(
            1 for c in contracts if c["critical"]),
        "corpus_seeded_offline": True,
        "provided_data_only": True,
        "intel_version": WEB3_INTEL_VERSION,
    }


def _shared_fps(contracts: List[Dict[str, Any]], field: str
                ) -> Dict[str, List[Dict[str, Any]]]:
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for contract in contracts:
        for fp in contract[field]:
            if contract not in by_fp[fp]:
                by_fp[fp].append(contract)
    return {fp: holders for fp, holders in by_fp.items()
            if len({h["key"] for h in holders}) >= 2}


def _shadow_events(contracts: List[Dict[str, Any]],
                   events: List[Dict[str, Any]]
                   ) -> List[Dict[str, Any]]:
    known = {c["name"].lower() for c in contracts} | \
        {c["id"].lower() for c in contracts}
    return [e for e in events
            if e["source"] and e["successful"] and not e["failed"]
            and e["key"] not in known
            and not _known_source(e["source"])]


# (family, discovery check, severity, title, fix, cwe, attack)
_INDICATOR_CHECKS: Tuple[Tuple[str, str, Severity, str, str, str,
                               str], ...] = (
    ("upgrade_unprotected",
     "discovery.unprotected_upgrade_prod_contract",
     Severity.CRITICAL,
     "Unprotected upgrade in prod contract",
     "Gate upgrade authority behind a multisig plus timelock; "
     "never leave _authorizeUpgrade/upgradeTo callable by "
     "anyone.",
     "CWE-862", "T1548"),
    ("privileged_unprotected",
     "discovery.unprotected_pause_mint_prod_contract",
     Severity.CRITICAL,
     "Unprotected pause/mint or privileged function in prod "
     "contract",
     "Access-control every pause, mint, burn, sweep and "
     "withdraw function; test the guard, not just the role "
     "name.",
     "CWE-862", "T1548"),
    ("single_eoa",
     "discovery.single_eoa_admin_prod_contract",
     Severity.HIGH,
     "Single-EOA admin in prod contract",
     "Move admin/ownership to a multisig (or timelocked "
     "governance); one hot key must not control prod.",
     "CWE-862", "T1078"),
    ("multisig_weak",
     "discovery.multisig_threshold_weak_prod_contract",
     Severity.HIGH,
     "Multisig threshold weak in prod contract",
     "Set 2 <= threshold <= unique owner count, remove "
     "duplicate owners and keep signers independent.",
     "CWE-862", "T1078"),
    ("timelock_weak",
     "discovery.timelock_absent_or_short_prod_contract",
     Severity.HIGH,
     "Timelock absent or short in prod contract",
     "Route upgrades and governance execution through a "
     "timelock of at least 48 hours so users can exit.",
     "CWE-862", "T1548"),
    ("oracle_weak",
     "discovery.oracle_stale_or_spot_prod_contract",
     Severity.HIGH,
     "Oracle stale or spot-price in prod contract",
     "Use a manipulation-resistant feed with heartbeat/"
     "staleness and deviation checks; never a spot AMM "
     "reserve ratio.",
     "CWE-20", "T1190"),
    ("proxy_overlap",
     "discovery.proxy_admin_logic_owner_overlap_prod_contract",
     Severity.HIGH,
     "Proxy admin overlaps logic owner in prod contract",
     "Separate proxy admin from logic owner/users "
     "(transparent-proxy discipline) and hold each in a "
     "distinct multisig.",
     "CWE-862", "T1548"),
    ("impl_unverified",
     "discovery.implementation_unverified_or_unaudited_"
     "prod_contract",
     Severity.HIGH,
     "Implementation unverified or unaudited in prod contract",
     "Verify the implementation source on-chain records and "
     "audit the exact deployed bytecode before holding value.",
     "CWE-1059", "T1195"),
    ("key_exposed",
     "discovery.key_material_exposed_prod_contract",
     Severity.CRITICAL,
     "Key material exposed or test key in prod contract",
     "Rotate every exposed/test key and mnemonic, purge them "
     "from history and move signing to HSM/KMS/hardware.",
     "CWE-798", "T1552"),
    ("rpc_privileged",
     "discovery.rpc_open_or_privileged_api_prod_contract",
     Severity.HIGH,
     "RPC open or privileged API in prod contract",
     "Bind RPC locally behind an authenticated proxy, expose "
     "only eth/net/web3 and disable personal/debug/admin.",
     "CWE-200", "T1190"),
    ("custody_weak",
     "discovery.key_custody_weak_prod_contract",
     Severity.HIGH,
     "Key custody weak in prod contract",
     "Hold admin keys in HSM/KMS/hardware wallets with "
     "per-signer separation; never plaintext or browser "
     "storage.",
     "CWE-798", "T1552"),
    ("quorum_weak",
     "discovery.governance_quorum_weak_prod_contract",
     Severity.HIGH,
     "Governance quorum weak in prod contract",
     "Set a meaningful quorum fraction of supply with "
     "snapshot voting power and a timelocked executor.",
     "CWE-862", "T1548"),
    ("initializer_weak",
     "discovery.initializer_unprotected_prod_contract",
     Severity.CRITICAL,
     "Initializer unprotected in prod contract",
     "Guard initialize with an initializer/version check and "
     "disable initializers on the implementation.",
     "CWE-862", "T1548"),
    ("pause_absent",
     "discovery.pause_mechanism_absent_prod_contract",
     Severity.MEDIUM,
     "Pause mechanism absent in prod contract",
     "Add a guarded emergency pause/circuit breaker with a "
     "documented unpause path.",
     "CWE-862", "T1499"),
    ("contract_vuln",
     "discovery.contract_vulnerability_indicator_prod_contract",
     Severity.HIGH,
     "Contract vulnerability indicator in prod contract",
     "Fix the flagged pattern (CEI, checked calls, "
     "delegatecall discipline) and re-audit before holding "
     "value.",
     "CWE-841", "T1190"),
    ("signature_weak",
     "discovery.signature_auth_weak_prod_contract",
     Severity.HIGH,
     "Signature auth weak in prod contract",
     "Bind signatures to chain/contract (EIP-712), add "
     "nonce/deadline replay guards and reject tx.origin auth.",
     "CWE-347", "T1078"),
    ("defi_economic",
     "discovery.defi_economic_indicator_prod_contract",
     Severity.HIGH,
     "DeFi economic indicator in prod contract",
     "Cap supply, enforce slippage/deadline bounds and "
     "remove single-block balance dependence.",
     "CWE-841", "T1190"),
)


def discover_web3_corpus(corpus: Any, *,
                         events: Sequence[Any] = ()
                         ) -> Tuple[List[Finding],
                                    Dict[str, Any]]:
    """Corpus discovery over contract/deployment snapshots +
    contract-activity aggregates (corpus-seeded offline,
    provided data only, key material redacted)."""
    contracts, normalised_events = _split_corpus(corpus, events)
    c = _Collector()
    for s in contracts:
        subject = f"contract:{s['key']}"
        active = not s["decommissioned"] or s["enabled"] is True
        if s["prod"] and active:
            for family, check, sev, title, fix, cwe, attack in \
                    _INDICATOR_CHECKS:
                if s["indicators"][family]:
                    c.add(sev, check, f"{title} {s['name']}",
                          "The contract export (run through "
                          "the base Web3 analyzer), its "
                          "components or its explicit "
                          "indicator fields record this on a "
                          "production contract. Provided data "
                          "only, never VERIFIED; no chain, "
                          "node or wallet was contacted and "
                          "no key material is shown.",
                          subject=subject,
                          evidence=f"contract={s['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack,
                          contract=s["name"])
            if s["owner_present"] and not s["owner"]:
                c.add(Severity.MEDIUM,
                      "discovery.ownerless_prod_contract",
                      f"Prod contract has no owner {s['name']}",
                      "Production contract with an explicitly "
                      "empty owner: nobody is accountable for "
                      "upgrades, pauses or incident response.",
                      subject=subject,
                      evidence=f"contract={s['name']} owner=",
                      remediation="Assign an owning team and "
                                  "multisig, or decommission "
                                  "the contract.",
                      cwe="CWE-862", attack="T1078",
                      contract=s["name"])
        if not s["decommissioned"] and \
                s["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_contract",
                  f"Active contract owned by terminated holder "
                  f"{s['name']}",
                  "Active contract whose owner has left: admin "
                  "custody is unowned in practice.",
                  subject=subject,
                  evidence=f"contract={s['name']} "
                           f"owner_status={s['owner_status']}",
                  remediation="Reassign ownership; rotate "
                              "admin/signer keys.",
                  cwe="CWE-613", attack="T1078",
                  contract=s["name"])
        if s["decommissioned"] and s["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_contract_still_active",
                  f"Decommissioned contract still active "
                  f"{s['name']}",
                  "Decommissioned contract still active: an "
                  "unowned deployment with live value or "
                  "authority remains in place.",
                  subject=subject,
                  evidence=f"contract={s['name']} "
                           f"status={s['status']} active=true",
                  remediation="Pause/drain and revoke authority, "
                              "or un-archive with owner and "
                              "baseline.",
                  cwe="CWE-862", attack="T1078",
                  contract=s["name"])
        if s["critical"] and active and \
                s["review_days"] is not None and \
                s["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_review_critical_contract",
                  f"Stale audit/review in critical contract "
                  f"{s['name']}",
                  "Critical contract not audited/reviewed for "
                  "over a year: admin, oracle and upgrade "
                  "assumptions are unverified.",
                  subject=subject,
                  evidence=f"contract={s['name']} "
                           f"review_days={int(s['review_days'])}",
                  remediation="Run the audit/review refresh "
                              "against the deployed bytecode.",
                  cwe="CWE-778", attack="T1078",
                  contract=s["name"])
        if s["critical"] and not s["decommissioned"] and \
                s["silent_days"] is not None and \
                s["silent_days"] > SILENT_MAX_DAYS:
            c.add(Severity.HIGH,
                  "discovery.silent_critical_contract",
                  f"Silent critical contract {s['name']}",
                  "Critical contract has produced no activity "
                  "for over two weeks: monitoring may be "
                  "broken or the deployment abandoned with "
                  "value/authority still held, and the gap is "
                  "itself a blind spot.",
                  subject=subject,
                  evidence=f"contract={s['name']} "
                           f"silent_days={int(s['silent_days'])}",
                  remediation="Restore activity monitoring and "
                              "account for the gap and any "
                              "value still held.",
                  cwe="CWE-778", attack="T1562.001",
                  contract=s["name"])

    for fp, holders in _shared_fps(contracts, "key_fps").items():
        names = sorted(h["name"] for h in holders)
        subject = "contracts:" + ",".join(
            sorted(h["key"] for h in holders))
        c.add(Severity.HIGH,
              "discovery.admin_key_fingerprint_shared_across_"
              "contracts",
              "Admin key fingerprint shared across contracts "
              + ", ".join(names[:4]),
              "One admin-key fingerprint appears on multiple "
              "contracts: a single key compromise reaches "
              "every holder. Fingerprints only; no key value "
              "was read or is shown.",
              subject=subject,
              evidence="contracts=" + ",".join(names[:6]),
              remediation="Use per-contract admin keys held by "
                          "independent multisigs.",
              cwe="CWE-798", attack="T1552",
              contract=names[0] if names else "")
        if any(h["prod"] for h in holders) and \
                any(h["nonprod"] for h in holders):
            c.add(Severity.HIGH,
                  "discovery.admin_key_fingerprint_shared_"
                  "prod_nonprod",
                  "Prod admin key fingerprint also in non-prod "
                  "contract " + ", ".join(names[:4]),
                  "A production admin-key fingerprint also "
                  "appears on a non-prod contract, bridging "
                  "the trust boundary with one key.",
                  subject=subject,
                  evidence="contracts=" + ",".join(names[:6]),
                  remediation="Separate prod/non-prod keys; "
                              "rotate the shared key.",
                  cwe="CWE-798", attack="T1552",
                  contract=names[0] if names else "")

    by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for s in contracts:
        by_id[s["id"].lower()].append(s)
    for contract_id, holders in by_id.items():
        if len({h["name"].lower() for h in holders}) >= 2:
            c.add(Severity.MEDIUM,
                  "discovery.duplicate_contract_identity",
                  f"Duplicate contract identity {contract_id}",
                  "Two deployment records share one contract "
                  "identity under different names, so activity "
                  "attribution between them is ambiguous.",
                  subject=f"contract-id:{contract_id}",
                  evidence="contracts=" + ",".join(
                      sorted(h["name"] for h in holders)[:6]),
                  remediation="Reconcile duplicate deployment "
                              "records.",
                  cwe="CWE-1059", attack="T1036",
                  contract=sorted(h["name"] for h in holders)[0])

    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for s in contracts:
        if s["policy_group"]:
            groups[s["policy_group"]].append(s)
    for group, members in groups.items():
        if len(members) < 4:
            continue
        tuples = {}
        for s in members:
            ind = s["indicators"]
            tuples[s["key"]] = (
                ind["upgrade_unprotected"], ind["single_eoa"],
                ind["multisig_weak"], ind["timelock_weak"],
                ind["oracle_weak"], ind["pause_absent"],
                ind["rpc_privileged"])
        counts = Counter(tuples.values())
        common, common_count = counts.most_common(1)[0]
        if common_count < len(members) - 1 or common_count < 3:
            continue
        for s in members:
            if tuples[s["key"]] != common:
                c.add(Severity.MEDIUM,
                      "discovery.policy_drift_outlier",
                      f"Posture policy drift outlier contract "
                      f"{s['name']}",
                      "Contract diverges from the Web3 posture "
                      "shared by the rest of its group "
                      "(upgrade/admin/multisig/timelock/oracle/"
                      "pause/RPC tuple).",
                      subject=f"contract:{s['key']}",
                      evidence=f"contract={s['name']} "
                               f"policy_group={group}",
                      remediation="Re-apply the group Web3 "
                                  "baseline.",
                      cwe="CWE-778", attack="T1562.001",
                      contract=s["name"])

    for event in _shadow_events(contracts, normalised_events):
        c.add(Severity.HIGH, "discovery.activity_unknown_contract",
              f"Activity aggregate for unknown contract "
              f"{event['source']}",
              "Successful contract-activity aggregates "
              "reference a contract absent from the corpus: a "
              "shadow deployment or unregistered contract. "
              "Aggregates are provided data, not live chain "
              "collection.",
              subject=f"contract:{event['key']}",
              evidence=f"contract={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the deployment or revoke "
                          "its authority.",
              cwe="CWE-862", attack="T1078",
              contract=event["source"])
    for event in normalised_events:
        if event["privileged"] and event["successful"] and \
                not event["failed"]:
            c.add(Severity.HIGH,
                  "discovery.activity_privileged_aggregate",
                  f"Privileged activity aggregate for "
                  f"{event['source'] or 'unknown contract'}",
                  "Activity aggregates record a successful "
                  "privileged action (upgrade, mint, pause, "
                  "admin change or large withdrawal). "
                  "Aggregates are provided data, not live "
                  "chain collection; no amounts beyond the "
                  "aggregate shape are shown.",
                  subject=f"contract:{event['key']}",
                  evidence=f"contract={event['source']} "
                           f"kind={event['kind']} "
                           f"action={event['action']}",
                  remediation="Verify the action was approved "
                              "through multisig/timelock and "
                              "logged; prefer scoped authority.",
                  cwe="CWE-862", attack="T1548",
                  contract=event["source"])

    return c.findings, _inventory(contracts, normalised_events)


# (indicator families, diff check, severity, title, fix, cwe,
#  attack) -- custody mirrors into key exposure, pause-absent
# into initializer, as one differential check each.
_DIFF_INDICATORS: Tuple[Tuple[Tuple[str, ...], str, Severity,
                              str, str, str, str], ...] = (
    (("upgrade_unprotected",),
     "diff.unprotected_upgrade_appeared",
     Severity.CRITICAL, "Unprotected upgrade appeared",
     "Gate upgrade authority behind multisig plus timelock "
     "again.", "CWE-862", "T1548"),
    (("privileged_unprotected",),
     "diff.unprotected_pause_mint_appeared",
     Severity.CRITICAL,
     "Unprotected pause/mint or privileged function appeared",
     "Access-control pause/mint/burn/sweep again.",
     "CWE-862", "T1548"),
    (("single_eoa",), "diff.admin_became_single_eoa",
     Severity.HIGH, "Admin became single EOA since baseline",
     "Move admin back to a multisig/timelocked governance.",
     "CWE-862", "T1078"),
    (("multisig_weak",),
     "diff.multisig_threshold_lowered_or_weakened",
     Severity.HIGH,
     "Multisig threshold lowered or weakened since baseline",
     "Restore threshold and independent unique signers.",
     "CWE-862", "T1078"),
    (("timelock_weak",), "diff.timelock_removed_or_shortened",
     Severity.HIGH, "Timelock removed or shortened since "
     "baseline",
     "Restore a timelock of at least 48 hours.",
     "CWE-862", "T1548"),
    (("oracle_weak",), "diff.oracle_became_stale_or_spot",
     Severity.HIGH, "Oracle became stale or spot since baseline",
     "Restore a manipulation-resistant feed with staleness "
     "checks.", "CWE-20", "T1190"),
    (("proxy_overlap",), "diff.proxy_admin_overlap_appeared",
     Severity.HIGH, "Proxy admin overlap appeared",
     "Separate proxy admin from logic owner again.",
     "CWE-862", "T1548"),
    (("impl_unverified",),
     "diff.implementation_became_unverified_or_unaudited",
     Severity.HIGH,
     "Implementation became unverified or unaudited since "
     "baseline",
     "Verify and audit the exact deployed implementation.",
     "CWE-1059", "T1195"),
    (("key_exposed", "custody_weak"),
     "diff.key_exposure_or_custody_weak_appeared",
     Severity.CRITICAL,
     "Key exposure or weak custody appeared",
     "Rotate exposed keys; restore HSM/KMS/hardware custody.",
     "CWE-798", "T1552"),
    (("rpc_privileged",), "diff.rpc_privileged_api_appeared",
     Severity.HIGH, "RPC privileged API appeared",
     "Bind RPC locally; disable personal/debug/admin again.",
     "CWE-200", "T1190"),
    (("quorum_weak",), "diff.governance_quorum_weakened",
     Severity.HIGH, "Governance quorum weakened since baseline",
     "Restore a meaningful quorum fraction.",
     "CWE-862", "T1548"),
    (("initializer_weak", "pause_absent"),
     "diff.initializer_or_pause_protection_lost",
     Severity.HIGH,
     "Initializer or pause protection lost since baseline",
     "Guard/disable initializers and restore the emergency "
     "pause.", "CWE-862", "T1548"),
    (("contract_vuln",), "diff.contract_vulnerability_appeared",
     Severity.HIGH, "Contract vulnerability indicator appeared",
     "Fix the pattern and re-audit the deployment.",
     "CWE-841", "T1190"),
    (("signature_weak",), "diff.signature_auth_weak_appeared",
     Severity.HIGH, "Signature auth weak appeared",
     "Restore EIP-712 binding and replay guards.",
     "CWE-347", "T1078"),
    (("defi_economic",), "diff.defi_economic_indicator_appeared",
     Severity.HIGH, "DeFi economic indicator appeared",
     "Restore supply caps and slippage/deadline bounds.",
     "CWE-841", "T1190"),
)


def analyze_web3_differential(baseline: Any, current: Any
                              ) -> Tuple[List[Finding],
                                         Dict[str, Any]]:
    """Snapshot differential between two contract corpora.
    Regressions only: identical snapshots and improvements are
    quiet (twin controls)."""
    base_contracts, base_events = _split_corpus(baseline, ())
    cur_contracts, cur_events = _split_corpus(current, ())
    base_by_key = {s["key"]: s for s in base_contracts}
    c = _Collector()
    for cur in cur_contracts:
        base = base_by_key.get(cur["key"])
        if base is None:
            continue
        subject = f"contract:{cur['key']}"
        if cur["prod"]:
            for families, check, sev, title, fix, cwe, attack \
                    in _DIFF_INDICATORS:
                if any(cur["indicators"][f] for f in families) \
                        and not any(base["indicators"][f]
                                    for f in families):
                    c.add(sev, check,
                          f"{title} in {cur['name']}",
                          "An exposure indicator absent from "
                          "the baseline export appears in the "
                          "current one. Provided data only, "
                          "never VERIFIED; no key material "
                          "is shown.",
                          subject=subject,
                          evidence=f"contract={cur['name']} "
                                   f"indicator="
                                   f"{'+'.join(families)}",
                          remediation=fix, cwe=cwe,
                          attack=attack, contract=cur["name"])
            # Numeric regressions that stay above the discovery
            # floor still count: a threshold or timelock that
            # only moved down is a weaker posture than baseline.
            if base["threshold"] is not None and \
                    cur["threshold"] is not None and \
                    cur["threshold"] < base["threshold"]:
                c.add(Severity.HIGH,
                      "diff.multisig_threshold_lowered_or_"
                      "weakened",
                      f"Multisig threshold lowered or weakened "
                      f"since baseline in {cur['name']}",
                      "The multisig threshold is lower than in "
                      "the baseline snapshot. Provided data "
                      "only, never VERIFIED.",
                      subject=subject,
                      evidence=f"contract={cur['name']} "
                               f"threshold="
                               f"{base['threshold']:g}->"
                               f"{cur['threshold']:g}",
                      remediation="Restore the baseline "
                                  "threshold and signers.",
                      cwe="CWE-862", attack="T1078",
                      contract=cur["name"])
            if base["owner_count"] and cur["owner_count"] and \
                    cur["owner_count"] < base["owner_count"]:
                c.add(Severity.HIGH,
                      "diff.multisig_threshold_lowered_or_"
                      "weakened",
                      f"Multisig threshold lowered or weakened "
                      f"since baseline in {cur['name']}",
                      "The multisig signer set shrank since "
                      "baseline. Provided data only, never "
                      "VERIFIED.",
                      subject=subject,
                      evidence=f"contract={cur['name']} "
                               f"signers={base['owner_count']}->"
                               f"{cur['owner_count']}",
                      remediation="Restore independent signers.",
                      cwe="CWE-862", attack="T1078",
                      contract=cur["name"])
            if base["timelock_delay"] is not None and \
                    cur["timelock_delay"] is not None and \
                    cur["timelock_delay"] < base["timelock_delay"]:
                c.add(Severity.HIGH,
                      "diff.timelock_removed_or_shortened",
                      f"Timelock removed or shortened since "
                      f"baseline in {cur['name']}",
                      "The timelock delay is shorter than in "
                      "the baseline snapshot. Provided data "
                      "only, never VERIFIED.",
                      subject=subject,
                      evidence=f"contract={cur['name']} "
                               f"timelock_seconds="
                               f"{base['timelock_delay']:g}->"
                               f"{cur['timelock_delay']:g}",
                      remediation="Restore the baseline "
                                  "timelock delay.",
                      cwe="CWE-862", attack="T1548",
                      contract=cur["name"])
            if base["quorum_percent"] is not None and \
                    cur["quorum_percent"] is not None and \
                    cur["quorum_percent"] < base["quorum_percent"]:
                c.add(Severity.HIGH,
                      "diff.governance_quorum_weakened",
                      f"Governance quorum weakened since "
                      f"baseline in {cur['name']}",
                      "The governance quorum is lower than in "
                      "the baseline snapshot. Provided data "
                      "only, never VERIFIED.",
                      subject=subject,
                      evidence=f"contract={cur['name']} "
                               f"quorum_percent="
                               f"{base['quorum_percent']:g}->"
                               f"{cur['quorum_percent']:g}",
                      remediation="Restore the baseline quorum.",
                      cwe="CWE-862", attack="T1548",
                      contract=cur["name"])
            # Upgrade authority gained by a single key/anyone
            # is an upgrade regression even when the headline
            # admin type did not move.
            if cur["upgrade_authority_type"] in (
                    _EOA_TYPES | _ANYONE) and \
                    base["upgrade_authority_type"] not in (
                        _EOA_TYPES | _ANYONE):
                c.add(Severity.CRITICAL,
                      "diff.unprotected_upgrade_appeared",
                      f"Unprotected upgrade appeared in "
                      f"{cur['name']}",
                      "Upgrade authority moved to a single key "
                      "or anyone since baseline. Provided data "
                      "only, never VERIFIED.",
                      subject=subject,
                      evidence=f"contract={cur['name']} "
                               f"upgrade_authority_type="
                               f"{cur['upgrade_authority_type']}",
                      remediation="Return upgrade authority to "
                                  "multisig plus timelock.",
                      cwe="CWE-862", attack="T1548",
                      contract=cur["name"])
        base_owned = bool(base["owner"]) and \
            base["owner_status"] not in _TERMINATED
        cur_unowned = (cur["owner_present"] and not cur["owner"]) \
            or cur["owner_status"] in _TERMINATED
        if base_owned and cur_unowned:
            c.add(Severity.MEDIUM,
                  "diff.contract_became_ownerless_or_terminated",
                  f"Contract became ownerless in {cur['name']}",
                  "Contract ownership was lost or its owner "
                  "left between snapshots.",
                  subject=subject,
                  evidence=f"contract={cur['name']} "
                           f"owner_status={cur['owner_status']}",
                  remediation="Assign an active owning team "
                              "and multisig.",
                  cwe="CWE-862", attack="T1098",
                  contract=cur["name"])
        if cur["decommissioned"] and base["enabled"] is False and \
                cur["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_contract_newly_active",
                  f"Decommissioned contract newly active "
                  f"{cur['name']}",
                  "A decommissioned contract resumed activity "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"contract={cur['name']} active=true",
                  remediation="Pause/drain and revoke authority, "
                              "or un-archive with owner.",
                  cwe="CWE-862", attack="T1078",
                  contract=cur["name"])
        if base["review_days"] is not None and \
                cur["review_days"] is not None and \
                base["review_days"] <= REVIEW_STALE_DAYS and \
                cur["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.review_staleness_crossed_threshold",
                  f"Review staleness crossed threshold in "
                  f"{cur['name']}",
                  "Audit/review age crossed one year between "
                  "snapshots.",
                  subject=subject,
                  evidence=f"contract={cur['name']} "
                           f"review_days={int(cur['review_days'])}",
                  remediation="Run the audit/review refresh.",
                  cwe="CWE-778", attack="T1078",
                  contract=cur["name"])

    base_shared = set(_shared_fps(base_contracts, "key_fps"))
    for fp, holders in _shared_fps(cur_contracts,
                                   "key_fps").items():
        if fp in base_shared:
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.HIGH,
              "diff.admin_key_fingerprint_newly_shared",
              "Admin key fingerprint newly shared across "
              "contracts " + ", ".join(names[:4]),
              "An admin-key fingerprint became shared between "
              "snapshots. Fingerprints only; no key value was "
              "read or is shown.",
              subject="contracts:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="contracts=" + ",".join(names[:6]),
              remediation="Use per-contract admin keys; rotate "
                          "the shared key.",
              cwe="CWE-798", attack="T1552",
              contract=names[0] if names else "")

    base_shadow = {e["key"] for e in _shadow_events(
        base_contracts, base_events)}
    for event in _shadow_events(cur_contracts, cur_events):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_activity_source",
              f"New shadow activity source {event['source']}",
              "Activity aggregates for a contract absent from "
              "the corpus appeared since baseline: a shadow "
              "deployment or unregistered contract. "
              "Aggregates are provided data, not live chain "
              "collection.",
              subject=f"contract:{event['key']}",
              evidence=f"contract={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the deployment or revoke "
                          "its authority.",
              cwe="CWE-862", attack="T1078",
              contract=event["source"])

    inventory = _inventory(cur_contracts, cur_events)
    inventory["baseline_contracts"] = len(base_contracts)
    inventory["baseline_events"] = len(base_events)
    return c.findings, inventory


# Lane-name aliases (entrypoint parity with other D4 lanes).
discover_contract_corpus = discover_web3_corpus
analyze_contract_differential = analyze_web3_differential
