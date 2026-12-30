"""Wave 3 Web3: Solidity AST-ish checks + local fork-simulation tier.

Local fixtures only.  Nothing here (or in the implementation) contacts
a chain, node, RPC endpoint or fork service.
"""
from __future__ import annotations

import json
import time

P = "pragma solidity ^0.8.20;\n"


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


def by_kind(findings, kind):
    return [f for f in findings if f.metadata.get("kind") == kind]


def contract(src, source="C.sol"):
    from app.web3 import analyze_contract_source
    return analyze_contract_source(src, source=source)


# ---------------------------------------------------------------- AST --

def test_ast_parser_contract_function_modifier_state_call_graph():
    from app.web3_ast import parse_solidity

    unit = parse_solidity(P + """
contract Vault is Ownable, ReentrancyGuard {
    mapping(address => uint256) public balances;
    address public immutable token;
    uint256 private _total;
    modifier onlyOwner() { require(msg.sender == owner()); _; }
    function withdraw() external nonReentrant {
        uint256 amt = balances[msg.sender];
        balances[msg.sender] = 0;
        _pay(msg.sender, amt);
    }
    function _pay(address to, uint256 amt) internal {
        (bool ok, ) = payable(to).call{value: amt}("");
        require(ok);
    }
}
""")
    assert len(unit.contracts) == 1
    c = unit.contracts[0]
    assert c.name == "Vault"
    assert set(c.bases) == {"Ownable", "ReentrancyGuard"}
    assert [v.name for v in c.state_vars] == ["balances", "token", "_total"]
    assert c.state_vars[1].immutable is True
    assert [m.name for m in c.modifiers] == ["onlyOwner"]
    fns = {f.name: f for f in c.functions}
    assert fns["withdraw"].visibility == "external"
    assert "nonReentrant" in fns["withdraw"].modifiers
    assert "_pay" in fns["withdraw"].internal_calls
    assert "balances" in [name for _off, name in
                           fns["withdraw"].state_writes]
    assert fns["_pay"].external_calls  # .call recorded with provenance


def test_ast_malformed_and_bounded():
    from app.web3_ast import parse_solidity

    for src in ("", "contract {", "contract C { function f( {",
                "}{" * 5000, "contract C {" + "uint256 x;" * 5000 + "}"):
        unit = parse_solidity(src)  # never raises
        assert unit is not None
    start = time.time()
    big = P + "contract C {\n" + "".join(
        "function f%d() external { uint256 x = %d; }\n" % (i, i)
        for i in range(3000)) + "}\n"
    findings = contract(big)
    assert time.time() - start < 10
    assert isinstance(findings, list)


# --------------------------------------------------------- reentrancy --

def test_reentrancy_custom_lock_modifier_is_trap_no_fp():
    src = P + """
contract Vault {
    mapping(address => uint256) public balances;
    bool private _entered;
    modifier lock() {
        require(!_entered, "reentrant");
        _entered = true;
        _;
        _entered = false;
    }
    function withdraw() external lock {
        uint256 amt = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
"""
    assert "web3-reentrancy" not in kinds(contract(src))


def test_reentrancy_inline_lock_and_cei_traps():
    inline = P + """
contract Vault {
    mapping(address => uint256) public balances;
    bool private _locked;
    function withdraw() external {
        require(!_locked);
        _locked = true;
        uint256 amt = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] = 0;
        _locked = false;
    }
}
"""
    assert "web3-reentrancy" not in kinds(contract(inline))
    cei = P + """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external {
        uint256 amt = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
    }
}
"""
    assert contract(cei) == []


def test_reentrancy_cross_function_via_internal_call():
    # External call inside internal helper, state write after it returns.
    src = P + """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external {
        uint256 amt = balances[msg.sender];
        _pay(msg.sender, amt);
        balances[msg.sender] = 0;
    }
    function _pay(address to, uint256 amt) internal {
        (bool ok, ) = payable(to).call{value: amt}("");
        require(ok);
    }
}
"""
    got = by_kind(contract(src), "web3-reentrancy")
    assert got and got[0].metadata.get("function") == "withdraw"
    # Internal CEI violation reachable from a public entry point.
    src2 = P + """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external { _withdraw(); }
    function _withdraw() internal {
        uint256 amt = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
"""
    assert "web3-reentrancy" in kinds(contract(src2))


def test_reentrancy_local_shadow_write_is_not_state_write():
    src = P + """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external {
        uint256 amt = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        uint256 total = amt;
        total = 0;
    }
}
"""
    assert "web3-reentrancy" not in kinds(contract(src))


# ----------------------------------------------------- unchecked calls --

def test_unchecked_call_return_use_analysis():
    planted = P + """
contract C {
    event Paid(bool ok);
    function a(address to) external {
        (bool ok, ) = payable(to).call{value: 1}("");
        emit Paid(ok);
    }
    function b(address to) external {
        bool sent = payable(to).send(1);
    }
    function c(address to) external {
        (bool ok, ) = payable(to).call{value: 1}("");
        bool other = true;
        require(other);
    }
}
"""
    got = by_kind(contract(planted), "web3-unchecked-call-return")
    assert {f.metadata.get("function") for f in got} == {"a", "b", "c"}

    traps = P + """
contract C {
    function a(address to) external {
        (bool ok, ) = payable(to).call{value: 1}("");
        if (!ok) { revert("failed"); }
    }
    function b(address to) external returns (bool) {
        bool sent = payable(to).send(1);
        return sent;
    }
    function c(address to) external {
        require(payable(to).send(1), "failed");
    }
    function d(address to) external {
        payable(to).transfer(1);
    }
}
"""
    assert "web3-unchecked-call-return" not in kinds(contract(traps))


# --------------------------------------------------------- delegatecall --

def test_delegatecall_target_provenance():
    planted = P + """
contract Proxy {
    address public impl;
    function setImpl(address next) external { impl = next; }
    function exec(address target, bytes calldata data) external {
        address t = target;
        t.delegatecall(data);
    }
    function run(bytes calldata data) external {
        impl.delegatecall(data);
    }
}
"""
    got = contract(planted)
    assert "web3-delegatecall-user-input" in kinds(got)
    assert "web3-delegatecall-settable-target" in kinds(got)

    traps = P + """
contract Proxy {
    address public immutable impl;
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    constructor(address impl_) { impl = impl_; owner = msg.sender; }
    function setImpl(address next) external onlyOwner { }
    function run(bytes calldata data) external {
        impl.delegatecall(data);
    }
}
"""
    got = kinds(contract(traps))
    assert "web3-delegatecall-user-input" not in got
    assert "web3-delegatecall-settable-target" not in got


# ------------------------------------------------------- access control --

def test_access_control_coverage_inferred_privileged_state():
    src = P + """
contract C {
    address public owner;
    address public treasury;
    uint256 public feeBps;
    mapping(address => uint256) public balances;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function setFee(uint256 f) external onlyOwner { feeBps = f; }
    function tune(uint256 f) external { feeBps = f; }
    function configure(address t) external { treasury = t; }
    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
    function claim() external {
        uint256 amt = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
    }
}
"""
    got = by_kind(contract(src), "web3-access-control-gap")
    fns = {f.metadata.get("function") for f in got}
    assert {"tune", "configure"} <= fns
    assert not ({"deposit", "claim", "setFee"} & fns)


def test_access_control_custom_modifier_inline_and_helper_traps():
    src = P + """
contract C {
    address public owner;
    uint256 public feeBps;
    modifier onlyGovernance() {
        require(msg.sender == owner, "no");
        _;
    }
    function _checkOwner() internal view {
        require(msg.sender == owner, "no");
    }
    function setFee(uint256 f) external onlyGovernance { feeBps = f; }
    function setFee2(uint256 f) external {
        require(msg.sender == owner);
        feeBps = f;
    }
    function setFee3(uint256 f) external {
        _checkOwner();
        feeBps = f;
    }
    function setFee4(uint256 f) external {
        if (msg.sender != owner) revert("no");
        feeBps = f;
    }
}
"""
    assert "web3-access-control-gap" not in kinds(contract(src))


# ------------------------------------------------- initializer / upgrade --

def test_initializer_guards_and_disable_initializers():
    missing_disable = P + """
contract Vault is Initializable, UUPSUpgradeable {
    address public owner;
    function initialize(address o) external initializer { owner = o; }
    function _authorizeUpgrade(address) internal override onlyOwner { }
}
"""
    assert "web3-initializer-not-disabled" in kinds(
        contract(missing_disable))

    trap = P + """
contract Vault is Initializable, UUPSUpgradeable {
    address public owner;
    constructor() { _disableInitializers(); }
    function initialize(address o) external initializer { owner = o; }
    function _authorizeUpgrade(address) internal override onlyOwner { }
}
"""
    got = kinds(contract(trap))
    assert "web3-initializer-not-disabled" not in got
    assert "web3-unprotected-initialize" not in got
    assert "web3-uups-authorize-unguarded" not in got

    version_trap = P + """
contract Vault {
    address public owner;
    bool private _initialized;
    function initialize(address o) external {
        require(!_initialized);
        _initialized = true;
        owner = o;
    }
}
"""
    assert "web3-unprotected-initialize" not in kinds(
        contract(version_trap))


def test_uups_authorize_upgrade_unguarded():
    src = P + """
contract Vault is UUPSUpgradeable {
    constructor() { _disableInitializers(); }
    function initialize() external initializer { }
    function _authorizeUpgrade(address) internal override { }
}
"""
    assert "web3-uups-authorize-unguarded" in kinds(contract(src))


def test_transparent_proxy_admin_separation():
    planted = P + """
contract MyProxy is TransparentUpgradeableProxy {
    address public admin;
    address public owner;
    uint256 public total;
    function upgradeTo(address impl) external {
        require(msg.sender == admin);
        owner = impl;
    }
    function deposit() external payable { total += msg.value; }
    fallback() external payable {
        // logic reachable by admin too: no separation check
        total += 1;
    }
}
"""
    assert "web3-proxy-admin-separation" in kinds(contract(planted))

    trap = P + """
contract MyProxy is TransparentUpgradeableProxy {
    address public admin;
    function upgradeTo(address impl) external {
        require(msg.sender == admin);
    }
    fallback() external payable {
        require(msg.sender != admin, "admin cannot call logic");
    }
}
"""
    assert "web3-proxy-admin-separation" not in kinds(contract(trap))


def test_storage_layout_collision_between_versions():
    from app.web3 import analyze_web3

    v1 = P + """contract VaultV1 {
        address public owner;
        uint256 public total;
        mapping(address => uint256) public balances;
    }"""
    v2_bad = P + """contract VaultV2 {
        uint256 public total;
        address public owner;
        mapping(address => uint256) public balances;
    }"""
    result = analyze_web3({"contracts": {"VaultV1.sol": v1,
                                         "VaultV2.sol": v2_bad}})
    assert "web3-storage-layout-collision" in kinds(result.findings)

    v2_ok = P + """contract VaultV2 {
        address public owner;
        uint256 public total;
        mapping(address => uint256) public balances;
        uint256 public feeBps;
    }"""
    ok = analyze_web3({"contracts": {"VaultV1.sol": v1,
                                     "VaultV2.sol": v2_ok}})
    assert "web3-storage-layout-collision" not in kinds(ok.findings)


def test_storage_layout_gap_and_type_change():
    from app.web3 import analyze_storage_layout

    v1 = P + """contract VaultV1 {
        uint256 public total;
        uint256[50] private __gap;
    }"""
    gap_ok = P + """contract VaultV2 {
        uint256 public total;
        uint256 public feeBps;
        uint256[49] private __gap;
    }"""
    assert analyze_storage_layout(v1, gap_ok) == []
    gap_bad = P + """contract VaultV2 {
        uint256 public total;
        uint256 public feeBps;
        uint256[50] private __gap;
    }"""
    assert "web3-storage-layout-collision" in kinds(
        analyze_storage_layout(v1, gap_bad))
    type_bad = P + """contract VaultV2 {
        address public total;
        uint256[50] private __gap;
    }"""
    assert "web3-storage-layout-collision" in kinds(
        analyze_storage_layout(v1, type_bad))
    # Structured layout fixtures.
    structured = analyze_storage_layout(
        [{"name": "owner", "type": "address"},
         {"name": "total", "type": "uint256"}],
        [{"name": "total", "type": "uint256"},
         {"name": "owner", "type": "address"}])
    assert "web3-storage-layout-collision" in kinds(structured)


# --------------------------------------------------------------- oracle --

def test_oracle_spot_price_and_stale_answer():
    planted = P + """
contract Lending {
    address public pair;
    address public feed;
    function collateralValue() external view returns (uint256) {
        (uint112 r0, uint112 r1, ) = IPair(pair).getReserves();
        return uint256(r1) * 1e18 / uint256(r0);
    }
    function price() external view returns (int256) {
        (, int256 answer, , , ) = IFeed(feed).latestRoundData();
        require(answer > 0);
        return answer;
    }
    function oldPrice() external view returns (int256) {
        return IFeed(feed).latestAnswer();
    }
}
"""
    got = kinds(contract(planted))
    assert "web3-oracle-spot-price" in got
    assert "web3-oracle-stale-answer" in got

    traps = P + """
contract Lending {
    address public feed;
    function price() external view returns (int256) {
        (uint80 roundId, int256 answer, , uint256 updatedAt,
         uint80 answeredInRound) = IFeed(feed).latestRoundData();
        require(answer > 0, "bad");
        require(answeredInRound >= roundId, "stale round");
        require(block.timestamp - updatedAt <= 3600, "stale");
        return answer;
    }
    function twap() external view returns (uint256) {
        return IOracle(feed).consult(3600);
    }
}
"""
    got = kinds(contract(traps))
    assert "web3-oracle-spot-price" not in got
    assert "web3-oracle-stale-answer" not in got


# ------------------------------------------------------------ flash loan --

def test_flashloan_single_block_dependence():
    planted = P + """
contract Gov {
    address public token;
    mapping(address => bool) public voted;
    function castVote(uint256 proposalId) external {
        uint256 weight = IERC20(token).balanceOf(msg.sender);
        voted[msg.sender] = weight > 0;
    }
    function borrow(uint256 amt) external {
        uint256 collateral = IERC20(token).balanceOf(address(this));
        require(collateral >= amt);
    }
}
"""
    assert "web3-flashloan-single-block" in kinds(contract(planted))

    traps = P + """
contract Gov {
    address public token;
    mapping(address => uint256) public lockedUntil;
    mapping(address => bool) public voted;
    function castVote(uint256 proposalId) external {
        uint256 weight = IVotes(token).getPastVotes(
            msg.sender, block.number - 1);
        voted[msg.sender] = weight > 0;
    }
    function claimReward() external {
        require(block.timestamp >= lockedUntil[msg.sender]);
        uint256 bal = IERC20(token).balanceOf(msg.sender);
        require(bal > 0);
    }
}
"""
    assert "web3-flashloan-single-block" not in kinds(contract(traps))


# ------------------------------------------------------ slippage/deadline --

def test_slippage_and_deadline_absence():
    planted = P + """
contract Trader {
    address public router;
    function swap(uint256 amountIn, address[] calldata path) external {
        IRouter(router).swapExactTokensForTokens(
            amountIn, 0, path, msg.sender, block.timestamp);
    }
}
"""
    got = kinds(contract(planted))
    assert "web3-slippage-unprotected" in got
    assert "web3-deadline-unprotected" in got

    trap = P + """
contract Trader {
    address public router;
    function swap(uint256 amountIn, uint256 amountOutMin,
                  address[] calldata path, uint256 deadline) external {
        require(deadline >= block.timestamp, "expired");
        IRouter(router).swapExactTokensForTokens(
            amountIn, amountOutMin, path, msg.sender, deadline);
    }
}
"""
    got = kinds(contract(trap))
    assert "web3-slippage-unprotected" not in got
    assert "web3-deadline-unprotected" not in got


# ---------------------------------------------------------------- ERC20 --

def test_erc20_quirks():
    planted = P + """
contract Vault {
    address public token;
    mapping(address => uint256) public balances;
    function pay(address to, uint256 amt) external {
        IERC20(token).transfer(to, amt);
    }
    function deposit(uint256 amt) external {
        require(IERC20(token).transferFrom(msg.sender, address(this), amt));
        balances[msg.sender] += amt;
    }
}
contract Token {
    mapping(address => uint256) public balances;
    mapping(address => mapping(address => uint256)) public allowance;
    function transferFrom(address from, address to, uint256 amt)
        external returns (bool) {
        balances[from] -= amt;
        balances[to] += amt;
        return true;
    }
    function approve(address spender, uint256 amt) external returns (bool) {
        allowance[msg.sender][spender] = amt;
        return true;
    }
}
"""
    got = kinds(contract(planted))
    assert "web3-erc20-unchecked-return" in got
    assert "web3-erc20-fee-on-transfer" in got
    assert "web3-erc20-transferfrom-no-allowance" in got
    assert "web3-erc20-approve-race" in got

    traps = P + """
contract Vault {
    using SafeERC20 for IERC20;
    address public token;
    mapping(address => uint256) public balances;
    function pay(address to, uint256 amt) external {
        IERC20(token).safeTransfer(to, amt);
    }
    function deposit(uint256 amt) external {
        uint256 beforeBal = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), amt);
        uint256 received = IERC20(token).balanceOf(address(this)) - beforeBal;
        balances[msg.sender] += received;
    }
}
contract Token {
    mapping(address => uint256) public balances;
    mapping(address => mapping(address => uint256)) public allowance;
    function transferFrom(address from, address to, uint256 amt)
        external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amt, "allowance");
        if (allowed != type(uint256).max) {
            allowance[from][msg.sender] = allowed - amt;
        }
        balances[from] -= amt;
        balances[to] += amt;
        return true;
    }
    function approve(address spender, uint256 amt) external returns (bool) {
        require(amt == 0 || allowance[msg.sender][spender] == 0);
        allowance[msg.sender][spender] = amt;
        return true;
    }
}
"""
    got = kinds(contract(traps))
    for kind in ("web3-erc20-unchecked-return", "web3-erc20-fee-on-transfer",
                 "web3-erc20-transferfrom-no-allowance",
                 "web3-erc20-approve-race"):
        assert kind not in got, kind


# --------------------------------------------------------------- EIP-712 --

def test_eip712_replay_domain_nonce_malleability():
    planted = P + """
contract Claim {
    address public signer;
    mapping(address => bool) public claimed;
    bytes32 public constant DOMAIN_SEPARATOR =
        keccak256("ClaimDomain");
    function claim(bytes32 digest, uint8 v, bytes32 r, bytes32 s)
        external {
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer);
        claimed[msg.sender] = true;
    }
}
"""
    got = kinds(contract(planted))
    assert "web3-eip712-domain-separator" in got
    assert "web3-signature-replay" in got
    assert "web3-signature-malleability" in got

    trap = P + """
contract Claim {
    address public signer;
    mapping(address => uint256) public nonces;
    mapping(address => bool) public claimed;
    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(
            keccak256("EIP712Domain(string name,uint256 chainId,address verifyingContract)"),
            keccak256(bytes("Claim")), block.chainid, address(this)));
    }
    function claim(uint256 amount, uint256 deadline, bytes calldata sig)
        external {
        require(block.timestamp <= deadline, "expired");
        bytes32 structHash = keccak256(abi.encode(
            keccak256("Claim(address account,uint256 amount,uint256 nonce,uint256 deadline)"),
            msg.sender, amount, nonces[msg.sender], deadline));
        bytes32 digest = keccak256(abi.encodePacked(
            "\\x19\\x01", domainSeparator(), structHash));
        address recovered = ECDSA.recover(digest, sig);
        require(recovered != address(0) && recovered == signer);
        nonces[msg.sender] += 1;
        claimed[msg.sender] = true;
    }
}
"""
    got = kinds(contract(trap))
    for kind in ("web3-eip712-domain-separator", "web3-signature-replay",
                 "web3-signature-malleability"):
        assert kind not in got, kind


# ------------------------------------------------- governance / multisig --

def test_governance_timelock_and_quorum():
    from app.web3 import analyze_web3

    planted = P + """
contract Governor {
    uint256 public quorumBps = 0;
    uint256 public timelockDelay = 0;
    function execute(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
"""
    got = kinds(contract(planted))
    assert "web3-governance-no-timelock" in got
    assert "web3-governance-quorum" in got

    structured = analyze_web3({"governance": {
        "timelock_delay_seconds": 0, "quorum_percent": 0,
        "voting_period_blocks": 100}})
    got = kinds(structured.findings)
    assert "web3-governance-no-timelock" in got
    assert "web3-governance-quorum" in got

    trap = P + """
contract Governor is GovernorTimelockControl {
    uint256 public quorumBps = 400;
    uint256 public timelockDelay = 2 days;
    address public timelock;
    modifier onlyTimelock() {
        require(msg.sender == timelock);
        _;
    }
    function execute(address target, bytes calldata data)
        external onlyTimelock {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
"""
    got = kinds(contract(trap))
    assert "web3-governance-no-timelock" not in got
    assert "web3-governance-quorum" not in got
    ok = analyze_web3({"governance": {
        "timelock_delay_seconds": 172800, "quorum_percent": 4}})
    assert not ({"web3-governance-no-timelock",
                 "web3-governance-quorum"} & kinds(ok.findings))


def test_multisig_threshold_and_owner_overlap():
    from app.web3 import analyze_web3

    planted = analyze_web3({"multisig": {
        "owners": ["0xAAA", "0xaaa", "0xBBB"], "threshold": 1}})
    got = kinds(planted.findings)
    assert "web3-multisig-threshold" in got
    assert "web3-multisig-owner-overlap" in got

    unreachable = analyze_web3({"multisig": {
        "owners": ["0xA", "0xB"], "threshold": 3}})
    assert "web3-multisig-threshold" in kinds(unreachable.findings)

    src = P + """
contract Wallet {
    address[] public owners;
    uint256 public threshold = 1;
    mapping(address => bool) public isOwner;
    constructor(address[] memory owners_) {
        owners = owners_;
        isOwner[owners_[0]] = true;
    }
    function execTransaction(address to, uint256 confirmations)
        external {
        require(confirmations >= 1);
        (bool ok, ) = payable(to).call{value: 1}("");
        require(ok);
    }
}
"""
    assert "web3-multisig-threshold" in kinds(contract(src))

    trap = analyze_web3({"multisig": {
        "owners": ["0xA", "0xB", "0xC"], "threshold": 2}})
    assert trap.findings == []


# ------------------------------------------------------------ simulation --

REENTRANT_MODEL = {
    "contract": {
        "name": "Vault", "balance": 1000,
        "balances": {"attacker": 100, "victim": 900},
        "owner": "owner",
        "functions": {
            "withdraw": {"effects_before_call": False,
                         "non_reentrant": False},
        },
    },
    "attacker": "attacker",
    "scenario": "reentrancy",
}

SAFE_MODEL = {
    "contract": {
        "name": "Vault", "balance": 1000,
        "balances": {"attacker": 100, "victim": 900},
        "owner": "owner",
        "functions": {
            "withdraw": {"effects_before_call": True,
                         "non_reentrant": False},
        },
    },
    "attacker": "attacker",
    "scenario": "reentrancy",
}


def test_sim_reentrancy_confirms_with_trace_simulated_tier():
    from app.web3 import analyze_web3
    from app.web3_sim import simulate_contract_model

    result = simulate_contract_model(REENTRANT_MODEL)
    assert result.confirmed is True
    assert result.verdict == "confirmed"
    assert result.trace  # step trace evidence
    assert result.attacker_gain > 100  # more than entitled credit
    assert result.findings
    f = result.findings[0]
    assert f.tier == "simulated"
    assert f.confidence != "VERIFIED"
    assert f.metadata.get("tier") == "simulated"
    assert f.metadata.get("trace")

    wired = analyze_web3({"simulation": REENTRANT_MODEL})
    sim = [x for x in wired.findings if x.tier == "simulated"]
    assert sim and sim[0].metadata.get("kind") == \
        "web3-sim-reentrancy-confirmed"
    assert all(x.confidence != "VERIFIED" for x in wired.findings)


def test_sim_safe_contract_no_finding_refutes():
    from app.web3 import analyze_web3
    from app.web3_sim import simulate_contract_model

    for model in (SAFE_MODEL,
                  {**REENTRANT_MODEL, "contract": {
                      **REENTRANT_MODEL["contract"],
                      "functions": {"withdraw": {
                          "effects_before_call": False,
                          "non_reentrant": True}}}}):
        result = simulate_contract_model(model)
        assert result.confirmed is False
        assert result.findings == []
        assert result.attacker_gain <= 100
    wired = analyze_web3({"simulation": SAFE_MODEL})
    assert [x for x in wired.findings if x.tier == "simulated"] == []


def test_sim_access_control_confirm_and_refute():
    from app.web3_sim import simulate_contract_model

    def model(guarded):
        return {
            "contract": {
                "name": "Vault", "balance": 500,
                "balances": {"attacker": 0, "victim": 500},
                "owner": "owner",
                "functions": {"setOwner": {
                    "guarded": guarded, "effect": "set_owner"}},
            },
            "attacker": "attacker",
            "scenario": "access_control",
            "function": "setOwner",
        }

    bad = simulate_contract_model(model(False))
    assert bad.confirmed is True
    assert bad.findings[0].tier == "simulated"
    assert bad.findings[0].metadata.get("kind") == \
        "web3-sim-access-control-confirmed"
    assert bad.final_state.get("owner") == "attacker"
    good = simulate_contract_model(model(True))
    assert good.confirmed is False
    assert good.findings == []
    assert good.final_state.get("owner") == "owner"


def test_sim_from_provided_source_fixture_only():
    from app.web3 import analyze_web3

    bad_src = P + """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external {
        uint256 amt = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
"""
    # Plain source analysis stays observed/POSSIBLE (no sim tier).
    plain = analyze_web3({"contracts": {"Vault.sol": bad_src}})
    assert plain.findings
    assert all(f.tier == "observed" for f in plain.findings)
    assert all(f.confidence == "POSSIBLE" for f in plain.findings)
    # Explicit simulation fixture over the same source confirms in-model.
    wired = analyze_web3({"simulation": {
        "source": bad_src, "attacker": "attacker",
        "contract_balance": 1000,
        "balances": {"attacker": 100, "victim": 900},
        "scenario": "reentrancy"}})
    sim = [f for f in wired.findings if f.tier == "simulated"]
    assert sim and sim[0].confidence != "VERIFIED"

    safe_src = bad_src.replace(
        "uint256 amt = balances[msg.sender];\n"
        "        (bool ok, ) = msg.sender.call{value: amt}(\"\");\n"
        "        require(ok);\n"
        "        balances[msg.sender] = 0;",
        "uint256 amt = balances[msg.sender];\n"
        "        balances[msg.sender] = 0;\n"
        "        (bool ok, ) = msg.sender.call{value: amt}(\"\");\n"
        "        require(ok);")
    wired_safe = analyze_web3({"simulation": {
        "source": safe_src, "attacker": "attacker",
        "contract_balance": 1000,
        "balances": {"attacker": 100, "victim": 900},
        "scenario": "reentrancy"}})
    assert [f for f in wired_safe.findings
            if f.tier == "simulated"] == []


def test_sim_malformed_network_refused_and_deterministic():
    from app.web3_sim import simulate_contract_model

    for bad in (None, 42, "nope", {}, {"contract": {"balance": "lots"}},
                {"contract": {"balance": -5, "balances": {"a": -1}},
                 "attacker": "a", "scenario": "reentrancy"}):
        result = simulate_contract_model(bad)  # never raises
        assert result.confirmed is False
        assert result.findings == []

    forked = simulate_contract_model({
        **REENTRANT_MODEL,
        "fork_url": "https://rpc.example.invalid",
        "block_number": 123})
    assert forked.confirmed is False
    assert forked.findings == []
    assert any("network" in e.lower() or "fork" in e.lower()
               for e in forked.errors)

    a = simulate_contract_model(REENTRANT_MODEL)
    b = simulate_contract_model(json.loads(json.dumps(REENTRANT_MODEL)))
    assert a.trace == b.trace
    assert a.final_state == b.final_state
    # Bounded: absurd balances/depth cannot run away.
    huge = simulate_contract_model({
        "contract": {"balance": 10 ** 30,
                     "balances": {"attacker": 1, "victim": 10 ** 30},
                     "functions": {"withdraw": {
                         "effects_before_call": False}}},
        "attacker": "attacker", "scenario": "reentrancy",
        "max_depth": 10 ** 9})
    assert len(huge.trace) <= 200


# --------------------------------------------------------- catalog/clean --

def test_check_catalog_exposed_lane_web3():
    from app.web3 import CHECK_DEFS, CHECK_IDS

    assert CHECK_IDS
    assert len(CHECK_IDS) == len(set(CHECK_IDS))
    def_ids = [d["id"] for d in CHECK_DEFS]
    assert set(def_ids) == set(CHECK_IDS)
    assert all(d["lane"] == "web3" for d in CHECK_DEFS)
    assert all(d.get("title") and d.get("severity") for d in CHECK_DEFS)
    for expected in (
            "web3-reentrancy", "web3-oracle-spot-price",
            "web3-oracle-stale-answer", "web3-flashloan-single-block",
            "web3-slippage-unprotected", "web3-deadline-unprotected",
            "web3-erc20-unchecked-return", "web3-eip712-domain-separator",
            "web3-signature-replay", "web3-governance-no-timelock",
            "web3-multisig-threshold", "web3-storage-layout-collision",
            "web3-sim-reentrancy-confirmed",
            "web3-sim-access-control-confirmed"):
        assert expected in CHECK_IDS


def test_emitted_kinds_are_catalogued_and_static_ceiling():
    from app.web3 import CHECK_IDS, analyze_web3

    result = analyze_web3({
        "contracts": {"Vault.sol": P + """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external {
        uint256 amt = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amt}("");
        balances[msg.sender] = 0;
    }
    function mint(address to, uint256 amt) external {
        balances[to] += amt;
    }
}
"""},
        "multisig": {"owners": ["0xA", "0xB"], "threshold": 1},
        "simulation": REENTRANT_MODEL,
    })
    assert result.findings
    for f in result.findings:
        assert f.metadata.get("kind") in CHECK_IDS
        assert f.metadata.get("check_id") == f.metadata.get("kind")
        assert f.confidence != "VERIFIED"
        if f.tier == "observed":
            assert f.confidence == "POSSIBLE"
    assert result.summary["checks_total"] == len(CHECK_IDS)
    assert set(result.summary["checks_catalog"]) == set(CHECK_IDS)


CLEAN = P + """
contract Vault is Initializable {
    using SafeERC20 for IERC20;
    mapping(address => uint256) public balances;
    mapping(address => uint256) public nonces;
    address public owner;
    address public token;
    address public feed;
    address public router;
    bool private _locked;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    modifier nonReentrant() {
        require(!_locked);
        _locked = true;
        _;
        _locked = false;
    }
    constructor() { _disableInitializers(); }
    function initialize(address o) external initializer { owner = o; }
    function deposit(uint256 amt) external {
        uint256 beforeBal = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), amt);
        balances[msg.sender] +=
            IERC20(token).balanceOf(address(this)) - beforeBal;
    }
    function withdraw() external nonReentrant {
        uint256 amt = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
    }
    function price() external view returns (int256) {
        (uint80 roundId, int256 answer, , uint256 updatedAt,
         uint80 answeredInRound) = IFeed(feed).latestRoundData();
        require(answer > 0);
        require(answeredInRound >= roundId);
        require(block.timestamp - updatedAt <= 3600);
        return answer;
    }
    function swap(uint256 amountIn, uint256 amountOutMin,
                  address[] calldata path, uint256 deadline) external {
        require(deadline >= block.timestamp);
        IRouter(router).swapExactTokensForTokens(
            amountIn, amountOutMin, path, msg.sender, deadline);
    }
    function setFee(uint256 f) external onlyOwner {
        balances[owner] = f;
    }
}
"""


def test_comprehensive_clean_contract_fp0():
    assert contract(CLEAN) == []


def test_fake_guards_defined_empty_do_not_count():
    src = P + """
contract Vault {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 public feeBps;
    modifier onlyOwner() { _; }
    modifier nonReentrant() { _; }
    function setFee(uint256 f) external onlyOwner { feeBps = f; }
    function withdraw() external nonReentrant {
        uint256 amt = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
"""
    got = kinds(contract(src))
    assert "web3-access-control-gap" in got
    assert "web3-reentrancy" in got


def test_oz_style_guards_and_permit_traps():
    src = P + """
contract Vault is ERC20Permit {
    mapping(address => uint256) public nonces;
    address public signer;
    bool private _entered;
    modifier nonReentrant() {
        _nonReentrantBefore();
        _;
        _nonReentrantAfter();
    }
    function _nonReentrantBefore() internal {
        require(!_entered);
        _entered = true;
    }
    function _nonReentrantAfter() internal { _entered = false; }
    mapping(address => uint256) public balances;
    function withdraw() external nonReentrant {
        uint256 amt = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] = 0;
    }
    function claim(bytes32 digest, bytes calldata sig) external {
        bytes32 typed = _hashTypedDataV4(digest);
        address recovered = ECDSA.recover(typed, sig);
        require(recovered == signer);
        nonces[msg.sender] += 1;
    }
}
"""
    got = kinds(contract(src))
    assert "web3-reentrancy" not in got
    assert "web3-eip712-domain-separator" not in got
    assert "web3-signature-replay" not in got
    assert "web3-signature-malleability" not in got


def test_oracle_freshness_alternate_form_and_v3_swap():
    src = P + """
contract C {
    address public feed;
    address public router;
    function price() external view returns (int256) {
        (, int256 answer, , uint256 updatedAt, ) =
            IFeed(feed).latestRoundData();
        if (updatedAt < block.timestamp - 3600) revert("stale");
        require(answer > 0);
        return answer;
    }
    function swapV3(uint256 amountIn) external {
        ISwapRouter(router).exactInputSingle(ExactInputSingleParams({
            tokenIn: address(1), tokenOut: address(2), fee: 3000,
            recipient: msg.sender, deadline: block.timestamp,
            amountIn: amountIn, amountOutMinimum: 0,
            sqrtPriceLimitX96: 0
        }));
    }
}
"""
    got = kinds(contract(src))
    assert "web3-oracle-stale-answer" not in got
    assert "web3-slippage-unprotected" in got
    assert "web3-deadline-unprotected" in got


def test_sim_ops_dsl_and_privileged_effects():
    from app.web3_sim import simulate_contract_model

    ops_model = {
        "contract": {"balance": 300, "owner": "owner",
                     "balances": {"attacker": 100, "victim": 200},
                     "functions": {"withdraw": {"ops": [
                         "read_amount", "external_call_value",
                         "set_balance_zero"]}}},
        "attacker": "attacker", "scenario": "reentrancy"}
    assert simulate_contract_model(ops_model).confirmed is True
    mint = {
        "contract": {"balance": 0, "owner": "owner", "balances": {},
                     "functions": {"mint": {"guarded": False,
                                            "effect": "mint",
                                            "amount": 500}}},
        "attacker": "attacker", "scenario": "access_control",
        "function": "mint"}
    result = simulate_contract_model(mint)
    assert result.confirmed is True
    assert result.final_state["total_supply"] >= 500
