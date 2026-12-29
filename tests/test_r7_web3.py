"""Round 7 Blockchain/Web3 lane tests (provided data only, offline)."""
from __future__ import annotations

import json

from app.models import ReconReport, RipReport, RipperSettings


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


# Synthetic secret material assembled by concatenation (test data only).
_KEY = "ab" * 32
_KEY2 = "cd" * 32
_HARDHAT_KEY = ("ac0974bec39a17e36ba4a6b4d238ff"
                "944bacb478cbed5efcae784d7bf4f2ff80")
_MNEMONIC = " ".join(["legal", "winner", "thank", "year", "wave",
                      "sausage", "worth", "useful", "legal", "winner",
                      "thank", "yellow"])
_TEST_MNEMONIC = " ".join(["test"] * 11 + ["junk"])

BAD_CONTRACT = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 public total;
    address[] public players;

    function withdraw() external {
        uint256 amt = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok, "send failed");
        balances[msg.sender] = 0;
    }

    function payout(address to, uint256 amt) external {
        payable(to).call{value: amt}("");
    }

    function authCheck() external view returns (bool) {
        return tx.origin == owner;
    }

    function exec(address target, bytes calldata data) external {
        target.delegatecall(data);
    }

    function kill() external {
        selfdestruct(payable(msg.sender));
    }

    function mint(address to, uint256 amt) external {
        balances[to] += amt;
        total += amt;
    }

    function setFee(uint256 fee) external {
        total = fee;
    }

    function pause() external {
        total = 0;
    }

    function withdrawAll() external {
        payable(msg.sender).transfer(address(this).balance);
    }

    function initialize(address newOwner) external {
        owner = newOwner;
    }

    function upgradeTo(address impl) external {
        owner = impl;
    }

    function pickWinner() external view returns (address) {
        uint256 r = uint256(keccak256(abi.encodePacked(
            block.timestamp, blockhash(block.number - 1), msg.sender)));
        return players[r % players.length];
    }

    function timed() external view returns (bool) {
        return block.timestamp % 2 == 0;
    }
}
"""

HARD_CONTRACT = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 public total;
    uint256 public deadline;
    bool private _locked;
    bool private _initialized;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }
    modifier nonReentrant() {
        require(!_locked, "reentrant");
        _locked = true;
        _;
        _locked = false;
    }
    modifier initializer() {
        require(!_initialized, "already initialized");
        _initialized = true;
        _;
    }

    function initialize(address newOwner) external initializer {
        owner = newOwner;
    }

    function upgradeTo(address impl) external onlyOwner {
        total = uint256(uint160(impl));
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        require(block.timestamp <= deadline, "closed");
        uint256 amt = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok, "send failed");
    }

    function mint(address to, uint256 amt) external onlyOwner {
        balances[to] += amt;
        total += amt;
    }

    function setFee(uint256 fee) external onlyOwner {
        total = fee;
    }

    function pause() external onlyOwner {
        total = 0;
    }

    function setApprovalForAll(address op, bool ok) external {
        balances[op] = ok ? 1 : 0;
    }

    // tx.origin == owner would be bad; selfdestruct too (comment only)
    function label() external pure returns (string memory) {
        return "selfdestruct delegatecall tx.origin";
    }
}
"""

OLD_CONTRACT = """\
pragma solidity ^0.7.6;
contract Token {
    mapping(address => uint256) public balances;
    uint256 public total;
    function add(uint256 amt) external {
        balances[msg.sender] += amt;
        total = total + amt;
    }
}
"""

UNCHECKED_CONTRACT = """\
pragma solidity ^0.8.20;
contract Counter {
    uint256 public total;
    function bump(uint256 amt) external {
        unchecked { total += amt; }
    }
    function loop() external {
        unchecked { for (uint256 i = 0; i < 10; i++) { total += 1; } }
    }
}
"""


def test_contract_bad_patterns():
    from app.web3 import analyze_contract_source

    findings = analyze_contract_source(BAD_CONTRACT, source="Vault.sol")
    got = kinds(findings)
    assert {
        "web3-reentrancy", "web3-tx-origin-auth",
        "web3-unchecked-call-return", "web3-delegatecall-user-input",
        "web3-selfdestruct", "web3-access-control-gap",
        "web3-unprotected-initialize", "web3-unprotected-upgrade",
        "web3-weak-randomness", "web3-timestamp-dependence",
    } <= got
    assert all(f.tier == "observed" for f in findings)
    assert all(f.category == "web3" for f in findings)
    # Static heuristics are capped at POSSIBLE, never VERIFIED/LIKELY.
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.metadata.get("area") == "contract" for f in findings)
    assert all(f.file_path == "Vault.sol" for f in findings)
    assert all(f.line_number > 0 for f in findings)
    # Access-gap findings name the sensitive functions.
    gap_fns = {f.metadata.get("function") for f in findings
               if f.metadata.get("kind") == "web3-access-control-gap"}
    assert {"mint", "setFee", "pause", "withdrawAll"} <= gap_fns


def test_contract_hardened_clean():
    from app.web3 import analyze_contract_source

    assert analyze_contract_source(HARD_CONTRACT, source="Vault.sol") == []


def test_contract_overflow_pre08_and_unchecked():
    from app.web3 import analyze_contract_source

    old = analyze_contract_source(OLD_CONTRACT, source="Token.sol")
    assert "web3-integer-overflow" in kinds(old)
    unc = analyze_contract_source(UNCHECKED_CONTRACT, source="C.sol")
    assert "web3-integer-overflow" in kinds(unc)
    # Checked 0.8 arithmetic alone is not flagged.
    ok = analyze_contract_source(
        "pragma solidity ^0.8.20;\ncontract C { uint256 public t;"
        " function f(uint256 a) external { t += a; } }")
    assert "web3-integer-overflow" not in kinds(ok)


def test_contract_guarded_selfdestruct_and_checked_send():
    from app.web3 import analyze_contract_source

    src = """\
pragma solidity ^0.8.20;
contract C {
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function kill() external onlyOwner { selfdestruct(payable(owner)); }
    function pay(address to) external onlyOwner {
        bool sent = payable(to).send(1 ether);
        require(sent, "failed");
    }
    function pay2(address to) external onlyOwner {
        payable(to).transfer(1 ether);
    }
}
"""
    findings = analyze_contract_source(src)
    got = kinds(findings)
    assert "web3-selfdestruct" in got  # still reported, guarded
    assert "web3-unchecked-call-return" not in got
    sev = {f.severity.value for f in findings
           if f.metadata.get("kind") == "web3-selfdestruct"}
    assert sev <= {"MEDIUM", "LOW"}


BAD_WALLET_JS = (
    'const { ethers } = require("ethers");\n'
    'const privateKey = "0x' + _KEY + '";\n'
    'const mnemonic = "' + _MNEMONIC + '";\n'
    'const wallet = new ethers.Wallet(privateKey);\n'
    'localStorage.setItem("privateKey", privateKey);\n'
    'fs.writeFileSync("wallet.json", JSON.stringify({ privateKey }));\n'
)

BAD_ENV = (
    "PRIVATE_KEY=0x" + _KEY2 + "\n"
    'MNEMONIC="' + _MNEMONIC + '"\n'
    "RPC_URL=https://rpc.example.invalid\n"
)

HARD_WALLET = (
    'const privateKey = process.env.PRIVATE_KEY;\n'
    'const signer = await provider.getSigner(); // hardware wallet\n'
    'const deployer = "0x1234567890abcdef1234567890abcdef12345678";\n'
    'const placeholder = "0x' + "0" * 64 + '";\n'
    'const example = "your-private-key-here";\n'
    '{"address": "0x1234567890abcdef1234567890abcdef12345678",'
    ' "crypto": {"cipher": "aes-128-ctr", "kdf": "scrypt"}}\n'
)


def test_wallet_hardcoded_key_mnemonic_insecure_storage():
    from app.web3 import analyze_wallet_config

    findings = analyze_wallet_config(BAD_WALLET_JS, source="deploy.js")
    got = kinds(findings)
    assert {
        "web3-hardcoded-private-key", "web3-hardcoded-mnemonic",
        "web3-insecure-key-storage",
    } <= got
    blob = json.dumps([f.to_dict() for f in findings])
    assert _KEY not in blob
    assert _MNEMONIC not in blob
    for word in ("sausage", "worth"):
        assert word not in blob
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.metadata.get("area") == "wallet" for f in findings)


def test_wallet_env_keys_and_known_test_material():
    from app.web3 import analyze_wallet_config

    env = analyze_wallet_config(BAD_ENV, source=".env")
    got = kinds(env)
    assert "web3-private-key-in-env" in got
    assert "web3-mnemonic-in-env" in got
    blob = json.dumps([f.to_dict() for f in env])
    assert _KEY2 not in blob and _MNEMONIC not in blob

    test_mat = analyze_wallet_config(
        'const k = "0x' + _HARDHAT_KEY + '";\n'
        'const m = "' + _TEST_MNEMONIC + '";\n', source="hardhat.config.js")
    assert "web3-known-test-key" in kinds(test_mat)
    assert "web3-known-test-mnemonic" in kinds(test_mat)
    blob = json.dumps([f.to_dict() for f in test_mat])
    assert _HARDHAT_KEY not in blob and _TEST_MNEMONIC not in blob


def test_wallet_hardened_clean_and_unencrypted_keystore():
    from app.web3 import analyze_wallet_config

    assert analyze_wallet_config(HARD_WALLET, source="deploy.js") == []
    plain = analyze_wallet_config(
        '{"address": "0x1234567890abcdef1234567890abcdef12345678",'
        ' "privateKey": "0x' + _KEY + '"}', source="keystore.json")
    assert "web3-insecure-key-storage" in kinds(plain)
    assert _KEY not in json.dumps([f.to_dict() for f in plain])


BAD_RPC = """\
geth --http --http.addr 0.0.0.0 --http.port 8545 \\
  --http.api eth,net,web3,personal,debug,admin \\
  --http.corsdomain "*" --http.vhosts "*" \\
  --ws --ws.addr 0.0.0.0 --ws.api eth,debug \\
  --allow-insecure-unlock --unlock 0x1234567890abcdef1234567890abcdef12345678
"""

HARD_RPC = """\
geth --http --http.addr 127.0.0.1 --http.port 8545 \\
  --http.api eth,net,web3 \\
  --http.corsdomain "https://app.example.invalid" \\
  --authrpc.addr 127.0.0.1 --authrpc.jwtsecret /run/secrets/jwt.hex
"""


def test_rpc_open_personal_debug_admin_unlocked():
    from app.web3 import analyze_rpc_config

    findings = analyze_rpc_config(BAD_RPC, source="geth.sh")
    got = kinds(findings)
    assert {
        "web3-rpc-open", "web3-rpc-personal-api", "web3-rpc-debug-api",
        "web3-rpc-admin-api", "web3-rpc-unlocked-accounts",
        "web3-rpc-no-auth", "web3-rpc-cors-wildcard",
    } <= got
    assert all(f.metadata.get("area") == "rpc" for f in findings)
    assert all(f.confidence == "POSSIBLE" for f in findings)


def test_rpc_hardened_clean_and_dict_shape():
    from app.web3 import analyze_rpc_config, analyze_web3

    assert analyze_rpc_config(HARD_RPC, source="geth.sh") == []
    result = analyze_web3({"rpc": {
        "host": "0.0.0.0", "port": 8545, "service": "ethereum json-rpc",
        "apis": ["eth", "personal", "debug"], "auth": False,
        "unlocked_accounts": ["0x1234567890abcdef1234567890abcdef12345678"],
    }})
    got = kinds(result.findings)
    assert "web3-rpc-open" in got
    assert "web3-rpc-personal-api" in got
    assert "web3-rpc-debug-api" in got
    assert "web3-rpc-unlocked-accounts" in got


def test_analyze_web3_bundle_summary_and_redaction():
    from app.web3 import analyze_web3

    result = analyze_web3({
        "contracts": {"Vault.sol": BAD_CONTRACT},
        "wallet": BAD_WALLET_JS,
        "env": BAD_ENV,
        "rpc": BAD_RPC,
    })
    got = kinds(result.findings)
    assert "web3-reentrancy" in got
    assert "web3-hardcoded-private-key" in got
    assert "web3-rpc-open" in got
    assert result.summary["tier"] == "observed"
    assert result.summary["findings"] == len(result.findings)
    assert {"contract", "wallet", "rpc"} <= set(
        result.summary["by_area"])
    blob = json.dumps(result.to_dict())
    assert _KEY not in blob and _KEY2 not in blob
    assert _MNEMONIC not in blob
    scan = result.to_scan_result()
    assert scan.scanner_name == "web3"
    assert scan.findings == result.findings


def test_analyze_web3_hardened_bundle_clean():
    from app.web3 import analyze_web3

    result = analyze_web3({
        "contracts": {"Vault.sol": HARD_CONTRACT},
        "wallet": HARD_WALLET,
        "rpc": HARD_RPC,
    })
    assert result.findings == []


def test_env_not_gitignored_cross_file():
    from app.web3 import analyze_web3

    result = analyze_web3({
        ".env": BAD_ENV,
        ".gitignore": "node_modules/\ndist/\n",
    })
    assert "web3-env-not-gitignored" in kinds(result.findings)
    ok = analyze_web3({
        ".env": "RPC_URL=https://rpc.example.invalid\n",
        ".gitignore": ".env\nnode_modules/\n",
    })
    assert "web3-env-not-gitignored" not in kinds(ok.findings)


def test_bounded_inputs_and_bad_types():
    from app.web3 import MAX_FINDINGS, analyze_web3

    big = "\n".join(
        'const privateKey%d = "0x%s";' % (i, ("%064x" % (i + 1)))
        for i in range(5000))
    result = analyze_web3(big)
    assert 0 < len(result.findings) <= MAX_FINDINGS
    assert analyze_web3(None).errors
    assert analyze_web3(12345).errors
    long_line = "x" * 100000 + ' privateKey = "0x' + _KEY + '"'
    findings = analyze_web3(long_line).findings
    assert all(len(f.evidence) <= 420 for f in findings)
    assert _KEY not in json.dumps([f.to_dict() for f in findings])


def test_web3_paths_scanner_cli_and_models(tmp_path):
    from app.cli import build_parser, run_cli
    from app.web3 import Web3Scanner, analyze_web3_paths

    sol = tmp_path / "Vault.sol"
    sol.write_text(BAD_CONTRACT, encoding="utf-8")
    env = tmp_path / ".env"
    env.write_text(BAD_ENV, encoding="utf-8")
    result = analyze_web3_paths(
        [str(sol), str(env), str(tmp_path / "missing.sol")])
    assert "web3-reentrancy" in kinds(result.findings)
    assert "web3-private-key-in-env" in kinds(result.findings)
    assert result.errors  # missing path recorded, not raised

    settings = RipperSettings(url="", web3_paths=[str(sol)])
    scan = Web3Scanner(RipReport(url=""), settings).scan()
    assert scan.scanner_name == "web3" and scan.findings
    assert settings.to_dict()["web3_paths"] == [str(sol)]
    empty = Web3Scanner(RipReport(url=""), RipperSettings(url="")).scan()
    assert empty.findings == [] and empty.metadata.get("enabled") is False

    opts = build_parser().parse_args(
        ["--web3", str(sol), "--web3", str(env)])
    assert opts.web3_paths == [str(sol), str(env)]

    report = ReconReport(url="", web3={"summary": {"findings": 1}})
    assert report.to_dict()["web3"] == {"summary": {"findings": 1}}

    out = tmp_path / "report.json"
    rc = run_cli(["--web3", str(sol), "--web3", str(env),
                  "--json", str(out), "--quiet"])
    assert rc == 2  # high/critical findings present
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["web3"]["summary"]["findings"] >= 1
    assert any(s["scanner_name"] == "web3" for s in doc["scans"])
    assert all(f["tier"] == "observed"
               for s in doc["scans"] for f in s["findings"])
    assert all(f["confidence"] != "VERIFIED"
               for s in doc["scans"] for f in s["findings"])
    assert _KEY2 not in out.read_text(encoding="utf-8")

    hard = tmp_path / "hardened.sol"
    hard.write_text(HARD_CONTRACT, encoding="utf-8")
    out2 = tmp_path / "hard.json"
    assert run_cli(["--web3", str(hard), "--json", str(out2),
                    "--quiet"]) == 0


def test_worker_aliases_and_universal_lane(tmp_path):
    from app.universal import run_universal_lanes

    for key in ("web3", "blockchain"):
        payload = {key: {"contracts": {"Vault.sol": BAD_CONTRACT}}}
        path = tmp_path / ("universal-%s.json" % key)
        path.write_text(json.dumps(payload), encoding="utf-8")
        settings = RipperSettings(url="", mode="audit",
                                  universal_input_file=str(path))
        out = run_universal_lanes(settings)
        assert "web3" in [r.scanner_name for r in out["scan_results"]]

    from app.cli import _VALID_SCANNERS
    assert {"web3", "blockchain", "smart-contract"} <= set(_VALID_SCANNERS)
    worker_src = open("app/worker.py", encoding="utf-8").read()
    assert "Web3Scanner" in worker_src
    assert '"blockchain": "web3"' in worker_src
