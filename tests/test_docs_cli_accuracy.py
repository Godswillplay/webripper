"""Docs/CLI/MCP/lane accuracy guard.

The user-facing docs must not drift from the real product surface:

* every ``--flag`` documented in any doc must exist in a real parser
  (main parser, subcommand parsers in ``app/cli.py``, watch parser, intel
  updater parser, or the benchmark runner parser), apart from explicitly
  external flags (Chromium) and flags a parallel lane is known to be
  adding (tolerated so a merge does not break this guard before the docs
  catch up -- the exemption must be removed once documented);
* every long flag of the main parser, and every subcommand/benchmark
  flag, must be documented in the README, and every main-parser flag in
  AGENT_GUIDE too;
* every subcommand (including ``intel verify``) is documented in both
  README and AGENT_GUIDE;
* every MCP tool and every MCP tool input property is documented in
  README / AGENT_GUIDE / docs/MCP_SPECIFICATION.md, and any numeric
  tool-count claim matches the real tool list (tolerating the one
  parallel-lane tool below);
* every specialist lane (``app/specialist_registry.py``) and every other
  mode/lane (auth, API, AI/LLM, live, intel, templates, reporting, ...)
  is documented with a runnable bash example in both README and
  AGENT_GUIDE;
* numeric claims (scanner modules, attack chains, specialist lanes,
  template corpus size, intel record total, external tools) are derived
  from code/data, never hardcoded here, and stale claims (old test
  counts, 24/31-scanner matrices, Scanner #21, machine-local paths,
  LICENSE badge without a LICENSE file, the old diff schema) must not
  come back in any doc.
"""

from __future__ import annotations

import ast
import re
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


README = _read("README.md")
AGENT_GUIDE = _read("AGENT_GUIDE.md")
DOCS = {"README.md": README, "AGENT_GUIDE.md": AGENT_GUIDE}

ALL_DOC_PATHS = [
    "README.md",
    "AGENT_GUIDE.md",
    "CLAUDE.md",
    "BENCHMARK.md",
    "WEBRIPPER_RECON_SPECIFICATION.md",
    "docs/ARCHITECTURE.md",
    "docs/ATTACK_CHAINS.md",
    "docs/MCP_SPECIFICATION.md",
    "docs/SCENARIO_INTELLIGENCE.md",
    "docs/architecture_phases_2_to_8.md",
    "app/templates/corpus/README.md",
]
ALL_DOCS = {rel: _read(rel) for rel in ALL_DOC_PATHS}

# Sources whose argparse definitions the docs are allowed to reference.
PARSER_SOURCES = [
    "app/cli.py",               # main parser + all subcommand parsers
    "app/watch/engine.py",      # watch subcommand parser
    "app/intelligence/updater.py",  # intel update parser
    "benchmarks/runner.py",     # benchmark flags documented in README §18
]

# Flags documented in the docs that are not WebRipper CLI flags.
EXTERNAL_FLAGS = {
    "--disable-blink-features",  # Chromium flag, docs/ARCHITECTURE.md
}

# Parallel-lane additions (round 10): tolerated by this guard so merging
# those lanes does not fail docs tests before a follow-up docs pass
# documents them.  They are NOT documented as existing here; remove each
# exemption once the corresponding docs land.
INCOMING_FLAGS = set()  # round10 merged: --api-security documented
INCOMING_MCP_TOOLS = set()  # round10 merged: list_specialist_lanes documented

MAJOR_FLAGS = """
--mode --redteam --authorized --sarif --sarif-all --renderers-dir
--renderer-formats --session-db --session-id --resume --auth-context
--auth-contexts-file --auth-probe-url --auth-probe-marker --plan
--skills-dir --auto-skills --list-skills --browser-session
--template-dir --template-corpus --template-tags --template-severity
--template-kev-only --template-budget --no-template-clustering
--no-template-calibration --hypothesis-max --budget-requests
--budget-seconds --no-planner --no-specialists --lane-budgets
--graph-db --lease-db --lease-seconds --jwt --no-jwt --oauth --no-oauth
--access --no-access --business-logic --engagement-db
--no-engagement-memory --approval-policy --approval-decider --noise
--ua-rotation --import --no-client-discovery --universal-input
--snapshot-dir --scope-hosts --audit-log --kill-switch
--kill-switch-file --live-redteam --live-execute --cleanup
--live-allowlist --diff --retest --allow-state-changing
--cloud --mobile-artifact --container-k8s-dir --crypto-tls --forensics
--iot-ot --wireless --osint-defense --owned-domain --physical --privacy
--web3 --database --email-security --supply-chain --supply-chain-dir
--network-ad --network-infra --detection-soc --binary-malware --backup-resilience --ai-llm-mcp --voip-uc --auth-session --graphql --llm --mcp-target --bola
--source-dir --live-cloud-target --live-mobile-target
--live-container-target --sbom-format --sbom-out --intel-query
""".split()

SUBCOMMANDS = [
    "history", "retest", "plan validate", "plan run", "skills list",
    "skills match", "import", "proxy", "watch", "intel update",
    "intel feedback-stats", "intel dismiss", "intel verify",
    "checks list",
]

# Lane -> token that must appear inside a ```bash example block.  The
# specialist lanes are additionally derived from the registry below;
# this map covers those plus every non-registry lane/mode.
LANE_EXAMPLE_TOKENS = {
    "cloud": "--cloud",
    "mobile": "--mobile-artifact",
    "container": "--container-k8s-dir",
    "crypto": "--crypto-tls",
    "forensics": "--forensics",
    "iot_ot": "--iot-ot",
    "wireless": "--wireless",
    "osint": "--osint-defense",
    "physical": "--physical",
    "database": "--database",
    "email": "--email-security",
    "privacy": "--privacy",
    "web3": "--web3",
    "supply_chain": "--supply-chain-dir",
    "network_ad": "--network-ad",
    "network_infra": "--network-infra",
    "detection_soc": "--detection-soc",
    "binary_malware": "--binary-malware",
    "backup_resilience": "--backup-resilience",
    "ai_llm_mcp": "--ai-llm-mcp",
    "voip_uc": "--voip-uc",
    "ai_llm": "--llm",
    "mcp_target": "--mcp-target",
    "auth_session": "--auth-session",
    "api_security": "api_security",
    "graphql": "--graphql",
    "bola": "--bola",
    "business_logic": "--business-logic",
    "jwt": "--jwt",
    "oauth": "--oauth",
    "access": "--access",
    "live": "--live-redteam",
    "live_cloud": "--live-cloud-target",
    "live_mobile": "--live-mobile-target",
    "live_container": "--live-container-target",
    "intel": "intel verify",
    "templates": "--template-corpus",
    "whitebox": "--source-dir",
    "sast_whitebox": "--sast",
    "reporting_sarif": "--sarif",
    "reporting_renderers": "--renderers-dir",
    "universal": "--universal-input",
    "mode_scanner": "--mode scanner",
    "mode_redteam": "--mode redteam",
    "mode_audit": "--mode audit",
    "mode_simulate": "--mode simulate",
}


def _parser_flags() -> set[str]:
    """All long option strings defined via add_argument in parser sources."""
    flags: set[str] = set()
    for rel in PARSER_SOURCES:
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (isinstance(func, ast.Attribute) and func.attr == "add_argument"):
                continue
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    if arg.value.startswith("--"):
                        flags.add(arg.value)
    # argparse always provides --help even though it is never added explicitly
    # in the subcommand parsers.
    flags.add("--help")
    return flags


def _documented_flags(text: str) -> set[str]:
    # Drop glob shorthands like `--live-*` / `--identity-a-*`: they refer to
    # a family of flags, each of which is documented individually elsewhere.
    text = re.sub(r"--[a-z][a-z0-9-]*-\*", "", text)
    return set(re.findall(r"(?<![\w-])--[a-z][a-z0-9-]*", text))


def _bash_examples(text: str) -> str:
    return "\n".join(re.findall(r"```bash\n(.*?)```", text, re.S))


def test_documented_flags_exist_in_parser():
    known = _parser_flags() | EXTERNAL_FLAGS | INCOMING_FLAGS
    for name, text in ALL_DOCS.items():
        unknown = sorted(_documented_flags(text) - known)
        assert not unknown, f"{name} documents flags no parser accepts: {unknown}"


def test_all_main_parser_flags_documented():
    from app.cli import build_parser

    main_flags = {
        opt
        for action in build_parser()._actions
        for opt in action.option_strings
        if opt.startswith("--")
    } - INCOMING_FLAGS
    for name, text in DOCS.items():
        missing = sorted(main_flags - _documented_flags(text))
        assert not missing, f"main-parser flags missing from {name}: {missing}"


def test_all_subcommand_and_benchmark_flags_documented_in_readme():
    missing = sorted(
        (_parser_flags() - INCOMING_FLAGS) - _documented_flags(README)
    )
    assert not missing, f"parser flags missing from README: {missing}"


def test_major_flags_documented_in_both_docs():
    for name, text in DOCS.items():
        documented = _documented_flags(text)
        missing = [f for f in MAJOR_FLAGS if f not in documented]
        assert not missing, f"major flags missing from {name}: {missing}"


def test_subcommands_documented_in_both_docs():
    for name, text in DOCS.items():
        for sub in SUBCOMMANDS:
            assert f"app.main {sub}" in text, f"{name} does not document `{sub}`"


def test_parser_choices_documented():
    """--mode/--profile/--noise/--live-session/--sbom-format values."""
    from app.cli import build_parser

    for action in build_parser()._actions:
        if not action.choices:
            continue
        for name, text in DOCS.items():
            missing = [c for c in action.choices if str(c) not in text]
            assert not missing, (
                f"{action.option_strings} choices missing from {name}: {missing}"
            )


def test_every_lane_has_bash_example_in_both_docs():
    for name, text in DOCS.items():
        examples = _bash_examples(text)
        missing = [
            lane for lane, token in LANE_EXAMPLE_TOKENS.items()
            if token not in examples
        ]
        assert not missing, f"lanes without a bash example in {name}: {missing}"


def test_specialist_registry_lanes_documented():
    from app.specialist_registry import SPECIALIST_MODULES

    for name, text in DOCS.items():
        assert f"{len(SPECIALIST_MODULES)} specialist" in text, (
            f"{name} does not state the real specialist-lane count"
        )
        documented = _documented_flags(text)
        for lane in SPECIALIST_MODULES:
            primary = lane.cli_flags[0]
            assert primary in documented, (
                f"specialist lane {lane.id} flag {primary} missing from {name}"
            )
            assert lane.id in text or lane.title.split(" (")[0] in text, (
                f"specialist lane {lane.id} not named in {name}"
            )
    # README matrix names every specialist module file.
    for lane in SPECIALIST_MODULES:
        module_file = lane.module.rsplit(".", 1)[-1] + ".py"
        assert f"`{module_file}`" in README, (
            f"specialist module {module_file} ({lane.id}) missing from README"
        )


def test_mcp_tools_and_properties_documented():
    from app.mcp.server import TOOLS

    mcp_spec = ALL_DOCS["docs/MCP_SPECIFICATION.md"]
    for tool in TOOLS:
        if tool["name"] in INCOMING_MCP_TOOLS:
            continue  # parallel lane; see INCOMING_MCP_TOOLS note
        for name, text in (
            ("README.md", README),
            ("AGENT_GUIDE.md", AGENT_GUIDE),
            ("docs/MCP_SPECIFICATION.md", mcp_spec),
        ):
            assert tool["name"] in text, f"MCP tool {tool['name']} missing from {name}"
        props = tool.get("inputSchema", {}).get("properties", {})
        for prop in props:
            for name, text in (
                ("AGENT_GUIDE.md", AGENT_GUIDE),
                ("docs/MCP_SPECIFICATION.md", mcp_spec),
            ):
                assert prop in text, (
                    f"MCP {tool['name']} property {prop} missing from {name}"
                )


def test_mcp_tool_count_claims_match_code():
    from app.mcp.server import TOOLS

    real = len(TOOLS)
    # Tolerate docs lagging by the one incoming parallel-lane tool.
    allowed = {real}
    if any(t["name"] in INCOMING_MCP_TOOLS for t in TOOLS):
        allowed.add(real - len(INCOMING_MCP_TOOLS))
    pattern = re.compile(
        r"(\d+)\s+(?:agent tools|MCP tools|tools plus|tools in total)"
        r"|\((\d+) total\)"
    )
    for name, text in ALL_DOCS.items():
        for match in pattern.finditer(text):
            claimed = int(match.group(1) or match.group(2))
            assert claimed in allowed, (
                f"{name} claims {claimed} MCP tools, code has {real}"
            )


def test_mcp_resources_documented():
    server = _read("app/mcp/server.py")
    resources = sorted(set(re.findall(r'"(recon://[^"]+)"', server)))
    assert resources, "no MCP resources found in server code"
    for uri in resources:
        assert uri in AGENT_GUIDE, f"MCP resource {uri} missing from AGENT_GUIDE"
        assert uri in ALL_DOCS["docs/MCP_SPECIFICATION.md"], (
            f"MCP resource {uri} missing from MCP_SPECIFICATION"
        )


def _scanner_module_files() -> list[str]:
    return sorted(
        p.name for p in (ROOT / "app" / "scanners").glob("*.py")
        if p.name not in {"__init__.py", "base.py"}
    )


def test_scanner_count_claims_match_code():
    modules = _scanner_module_files()
    # discovery.py / cart_stateful.py are shared helpers consumed by
    # dispatched scanners, not dispatched scanners themselves.
    scanners = [m for m in modules
                if m not in ("discovery.py", "cart_stateful.py")]
    real = len(scanners)
    patterns = [
        r"(\d+)[- ](?:scanner modules?|Scanner Modules?|Module Scanner|"
        r"module scanner|scanners\b|specialized security audit scanners|"
        r"Python scanner modules|scanner-module)",
    ]
    for name, text in ALL_DOCS.items():
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                claimed = int(match.group(1))
                assert claimed == real, (
                    f"{name} claims {claimed} scanners, code has {real} "
                    f"({len(modules)} module files incl. discovery.py)"
                )
    missing = [m for m in modules if f"`{m}`" not in README]
    assert not missing, f"scanner modules missing from README matrix: {missing}"


def test_chain_count_claims_match_code():
    correlator = _read("app/correlator.py")
    chain_ids = sorted({int(n) for n in re.findall(r"Chain (\d+)", correlator)})
    real = max(chain_ids)
    assert chain_ids == list(range(1, real + 1)), chain_ids
    assert f"Chains 1–{real}" in README
    assert f"**Chain {real}**" in README
    attack_chains = ALL_DOCS["docs/ATTACK_CHAINS.md"]
    for i in chain_ids:
        assert f"**{i:02d}**" in attack_chains, f"chain {i} missing from ATTACK_CHAINS"
    pattern = re.compile(
        r"Chains 1–(\d+)|(\d+)\s+(?:composite attack chains|attack chains|"
        r"Correlated Attack Chains|"
        r"correlated attack paths|attack chain catalog|"
        r"correlated attack chain)",
        re.I,
    )
    for name, text in ALL_DOCS.items():
        for match in pattern.finditer(text):
            claimed = int(match.group(1) or match.group(2))
            assert claimed == real, (
                f"{name} claims {claimed} attack chains, code has {real}"
            )


def test_template_corpus_count_matches_code():
    corpus = ROOT / "app" / "templates" / "corpus"
    real = len(list(corpus.rglob("*.yaml"))) + len(list(corpus.rglob("*.yml")))
    assert real > 0
    for name in ("README.md", "AGENT_GUIDE.md", "app/templates/corpus/README.md"):
        text = ALL_DOCS[name]
        claims = [
            int(n) for n in re.findall(
                r"(\d+)(?:-check| checks| original HTTP check templates)", text
            )
        ]
        assert claims, f"{name} does not state the template corpus size"
        assert all(c == real for c in claims), (
            f"{name} template claims {claims}, corpus has {real}"
        )


def test_intel_record_counts_match_db():
    db = ROOT / "app" / "intelligence" / "intel.db"
    assert db.exists(), "bundled intel.db missing"
    tables = [
        "nuclei_templates", "h1_disclosures", "cisa_kev", "scenarios",
        "takeovers", "portswigger_research",
    ]
    # immutable=1: never create -wal/-shm sidecars in the repo tree.
    con = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True)
    try:
        counts = {
            t: con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            for t in tables
        }
    finally:
        con.close()
    total = sum(counts.values())
    for name in (
        "README.md", "AGENT_GUIDE.md", "CLAUDE.md",
        "docs/SCENARIO_INTELLIGENCE.md", "docs/MCP_SPECIFICATION.md",
    ):
        assert f"{total:,}" in ALL_DOCS[name], (
            f"{name} does not state the real intel total {total:,}"
        )
    scenario_doc = ALL_DOCS["docs/SCENARIO_INTELLIGENCE.md"]
    for table, count in counts.items():
        assert f"{count:,}" in scenario_doc, (
            f"SCENARIO_INTELLIGENCE missing {table} count {count:,}"
        )


def test_external_tools_documented_in_readme():
    detector = _read("app/tools/detector.py")
    displays = re.findall(r'"display":\s*"([^"]+)"', detector)
    assert displays, "no external tools found in detector"
    lowered = README.lower()
    missing = [d for d in displays if d.lower() not in lowered]
    assert not missing, f"external tools missing from README: {missing}"


def test_exit_code_6_documented_where_exit_codes_listed():
    for name in (
        "README.md", "AGENT_GUIDE.md", "CLAUDE.md",
        "WEBRIPPER_RECON_SPECIFICATION.md",
    ):
        assert re.search(r"`6`|\*\*`6`\*\*", ALL_DOCS[name]), (
            f"{name} lists exit codes without code 6 (candidates incomplete)"
        )


def test_no_stale_claims():
    for name, text in ALL_DOCS.items():
        assert "445" not in text, f"{name} still cites the stale 445 test count"
        assert not re.search(r"\b907\b", text), (
            f"{name} still cites a stale collected-test count"
        )
        assert "file:///c:" not in text.lower(), (
            f"{name} contains a machine-local file link"
        )
        assert not re.search(r"[A-Za-z]:\\+Users\\+", text), (
            f"{name} contains a machine-local Windows user path"
        )
        assert "#21" not in text, f"{name} uses the stale #21 scanner label"
        assert "24-Scanner" not in text and "24-scanner" not in text, (
            f"{name} still claims a 24-scanner matrix"
        )
    # README documents the exit-code table exactly once (no duplicated section).
    assert README.count("## 8. Semantic Exit Codes") == 1
    assert len(re.findall(r"^## \d+\. Semantic Exit Codes", README, re.M)) == 1


def test_license_badge_only_if_license_file_exists():
    if not (ROOT / "LICENSE").exists():
        assert "License-MIT" not in README
        assert "](LICENSE)" not in README


def test_agent_guide_diff_schema_matches_code():
    # app/cli.py writes summary{new,resolved,persisting} + *_findings lists.
    for key in ('"summary"', '"new"', '"resolved"', '"persisting"',
                "new_findings", "resolved_findings", "persisting_findings"):
        assert key in AGENT_GUIDE, f"AGENT_GUIDE diff schema missing {key}"
    for stale in ("new_vulnerabilities", "remediated_vulnerabilities",
                  "persisting_vulnerabilities_count"):
        assert stale not in AGENT_GUIDE, f"AGENT_GUIDE still documents {stale}"
