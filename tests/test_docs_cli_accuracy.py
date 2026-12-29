"""Docs/CLI accuracy guard.

README.md and AGENT_GUIDE.md must not drift from the real CLI:

* every ``--flag`` documented in either file must exist in a real parser
  (main parser, subcommand parsers in ``app/cli.py``, watch parser, intel
  updater parser, or the benchmark runner parser whose flags the README
  also documents);
* every long flag of the main parser must be documented in the README;
* the major feature flags and subcommands must be documented in both files;
* known stale claims (old test count, 24-scanner matrix, Chains 1-15,
  machine-local ``file:///c:/`` links, LICENSE badge without a LICENSE
  file, the old diff schema) must not come back.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
AGENT_GUIDE = (ROOT / "AGENT_GUIDE.md").read_text(encoding="utf-8")
DOCS = {"README.md": README, "AGENT_GUIDE.md": AGENT_GUIDE}

# Sources whose argparse definitions the docs are allowed to reference.
PARSER_SOURCES = [
    "app/cli.py",               # main parser + all subcommand parsers
    "app/watch/engine.py",      # watch subcommand parser
    "app/intelligence/updater.py",  # intel update parser
    "benchmarks/runner.py",     # benchmark flags documented in README §18
]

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
""".split()

SUBCOMMANDS = [
    "history", "retest", "plan validate", "plan run", "skills list",
    "skills match", "import", "proxy", "watch", "intel update",
    "intel feedback-stats", "intel dismiss",
]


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


def test_documented_flags_exist_in_parser():
    known = _parser_flags()
    for name, text in DOCS.items():
        unknown = sorted(_documented_flags(text) - known)
        assert not unknown, f"{name} documents flags no parser accepts: {unknown}"


def test_all_main_parser_flags_documented_in_readme():
    from app.cli import build_parser

    documented = _documented_flags(README)
    missing = sorted(
        opt
        for action in build_parser()._actions
        for opt in action.option_strings
        if opt.startswith("--") and opt not in documented
    )
    assert not missing, f"main-parser flags missing from README: {missing}"


def test_major_flags_documented_in_both_docs():
    for name, text in DOCS.items():
        documented = _documented_flags(text)
        missing = [f for f in MAJOR_FLAGS if f not in documented]
        assert not missing, f"major flags missing from {name}: {missing}"


def test_subcommands_documented_in_both_docs():
    for name, text in DOCS.items():
        for sub in SUBCOMMANDS:
            assert f"app.main {sub}" in text, f"{name} does not document `{sub}`"


def test_no_stale_claims():
    for name, text in DOCS.items():
        assert "445" not in text, f"{name} still cites the stale 445 test count"
        assert "file:///c:" not in text, f"{name} contains a machine-local file link"
        assert "24-Scanner" not in text and "24-scanner" not in text, (
            f"{name} still claims a 24-scanner matrix (33 module files exist)"
        )
        assert "Chains 1–15" not in text, f"{name} still claims 15 chains (17 exist)"
        assert "Scanner #21" not in text, f"{name} uses the stale Scanner #21 label"
    # README documents the exit-code table exactly once (no duplicated section).
    assert README.count("## 8. Semantic Exit Codes") == 1
    assert len(re.findall(r"^## \d+\. Semantic Exit Codes", README, re.M)) == 1
    # Chain section covers all 17 chains.
    assert "Chains 1–17" in README and "**Chain 17**" in README
    # Scanner matrix names every module under app/scanners/.
    modules = sorted(
        p.name for p in (ROOT / "app" / "scanners").glob("*.py")
        if p.name not in {"__init__.py", "base.py"}
    )
    assert len(modules) == 33  # 32 scanners + discovery.py helper
    missing = [m for m in modules if f"`{m}`" not in README]
    assert not missing, f"scanner modules missing from README matrix: {missing}"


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
