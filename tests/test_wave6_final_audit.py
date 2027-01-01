"""Wave 6 final-audit guard: benchmark mapping, depth ratings, parity.

Derived, not hardcoded where possible: lane set from the specialist
registry, check counts from the catalog, GT counts from the ground-truth
harness.  When a parallel lane lands, these guards fail until the depth
table / mapping snapshot is reconciled -- that is intentional.
"""
from __future__ import annotations

import collections
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
AGENT_GUIDE = (ROOT / "AGENT_GUIDE.md").read_text(encoding="utf-8")
SPEC = (ROOT / "WEBRIPPER_RECON_SPECIFICATION.md").read_text(encoding="utf-8")


def _catalog():
    from app.check_catalog import list_checks
    return list_checks()


def _lanes():
    from app.specialist_registry import SPECIALIST_MODULES
    return [m.id for m in SPECIALIST_MODULES]


# --- benchmark mapping -------------------------------------------------

def test_every_check_has_honest_benchmark_mapping():
    checks = _catalog()
    assert checks
    # Framework mapping: every check names the benchmark family its lane
    # is audited against (no invented clause numbers).
    assert all(c.benchmark.strip() for c in checks)
    assert not any(re.search(r"\b\d+\.\d+\b", c.benchmark) for c in checks), \
        "benchmark must not invent clause numbers"
    cwe = [c for c in checks if c.cwe]
    assert all(re.fullmatch(r"CWE-\d+", c.cwe) for c in cwe)
    assert len(cwe) / len(checks) >= 0.85, (
        f"CWE coverage {len(cwe)}/{len(checks)} below 85%")
    attack = [c for c in checks if c.attack]
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", c.attack) for c in attack)
    assert len(attack) / len(checks) >= 0.20, (
        f"ATT&CK coverage {len(attack)}/{len(checks)} below 20%")
    # Every lane has at least some CWE + ATT&CK mapped checks.
    for lane in _lanes():
        lane_checks = [c for c in checks if c.lane == lane]
        assert lane_checks, f"lane {lane} has no catalog checks"
        assert any(c.cwe for c in lane_checks), lane
        assert any(c.attack for c in lane_checks), lane


def test_mapping_summary_is_derived_and_reported():
    from app.benchmark_mapping import mapping_summary
    checks = _catalog()
    summary = mapping_summary()
    assert summary["checks_total"] == len(checks)
    assert summary["cwe_mapped"] == sum(1 for c in checks if c.cwe)
    assert summary["benchmark_mapped"] == len(checks)
    assert summary["attack_mapped"] == sum(1 for c in checks if c.attack)
    assert set(summary["lanes"]) == set(_lanes())
    for lane in _lanes():
        assert summary["lanes"][lane]["frameworks"], lane


def test_checks_list_shows_mapping():
    from app.check_catalog import format_checks_list
    text = format_checks_list("cloud")
    assert "CWE-" in text
    assert re.search(r"T\d{4}", text)


def test_specialist_coverage_carries_depth_and_mapping():
    from app.specialist_registry import build_specialist_coverage
    coverage = build_specialist_coverage(None, settings={})
    rows = {r["id"]: r for r in coverage["modules"]}
    assert set(rows) == set(_lanes())
    for lane, row in rows.items():
        assert re.fullmatch(r"D[1-5](\.5)?", row["depth_rating"]), lane
        assert row["frameworks"], lane
        assert row["checks_mapped_cwe"] <= row["checks_total"]
        assert row["checks_mapped_attack"] <= row["checks_total"]
    assert coverage["summary"]["benchmark_mapping"]["checks_total"] == \
        len(_catalog())


def test_mcp_lane_listing_carries_depth_and_frameworks():
    from app.mcp.server import _handle_list_specialist_lanes
    text = _handle_list_specialist_lanes({})
    for lane in _lanes():
        line = next(l for l in text.splitlines()
                    if l.startswith(f"{lane}:"))
        assert re.search(r"depth D[1-5]", line), line
        assert "frameworks:" in line, line


# --- depth ratings -----------------------------------------------------

def test_depth_ratings_cover_every_lane_and_match_gt_harness():
    from app.lane_depth import LANE_DEPTH, depth_table_rows
    from tests.groundtruth_specialists import PLANTED, TRAPS

    assert set(LANE_DEPTH) == set(_lanes())
    planted = collections.Counter()
    for case in PLANTED:
        planted[case.module] += len(case.expected)
    traps = collections.Counter(c.module for c in TRAPS)
    catalog = collections.Counter(c.lane for c in _catalog())
    for lane, entry in LANE_DEPTH.items():
        assert entry.gt_planted == planted[lane], (
            f"{lane}: depth GT snapshot {entry.gt_planted} != harness "
            f"{planted[lane]}; reconcile app/lane_depth.py")
        assert entry.gt_traps == traps[lane], lane
        # D4 requires dedicated-tool parity incl. GT >= 100 (plan s1.2);
        # D3+ requires a graph/live/taint/sim/differential feature.
        if entry.rating_value >= 4:
            assert entry.gt_planted >= 100, lane
        if entry.rating_value >= 3:
            assert entry.features, lane
        assert entry.rationale.strip(), lane
    rows = depth_table_rows()
    assert [r["lane"] for r in rows] == _lanes()
    for row in rows:
        assert row["catalog_checks"] == catalog[row["lane"]]
        assert row["gt_planted"] == planted[row["lane"]]


def test_readme_depth_table_matches_derived_rows():
    from app.lane_depth import depth_table_rows
    assert "lane depth ratings" in README.lower()
    for row in depth_table_rows():
        pattern = (rf"\| `{row['lane']}` \| {re.escape(row['rating'])} \| "
                   rf"{row['catalog_checks']} \| {row['gt_planted']} \| "
                   rf"{row['gt_traps']} \|")
        assert re.search(pattern, README), (
            f"README depth table row missing/stale for {row['lane']}: "
            f"expected rating {row['rating']}, checks "
            f"{row['catalog_checks']}, GT {row['gt_planted']}, "
            f"traps {row['gt_traps']}")
    # Scale definition + honesty limits are published, not just numbers.
    for token in ("D1", "D5", "twenty-three lanes are D4", "corpus-seeded"):
        assert token.lower() in README.lower(), token
    assert "lane_depth" in AGENT_GUIDE


# --- stale-claim sweep -------------------------------------------------

def test_no_stale_lane_counts_or_live_lane_claims():
    lanes = len(_lanes())
    for name, text in (("README", README), ("AGENT_GUIDE", AGENT_GUIDE),
                       ("SPEC", SPEC)):
        for stale in re.findall(r"\b(\d+) specialist lanes\b", text):
            assert int(stale) == lanes, f"{name}: stale {stale} lanes"
    assert "live checks for cloud/mobile/container)" not in README
    assert "Live specialist checks (cloud / mobile / container)" \
        not in README
    # Every live specialist flag is named in the README live section.
    live_section = README.split("### Live specialist checks", 1)[1]
    for flag in ("--live-cloud-target", "--live-mobile-target",
                 "--live-container-target", "--live-crypto-tls-target",
                 "--live-email-target", "--live-smtp-target",
                 "--live-osint-target"):
        assert flag in live_section, flag
