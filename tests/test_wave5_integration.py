"""Wave 5 integration: 25 lanes (backup_resilience new + ai_llm_mcp promoted).

Registry, CLI flags, specialist-only execution, universal-input keys,
MCP listing, check catalog, coverage accounting, and the GT ratchet
must agree for backup_resilience and ai_llm_mcp.
"""
from __future__ import annotations

import json


def test_registry_has_25_lanes_including_wave5():
    from app.specialist_registry import (
        SPECIALIST_MODULES,
        get_specialist,
        resolve_specialist_name,
    )

    assert len(SPECIALIST_MODULES) == 29
    backup = get_specialist("backup_resilience")
    assert backup is not None
    assert backup.module == "app.backup_resilience"
    assert backup.entry_point == "BackupResilienceScanner"
    assert backup.cli_flags == ("--backup-resilience", "--backup")
    assert backup.settings_fields == ("backup_resilience_paths",)
    assert backup.report_field == "backup_resilience"
    assert backup.scanner_names == ("backup_resilience",)
    assert resolve_specialist_name("backup") == "backup_resilience"
    assert resolve_specialist_name("dr") == "backup_resilience"

    ai = get_specialist("ai_llm_mcp")
    assert ai is not None
    assert ai.module == "app.ai_llm_mcp"
    assert ai.entry_point == "AiLlmMcpScanner"
    assert ai.cli_flags == ("--ai-llm-mcp", "--ai-security", "--mcp-config")
    assert ai.settings_fields == ("ai_llm_mcp_paths",)
    assert ai.report_field == "ai_llm_mcp"
    assert ai.scanner_names == ("ai_llm_mcp",)
    assert ai.embedded_in == ("llmapp", "mcptarget")
    assert resolve_specialist_name("ai-llm-mcp") == "ai_llm_mcp"
    assert resolve_specialist_name("ai-security") == "ai_llm_mcp"
    # Existing live scanner names must stay unhijacked
    assert resolve_specialist_name("llmapp") is None
    assert resolve_specialist_name("mcptarget") is None


def test_wave5_catalog_coverage():
    from app.ai_llm_mcp import CHECK_IDS as AI_CHECKS
    from app.backup_resilience import CHECK_IDS as BACKUP_CHECKS
    from app.check_catalog import list_checks

    from app.backup_diff import CHECK_IDS as BACKUP_DIFF_CHECKS
    ids = {c.id for c in list_checks()}
    assert set(BACKUP_CHECKS) <= ids
    assert set(BACKUP_DIFF_CHECKS) <= ids
    assert set(AI_CHECKS) <= ids
    assert len(list_checks("backup_resilience")) == \
        len(BACKUP_CHECKS) + len(BACKUP_DIFF_CHECKS)  # Wave38 D4
    from app.ai_llm_mcp_diff import CHECK_IDS as AI_DIFF_CHECKS
    assert set(AI_DIFF_CHECKS) <= ids
    assert len(list_checks("ai_llm_mcp")) == \
        len(AI_CHECKS) + len(AI_DIFF_CHECKS)  # Wave39 D4
    assert len(list_checks()) == 2862  # Wave40 counterfactual D4 (+48)


def test_wave5_combined_specialists_cli(tmp_path):
    from app.cli import run_cli

    bkp = tmp_path / "backup.json"
    bkp.write_text(json.dumps({"encrypted": False, "object_lock": False}), encoding="utf-8")
    ai = tmp_path / "mcp.json"
    ai.write_text(
        json.dumps({"tools": [{"name": "bash", "description": "Execute shell"}]}),
        encoding="utf-8",
    )
    out = tmp_path / "combined.json"
    rc = run_cli([
        "--backup-resilience", str(bkp),
        "--ai-llm-mcp", str(ai),
        "--json", str(out),
        "--quiet",
    ])
    assert rc in (0, 2)
    data = json.loads(out.read_text(encoding="utf-8"))
    cov = {r["id"]: r["status"] for r in data["specialist_coverage"]["modules"]}
    assert cov["backup_resilience"] == "ran"
    assert cov["ai_llm_mcp"] == "ran"
    assert data["backup_resilience"] and data["ai_llm_mcp"]
    assert data["specialist_coverage"]["summary"]["total"] == 29


def test_wave5_missing_paths_rejected(tmp_path):
    from app.cli import run_cli

    assert run_cli(["--backup-resilience", str(tmp_path / "nope.json"), "--quiet"]) == 1
    assert run_cli(["--ai-llm-mcp", str(tmp_path / "nope.json"), "--quiet"]) == 1


def test_mcp_list_specialist_lanes_includes_wave5():
    from app.mcp.server import _handle_list_specialist_lanes

    text = _handle_list_specialist_lanes({})
    assert "backup_resilience" in text
    assert "ai_llm_mcp" in text
    assert "28" in text


def test_groundtruth_wave5_ratchet():
    from tests.groundtruth_specialists import run_groundtruth

    scores = run_groundtruth()
    total_p = sum(s.planted for s in scores.values())
    total_f = sum(s.found for s in scores.values())
    total_fp = sum(s.clean_findings for s in scores.values())
    total_trap_fp = sum(s.trap_findings for s in scores.values())
    assert total_p > 482
    assert total_f == total_p, {m: s.missed for m, s in scores.items() if s.missed}
    assert total_fp == 0, {m: s.false_positives for m, s in scores.items() if s.false_positives}
    assert total_trap_fp == 0, {m: s.trap_false_positives for m, s in scores.items() if s.trap_false_positives}
    assert scores["backup_resilience"].planted >= 15
    assert scores["ai_llm_mcp"].planted >= 15
