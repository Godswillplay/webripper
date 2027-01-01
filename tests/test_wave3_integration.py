"""Wave 3 integration: 22 lanes, sast_whitebox new, mobile/web3/
database/supply_chain depth.

Registry, CLI flags, specialist-only execution, universal-input keys,
MCP listing, check catalog, coverage accounting and the GT ratchet
must agree for sast_whitebox (new) and the four deepened lanes.
"""
from __future__ import annotations

import json

VULN_PY = (
    "from flask import request\n"
    "import os, sqlite3\n"
    "def view():\n"
    "    name = request.args.get('name')\n"
    "    q = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n"
    "    sqlite3.connect('db').execute(q)\n"
    "    os.system('ping ' + name)\n"
    "    return 'ok'\n"
)


def test_registry_has_22_lanes_including_sast_whitebox():
    from app.specialist_registry import (SPECIALIST_MODULES,
                                         get_specialist,
                                         resolve_specialist_name)

    assert len(SPECIALIST_MODULES) == 29  # Wave6 lanes + Wave7 counterfactual
    sast = get_specialist("sast_whitebox")
    assert sast is not None
    assert sast.module == "app.sast_whitebox"
    assert sast.entry_point == "SastWhiteboxScanner"
    assert sast.cli_flags == ("--sast", "--sast-whitebox")
    assert sast.settings_fields == ("sast_whitebox_paths",)
    assert sast.report_field == "sast_whitebox"
    assert sast.scanner_names == ("sast_whitebox",)
    assert sast.universal_keys == ("sast_whitebox", "sast")
    assert resolve_specialist_name("sast") == "sast_whitebox"
    assert resolve_specialist_name("sast-whitebox") == "sast_whitebox"
    # "whitebox" stays the --source-dir scanner, not a sast alias.
    assert resolve_specialist_name("whitebox") is None
    for lane in ("mobile", "web3", "database", "supply_chain"):
        assert "Wave 3" in get_specialist(lane).input_kind, lane
    supply = get_specialist("supply_chain")
    assert "--supply-source-dir" in supply.cli_flags
    assert "--supply-metadata" in supply.cli_flags


def test_wave3_cli_flags_and_settings_exist_all_lanes():
    from app.cli import build_parser
    from app.models import RipperSettings
    from app.specialist_registry import SPECIALIST_MODULES

    parser_flags = {
        opt for action in build_parser()._actions
        for opt in action.option_strings if opt.startswith("--")
    }
    settings_fields = set(vars(RipperSettings()))
    for module in SPECIALIST_MODULES:
        for flag in module.cli_flags:
            assert flag in parser_flags, f"{module.id}: {flag}"
        for field_name in module.settings_fields:
            assert field_name in settings_fields, (
                f"{module.id}: {field_name}")
    settings = RipperSettings(sast_whitebox_paths=["src"])
    assert settings.to_dict()["sast_whitebox_paths"] == ["src"]


def test_catalog_covers_wave3():
    from app.check_catalog import list_checks
    from app.database import CHECK_IDS as DB
    from app.mobile_deep import CHECK_IDS as MOBILE_DEEP
    from app.mobile_diff import CHECK_IDS as MOBILE_DIFF
    MOBILE = MOBILE_DEEP + MOBILE_DIFF  # Wave13 D4 discovery/diff
    from app.sast_whitebox import CHECK_IDS as SAST_ENGINE
    from app.sast_whitebox_diff import CHECK_IDS as SAST_DIFF
    SAST = SAST_ENGINE + SAST_DIFF  # Wave19 D4 discovery/diff
    from app.supply_chain import CHECK_IDS as SUPPLY
    from app.web3 import CHECK_IDS as WEB3_BASE
    from app.web3_diff import CHECK_IDS as WEB3_DIFF
    WEB3 = WEB3_BASE + WEB3_DIFF  # Wave34 D4 discovery/diff

    ids = {c.id for c in list_checks()}
    for group in (SAST, MOBILE, WEB3, DB, SUPPLY):
        assert set(group) <= ids
    assert len(list_checks("sast_whitebox")) == len(SAST)
    assert len(list_checks("mobile")) == len(MOBILE)
    assert len(list_checks("web3")) == len(WEB3)
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)


def test_sast_specialist_only_cli_run(tmp_path):
    from app.cli import run_cli

    src = tmp_path / "app.py"
    src.write_text(VULN_PY, encoding="utf-8")
    out = tmp_path / "sast.json"
    rc = run_cli(["--sast", str(src), "--json", str(out), "--quiet"])
    assert rc in (0, 2), rc
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["sast_whitebox"], "empty sast_whitebox section"
    cov = {r["id"]: r for r in data["specialist_coverage"]["modules"]}
    assert cov["sast_whitebox"]["status"] == "ran"
    assert cov["sast_whitebox"]["checks_total"] == 62  # Wave19 sast D4 (+42)
    assert cov["sast_whitebox"]["checks_fired"] >= 2
    assert data["specialist_coverage"]["summary"]["total"] == 29
    check_ids = {
        f["metadata"]["check_id"]
        for scan in data["scans"] for f in scan["findings"]
        if f.get("metadata", {}).get("check_id")}
    assert "sast.sql_injection_taint" in check_ids


def test_sast_combined_with_other_specialist(tmp_path):
    from app.cli import run_cli

    src = tmp_path / "app.py"
    src.write_text(VULN_PY, encoding="utf-8")
    iac = tmp_path / "main.tf"
    iac.write_text('module "vpc" {\n  source = "git::https://x/y.git"\n}\n',
                   encoding="utf-8")
    out = tmp_path / "combined.json"
    rc = run_cli(["--sast-whitebox", str(src), "--iac", str(iac),
                  "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    data = json.loads(out.read_text(encoding="utf-8"))
    cov = {r["id"]: r["status"]
           for r in data["specialist_coverage"]["modules"]}
    assert cov["sast_whitebox"] == "ran"
    assert cov["iac"] == "ran"
    assert data["sast_whitebox"] and data["iac"]


def test_sast_missing_path_rejected(tmp_path):
    from app.cli import run_cli

    rc = run_cli(["--sast", str(tmp_path / "nope.py"), "--quiet"])
    assert rc == 1


def test_supply_source_and_metadata_cli_run(tmp_path):
    from app.cli import run_cli

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text(
        "acme-http==2.19.0 --hash=sha256:" + "a" * 64 + "\n",
        encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.py").write_text(
        "import acme_http\nacme_http.get('https://example.invalid')\n",
        encoding="utf-8")
    meta = tmp_path / "package-metadata.json"
    meta.write_text(json.dumps([{
        "ecosystem": "npm", "name": "left-pad", "version": "1.3.0",
        "maintainers": [{"name": "a"}, {"name": "b"}], "license": "MIT",
        "attestation_expected": True}]), encoding="utf-8")
    out = tmp_path / "supply.json"
    rc = run_cli(["--supply-chain-dir", str(proj),
                  "--supply-source-dir", str(src),
                  "--supply-metadata", str(meta),
                  "--json", str(out), "--quiet"])
    assert rc in (0, 2), rc
    data = json.loads(out.read_text(encoding="utf-8"))
    kinds = {f["metadata"].get("check_id") or f["metadata"].get("kind")
             for f in data["findings"]}
    assert "supply_chain.npm_provenance_missing" in kinds
    assert "reachability" in data["supply_chain"]


def test_mcp_list_specialist_lanes_includes_wave3():
    from app.mcp.server import _handle_list_specialist_lanes

    text = _handle_list_specialist_lanes({})
    assert "sast_whitebox" in text
    assert "--sast" in text
    assert "27" in text


def test_universal_sast_key(tmp_path):
    from app.models import RipperSettings
    from app.universal import run_universal_lanes

    for key in ("sast_whitebox", "sast"):
        src = tmp_path / f"universal-{key}.json"
        src.write_text(json.dumps({key: {"app.py": VULN_PY}}),
                       encoding="utf-8")
        settings = RipperSettings(url="", authorized=True,
                                  universal_input_file=str(src))
        out = run_universal_lanes(settings)
        names = {r.scanner_name for r in out.get("scan_results", [])}
        assert "sast_whitebox" in names, key


def test_scan_plan_family_and_coverage_accounting():
    from app.models import ReconReport, ScanResult
    from app.scan_plan import get_scanner_family
    from app.specialist_registry import build_specialist_coverage

    assert get_scanner_family("sast_whitebox") == "passive"
    report = ReconReport(scan_results=[
        ScanResult(scanner_name="sast_whitebox", findings=[])])
    cov = build_specialist_coverage(
        report, settings={"sast_whitebox_paths": ["src"]})
    rows = {r["id"]: r for r in cov["modules"]}
    assert len(rows) == 29
    assert rows["sast_whitebox"]["status"] == "ran"
    assert rows["sast_whitebox"]["checks_total"] == 62  # Wave19 sast D4 (+42)
    assert cov["summary"]["total"] == 29


def test_groundtruth_wave3_ratchet():
    from tests.groundtruth_specialists import run_groundtruth

    scores = run_groundtruth()
    total_p = sum(s.planted for s in scores.values())
    total_f = sum(s.found for s in scores.values())
    total_fp = sum(s.clean_findings for s in scores.values())
    total_trap_fp = sum(s.trap_findings for s in scores.values())
    assert total_p == 2850  # Wave38 backup_resilience D4 (+78)
    assert total_f == total_p, {
        m: s.missed for m, s in scores.items() if s.missed}
    assert total_fp == 0
    assert total_trap_fp == 0, {
        m: s.trap_false_positives for m, s in scores.items()
        if s.trap_false_positives}
    assert scores["sast_whitebox"].planted >= 10
