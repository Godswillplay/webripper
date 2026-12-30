"""Round 8 lane 2: cross-module specialist integration.

The specialist modules (22 since Wave 3: cloud .. sast_whitebox) must be described by one
registry and treated consistently by CLI, worker, scan plan and reports:
every lane has a CLI input, a report field, scan-plan accounting and a
coverage status (ran / skipped / no-input) in report data.  Multiple
specialist inputs without a target must all run, not silently drop all but
the first.
"""
from __future__ import annotations

import json

import pytest

EXPECTED_IDS = [
    "cloud", "mobile", "supply_chain", "network_ad", "container_k8s",
    "crypto_tls", "forensics", "iot_ot", "wireless", "osint_defense",
    "physical", "privacy", "web3", "database", "email_security",
    "identity_sso", "host_endpoint", "cicd_pipeline", "api_security",
    "saas_posture", "iac",  # Wave 2
    "sast_whitebox",  # Wave 3
    "network_infra",  # Wave 4
    "detection_soc",  # Wave 5
    "binary_malware",  # Wave 5
    "backup_resilience", "ai_llm_mcp",  # Wave 5
    "voip_uc",  # Wave 6
    "counterfactual",  # Wave 7 flagship
]


def test_registry_covers_all_specialist_modules():
    from app.specialist_registry import SPECIALIST_MODULES, get_specialist

    assert [m.id for m in SPECIALIST_MODULES] == EXPECTED_IDS
    for m in SPECIALIST_MODULES:
        assert m.title and m.module and m.entry_point and m.input_kind
        assert m.cli_flags, f"{m.id} has no CLI flag"
        assert m.report_field, f"{m.id} has no report field"
        assert m.scanner_names, f"{m.id} has no scanner name"
        assert get_specialist(m.id) is m
        # entry point actually exists on the named module
        import importlib
        mod = importlib.import_module(m.module)
        assert hasattr(mod, m.entry_point.split(".")[-1]), m.entry_point


def test_registry_cli_flags_exist_in_parser_and_settings():
    from app.cli import build_parser
    from app.models import RipperSettings
    from app.specialist_registry import SPECIALIST_MODULES

    parser_flags = {
        opt for action in build_parser()._actions
        for opt in action.option_strings if opt.startswith("--")
    }
    settings_fields = set(vars(RipperSettings()))
    for m in SPECIALIST_MODULES:
        for flag in m.cli_flags:
            assert flag in parser_flags, f"{m.id}: {flag} not in parser"
        for field_name in m.settings_fields:
            assert field_name in settings_fields, (
                f"{m.id}: settings field {field_name} missing")


def test_registry_scanner_names_valid_and_in_scan_plan():
    from app.cli import _VALID_SCANNERS
    from app.scan_plan import SCANNER_FAMILIES, get_scanner_family
    from app.specialist_registry import SPECIALIST_MODULES

    for m in SPECIALIST_MODULES:
        assert m.id in _VALID_SCANNERS, f"{m.id} not a valid --scanners name"
        for name in m.scanner_names:
            assert name in SCANNER_FAMILIES, f"{name} missing scan-plan family"
            assert get_scanner_family(name) != "other"
        for alias in m.aliases:
            assert alias in _VALID_SCANNERS, f"alias {alias} not valid"


def test_report_fields_exist_and_serialize_with_coverage():
    from app.models import ReconReport, ScanResult
    from app.specialist_registry import SPECIALIST_MODULES

    report = ReconReport(
        url="https://example.test",
        settings={"database_paths": ["db.conf"]},
        scan_results=[ScanResult(scanner_name="database", findings=[])],
    )
    for m in SPECIALIST_MODULES:
        assert hasattr(report, m.report_field), m.report_field
    data = report.to_dict()
    for m in SPECIALIST_MODULES:
        assert m.report_field in data, f"{m.report_field} not in report dict"
    cov = data["specialist_coverage"]
    by_id = {row["id"]: row for row in cov["modules"]}
    assert set(by_id) == set(EXPECTED_IDS)
    assert by_id["database"]["status"] == "ran"
    assert by_id["cloud"]["status"] == "no-input"
    assert cov["summary"]["ran"] == 1
    assert cov["summary"]["total"] == len(EXPECTED_IDS)


def test_coverage_skipped_when_input_provided_but_not_run():
    from app.models import ReconReport

    report = ReconReport(
        url="https://example.test",
        settings={"cloud_paths": ["posture.json"],
                  "active_scanners": ["web3"]},
        scan_results=[],
    )
    by_id = {r["id"]: r for r in report.to_dict()["specialist_coverage"]["modules"]}
    assert by_id["cloud"]["status"] == "skipped"
    assert by_id["web3"]["status"] == "skipped"
    assert by_id["mobile"]["status"] == "no-input"


def test_json_report_includes_all_specialist_fields_and_coverage():
    from app.models import ReconReport
    from app.report import generate_json_report
    from app.specialist_registry import SPECIALIST_MODULES

    data = json.loads(generate_json_report(ReconReport(url="https://x.test")))
    for m in SPECIALIST_MODULES:
        assert m.report_field in data, m.report_field
    assert data["specialist_coverage"]["summary"]["total"] == 29


@pytest.mark.parametrize("flag,filename,content,report_key,scanner", [
    ("--cloud", "posture.json",
     json.dumps({"aws": {"s3_buckets": [
         {"name": "b", "acl": "public-read"}]}}),
     "cloud", "cloud_posture"),
    ("--network-ad", "ad.json",
     json.dumps({"hosts": [{"host": "dc1", "smb": {
         "signing_required": False, "smbv1_enabled": True}}]}),
     "network_ad", "network_ad"),
    ("--crypto-tls", "tls.json",
     json.dumps({"protocols": ["TLSv1.0"], "ciphers": ["RC4-SHA"]}),
     "crypto_tls", "crypto_tls"),
])
def test_new_specialist_flags_run_without_target(
        tmp_path, flag, filename, content, report_key, scanner):
    from app.cli import run_cli

    src = tmp_path / filename
    src.write_text(content, encoding="utf-8")
    out = tmp_path / "report.json"
    rc = run_cli([flag, str(src), "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data[report_key], f"{report_key} section empty"
    assert scanner in [s["scanner_name"] for s in data["scans"]]
    by_id = {r["id"]: r for r in data["specialist_coverage"]["modules"]}
    assert by_id[report_key]["status"] == "ran"


def test_multiple_specialist_inputs_without_target_all_run(tmp_path):
    """Regression: --database + --physical used to run only the first lane."""
    from app.cli import run_cli

    db = tmp_path / "db.conf"
    db.write_text("bind-address = 0.0.0.0\nrequirepass =\n", encoding="utf-8")
    phys = tmp_path / "badge.txt"
    phys.write_text("badge cloning: mifare classic in use\n", encoding="utf-8")
    out = tmp_path / "report.json"
    rc = run_cli(["--database", str(db), "--physical", str(phys),
                  "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    data = json.loads(out.read_text(encoding="utf-8"))
    names = [s["scanner_name"] for s in data["scans"]]
    assert "database" in names and "physical" in names
    assert data["database"] and data["physical"]
    by_id = {r["id"]: r for r in data["specialist_coverage"]["modules"]}
    assert by_id["database"]["status"] == "ran"
    assert by_id["physical"]["status"] == "ran"
    assert by_id["cloud"]["status"] == "no-input"
