"""Wave 0+1 integration: 22 lanes wired (Wave 2 added saas_posture + iac,
Wave 3 added sast_whitebox) end to end.

Registry, CLI flags, specialist-only execution, worker dispatch,
universal-input keys, MCP listing, check catalog and check-level
coverage must all agree for the four Wave 1 lanes (identity_sso,
host_endpoint, cicd_pipeline, api_security promotion).
"""
from __future__ import annotations

import json

WAVE1 = ["identity_sso", "host_endpoint", "cicd_pipeline", "api_security"]


def test_registry_has_19_lanes_including_wave1():
    from app.specialist_registry import SPECIALIST_MODULES, get_specialist

    assert len(SPECIALIST_MODULES) == 25  # Wave 5: +backup_resilience, ai_llm_mcp
    assert len(SPECIALIST_MODULES) == 25
    for lane in WAVE1:
        assert get_specialist(lane) is not None


def test_wave1_cli_flags_and_settings_exist():
    from app.cli import build_parser
    from app.models import RipperSettings
    from app.specialist_registry import get_specialist

    parser_flags = {
        opt for action in build_parser()._actions
        for opt in action.option_strings if opt.startswith("--")
    }
    settings_fields = set(vars(RipperSettings()))
    for lane in WAVE1:
        module = get_specialist(lane)
        for flag in module.cli_flags:
            assert flag in parser_flags, f"{lane}: {flag}"
        for field_name in module.settings_fields:
            assert field_name in settings_fields, f"{lane}: {field_name}"


def test_checks_list_subcommand(capsys):
    from app.cli import run_cli

    assert run_cli(["checks", "list", "--lane", "identity_sso"]) == 0
    out = capsys.readouterr().out
    assert "identity_sso." in out
    assert run_cli(["checks", "list", "--lane", "nope"]) == 1
    assert run_cli(["checks", "bogus"]) == 1


def test_catalog_covers_wave1_and_network_ad():
    from app.check_catalog import list_checks

    lanes = {c.lane for c in list_checks()}
    for lane in WAVE1 + ["network_ad"]:
        assert lane in lanes
        assert len(list_checks(lane)) >= 19
    assert len(list_checks()) >= 900


def test_wave1_specialist_only_cli_runs(tmp_path):
    from app.cli import run_cli

    cases = [
        ("--identity-sso", "idp.json",
         json.dumps({"legacyAuthEnabled": True}),
         "identity_sso"),
        ("--host-endpoint", "host.txt",
         "PermitRootLogin yes\nPasswordAuthentication yes\n",
         "host_endpoint"),
        ("--cicd-pipeline", "ci.yml",
         "name: ci\non: pull_request_target\njobs:\n  b:\n"
         "    runs-on: ubuntu-latest\n    steps:\n"
         "      - uses: actions/checkout@v4\n"
         "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
         "cicd_pipeline"),
        ("--api-security-paths", "openapi.json",
         json.dumps({"openapi": "3.0.0", "paths": {"/admin/users": {
             "delete": {"security": [], "responses": {"200": {
                 "description": "ok"}}}}}}),
         "api_security"),
    ]
    for flag, filename, content, report_key in cases:
        src = tmp_path / filename
        src.write_text(content, encoding="utf-8")
        out = tmp_path / f"{report_key}.json"
        rc = run_cli([flag, str(src), "--json", str(out), "--quiet"])
        assert rc in (0, 2), (flag, rc)
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data[report_key], f"{flag}: empty {report_key} section"
        cov = {r["id"]: r
               for r in data["specialist_coverage"]["modules"]}
        assert cov[report_key]["status"] == "ran"
        assert cov[report_key]["checks_total"] >= 19
        assert data["specialist_coverage"]["summary"]["total"] == 25


def test_wave1_combined_specialists_all_run(tmp_path):
    from app.cli import run_cli

    idp = tmp_path / "idp.json"
    idp.write_text(json.dumps({"legacyAuthEnabled": True}),
                   encoding="utf-8")
    host = tmp_path / "host.txt"
    host.write_text("PermitRootLogin yes\n", encoding="utf-8")
    out = tmp_path / "combined.json"
    rc = run_cli(["--identity-sso", str(idp), "--host-endpoint",
                  str(host), "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    data = json.loads(out.read_text(encoding="utf-8"))
    cov = {r["id"]: r["status"]
           for r in data["specialist_coverage"]["modules"]}
    assert cov["identity_sso"] == "ran"
    assert cov["host_endpoint"] == "ran"


def test_mcp_list_specialist_lanes_includes_wave1_and_catalog():
    from app.mcp.server import _handle_list_specialist_lanes

    text = _handle_list_specialist_lanes({})
    for lane in WAVE1:
        assert lane in text
    assert "catalog checks:" in text


def test_universal_input_wave1_keys():
    from app.models import RipperSettings
    from app.universal import run_universal_lanes

    settings = RipperSettings(mode="audit")
    settings._universal_data = {
        "identity_sso": {"legacyAuthEnabled": True},
        "host_endpoint": "PermitRootLogin yes\n",
    }
    # run_universal_lanes reads the input file; exercise via file instead
    import tempfile, os
    with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False) as fh:
        json.dump({"identity_sso": {"legacyAuthEnabled": True},
                   "host_endpoint": "PermitRootLogin yes\n"}, fh)
        path = fh.name
    try:
        settings.universal_input_file = path
        result = run_universal_lanes(settings)
    finally:
        os.unlink(path)
    names = {sr.scanner_name for sr in result.get("scan_results", [])}
    assert "identity_sso" in names
    assert "host_endpoint" in names
