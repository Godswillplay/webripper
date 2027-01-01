"""Wave 2 integration: 22 lanes (Wave 3 added sast_whitebox), CIEM/image
depth, credential rails.

Registry, CLI flags, specialist-only execution, universal-input keys,
MCP listing, check catalog, cross-lane chain and GT ratchet must agree
for saas_posture + iac (new) and cloud_ciem / container_image
(deepening cloud / container_k8s).
"""
from __future__ import annotations

import json

WAVE2 = ["saas_posture", "iac"]


def test_registry_has_22_lanes_including_wave2():
    from app.specialist_registry import SPECIALIST_MODULES, get_specialist

    assert len(SPECIALIST_MODULES) == 29  # Wave6 lanes + Wave7 counterfactual
    for lane in WAVE2:
        assert get_specialist(lane) is not None
    cloud = get_specialist("cloud")
    assert "cloud_ciem" in cloud.scanner_names
    assert "--cloud-ciem" in cloud.cli_flags
    cont = get_specialist("container_k8s")
    assert "container_image" in cont.scanner_names
    assert "--container-image" in cont.cli_flags


def test_wave2_cli_flags_and_settings_exist():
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


def test_catalog_covers_wave2():
    from app.check_catalog import list_checks
    from app.cloud_ciem import CHECK_IDS as CIEM
    from app.container_image import CHECK_IDS as IMG
    from app.iac import CHECK_IDS as IAC
    from app.saas_posture import CHECK_IDS as SAAS
    from app.iac_diff import CHECK_IDS as IAC_DIFF
    from app.binary_malware import CHECK_IDS as BINARY
    from app.binary_malware_diff import CHECK_IDS as BINARY_DIFF
    from app.saas_posture_diff import CHECK_IDS as SAAS_DIFF

    ids = {c.id for c in list_checks()}
    for group in (CIEM, IMG, SAAS, IAC):
        assert set(group) <= ids
    assert len(list_checks("saas_posture")) == len(SAAS) + len(SAAS_DIFF)  # Wave21 D4 diff checks
    assert len(list_checks("iac")) == len(IAC) + len(IAC_DIFF)  # Wave36 D4 diff checks
    assert len(list_checks("binary_malware")) == len(BINARY) + len(BINARY_DIFF)  # Wave37 D4 diff checks
    assert len(list_checks()) >= 1212  # Wave 3 catalog total


def test_wave2_specialist_only_cli_runs(tmp_path):
    from app.cli import run_cli

    cases = [
        ("--saas-posture", "saas.json",
         json.dumps({"sharing": {"anyone_with_link": True}}),
         "saas_posture"),
        ("--iac", "main.tf",
         'module "vpc" {\n  source = "git::https://example.com/vpc.git"\n}\n',
         "iac"),
        ("--cloud-ciem", "ciem.json",
         json.dumps({"aws": {"iam": {"users": [{
             "name": "alice", "policies": [{"name": "admin", "document": {
                 "Statement": [{"Effect": "Allow", "Action": "*",
                                "Resource": "*"}]}}]}]}}}),
         "cloud"),
        ("--container-image", "image.json",
         json.dumps({"config": {"User": "root",
                                "Env": ["AWS_SECRET_ACCESS_KEY=fakefakefake"]}}),
         "container_k8s"),
    ]
    for flag, filename, content, report_key in cases:
        src = tmp_path / filename
        src.write_text(content, encoding="utf-8")
        out = tmp_path / f"{report_key}-{filename}.json"
        rc = run_cli([flag, str(src), "--json", str(out), "--quiet"])
        assert rc in (0, 2), (flag, rc)
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data[report_key], f"{flag}: empty {report_key} section"
        cov = {r["id"]: r
               for r in data["specialist_coverage"]["modules"]}
        assert cov[report_key]["status"] == "ran", (flag, cov[report_key])
        assert data["specialist_coverage"]["summary"]["total"] == 29


def test_wave2_combined_specialists_all_run(tmp_path):
    from app.cli import run_cli

    saas = tmp_path / "saas.json"
    saas.write_text(json.dumps({"sharing": {"anyone_with_link": True}}),
                    encoding="utf-8")
    iac = tmp_path / "main.tf"
    iac.write_text('module "vpc" {\n  source = "git::https://x/y.git"\n}\n',
                   encoding="utf-8")
    out = tmp_path / "combined.json"
    rc = run_cli(["--saas-posture", str(saas), "--iac", str(iac),
                  "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    data = json.loads(out.read_text(encoding="utf-8"))
    cov = {r["id"]: r["status"]
           for r in data["specialist_coverage"]["modules"]}
    assert cov["saas_posture"] == "ran"
    assert cov["iac"] == "ran"


def test_mcp_list_specialist_lanes_includes_wave2():
    from app.mcp.server import _handle_list_specialist_lanes

    text = _handle_list_specialist_lanes({})
    assert "saas_posture" in text
    assert "iac" in text
    assert "27" in text


def test_universal_keys_wave2(tmp_path):
    from app.models import RipperSettings
    from app.universal import run_universal_lanes

    src = tmp_path / "universal.json"
    src.write_text(json.dumps({
        "saas_posture": {"sharing": {"anyone_with_link": True}},
        "iac": 'module "vpc" {\n  source = "git::https://x/y.git"\n}\n',
    }), encoding="utf-8")
    settings = RipperSettings(url="", authorized=True,
                              universal_input_file=str(src))
    out = run_universal_lanes(settings)
    names = {r.scanner_name for r in out.get("scan_results", [])}
    assert "saas_posture" in names
    assert "iac" in names


def test_cross_lane_chain_cicd_oidc_cloud_container():
    from app.correlator import correlate
    from app.models import Finding, Severity

    def f(cat, check, title):
        return Finding(severity=Severity.HIGH, category=cat, title=title,
                       description="", evidence=title,
                       confidence="LIKELY", tier="simulated",
                       metadata={"check_id": check, "tier": "simulated"})

    findings = [
        f("cicd_pipeline", "cicd_pipeline.oidc_subject_wildcard",
          "OIDC subject wildcard"),
        f("cloud_ciem", "cloud_ciem.aws_privesc_path",
          "Privilege escalation path"),
        f("container_image", "container_image.rbac_cluster_admin_path",
          "RBAC path to cluster-admin"),
    ]
    chains = correlate(findings)
    names = [c.name for c in chains]
    assert any("CI/CD" in n and "cloud" in n.lower() for n in names), names
    chain = [c for c in chains if "CI/CD" in c.name][0]
    assert len(chain.steps) == 3


def test_groundtruth_wave2_ratchet():
    from tests.groundtruth_specialists import run_groundtruth

    scores = run_groundtruth()
    total_p = sum(s.planted for s in scores.values())
    total_f = sum(s.found for s in scores.values())
    total_fp = sum(s.clean_findings for s in scores.values())
    total_trap_fp = sum(s.trap_findings for s in scores.values())
    assert total_p > 362, total_p  # Wave 3 GT ratchet (408)
    assert total_f == total_p, {
        m: s.missed for m, s in scores.items() if s.missed}
    assert total_fp == 0, {
        m: s.false_positives for m, s in scores.items() if s.false_positives}
    assert total_trap_fp == 0, {
        m: s.trap_false_positives for m, s in scores.items()
        if s.trap_false_positives}
    for lane in ("saas_posture", "iac"):
        assert scores[lane].planted >= 10, lane
