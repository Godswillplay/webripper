"""Wave 5: detection_soc specialist lane tests.

Covers all 28 checks (detection coverage mapping, rule quality, alert tuning),
clean control, trap cases, standalone rule/alert formats (Sigma YAML, JSONL,
YARA, SPL/KQL text), redaction, determinism, bounded ingest, report section,
cross-lane correlator chain, and registry/CLI/catalog/MCP/universal parity.
"""
from __future__ import annotations

import json
from datetime import date

import pytest

EXPECTED_CHECK_IDS = (
    # Group A — Detection coverage mapping (7)
    "detection_soc.attck_tactic_gap",
    "detection_soc.attck_required_technique_uncovered",
    "detection_soc.attck_unmapped_rules",
    "detection_soc.logsource_blind_spot",
    "detection_soc.logsource_high_drop_rate",
    "detection_soc.logsource_short_retention",
    "detection_soc.logsource_ingest_lag",
    # Group B — Rule quality & hygiene (11)
    "detection_soc.rule_overly_broad_match",
    "detection_soc.rule_missing_condition",
    "detection_soc.rule_invalid_condition_ref",
    "detection_soc.rule_disabled_critical_coverage",
    "detection_soc.rule_experimental_in_prod",
    "detection_soc.rule_missing_metadata",
    "detection_soc.rule_missing_fp_guidance",
    "detection_soc.rule_duplicate_logic",
    "detection_soc.rule_unbounded_regex",
    "detection_soc.rule_missing_time_window",
    "detection_soc.rule_untested_or_failing",
    # Group C — Alert tuning, noise & SOC ops (10)
    "detection_soc.alert_high_fp_rate",
    "detection_soc.alert_storm_noise",
    "detection_soc.alert_no_dedup_burst",
    "detection_soc.alert_unactioned_backlog",
    "detection_soc.alert_missing_severity_or_routing",
    "detection_soc.suppression_overbroad",
    "detection_soc.suppression_expired_or_unowned",
    "detection_soc.alert_auto_close_risk",
    "detection_soc.pipeline_missing_heartbeat",
    "detection_soc.rule_stale_unreviewed",
)

REF_DATE = date(2026, 12, 30)


def _check_ids(findings) -> set[str]:
    return {
        f.metadata.get("check_id", "")
        for f in findings
        if isinstance(f.metadata, dict) and f.metadata.get("check_id")
    }


def _planted_structured() -> dict:
    """Rich synthetic payload exercising every detection_soc check."""
    return {
        "reference_date": "2026-12-30",
        "complete": True,
        "required_techniques": ["T1059.001", "T1003.001", "T1048"],
        "soc_config": {
            "complete": True,
            "retention_days": 30,
            "ingest_lag_minutes": 95,
            "dropped_events": 1200,
            "total_events": 10000,
            "heartbeat_enabled": False,
            "rule_version_control": False,
            "ci_validation": False,
            "dedup_enabled": False,
            "auto_close_high_alerts": True,
        },
        "log_sources": [
            {
                "name": "win_powershell",
                "category": "process_creation",
                "product": "windows",
                "enabled": True,
                "ingesting": True,
                "last_event_age_hours": 1,
                "retention_days": 30,
                "drop_rate": 0.12,
                "ingest_lag_minutes": 95,
            },
            {
                "name": "linux_auditd",
                "category": "process_creation",
                "product": "linux",
                "enabled": False,
                "ingesting": False,
                "last_event_age_hours": 72,
                "retention_days": 180,
                "drop_rate": 0.0,
            },
        ],
        "rules": [
            # Mapped, fresh, good rule covering T1059.001
            {
                "id": "soc-001",
                "title": "Suspicious Encoded PowerShell",
                "status": "stable",
                "level": "high",
                "enabled": True,
                "author": "det-eng",
                "description": "Detects encoded PowerShell commands.",
                "date": "2026-08-01",
                "modified": "2026-11-01",
                "logsource": {"category": "process_creation", "product": "windows"},
                "detection": {
                    "selection": {"CommandLine|contains": "-enc"},
                    "condition": "selection",
                },
                "tags": ["attack.execution", "attack.t1059.001"],
                "falsepositives": ["Legitimate deployment scripts"],
                "routing": "tier1-queue",
                "playbook": "PB-101",
            },
            # Duplicate logic of soc-001
            {
                "id": "soc-002",
                "title": "Encoded PS Duplicate",
                "status": "stable",
                "level": "high",
                "enabled": True,
                "author": "det-eng",
                "description": "Duplicate encoded PowerShell rule.",
                "date": "2026-08-01",
                "modified": "2026-11-01",
                "logsource": {"category": "process_creation", "product": "windows"},
                "detection": {
                    "selection": {"CommandLine|contains": "-enc"},
                    "condition": "selection",
                },
                "tags": ["attack.execution", "attack.t1059.001"],
                "falsepositives": ["Deploy scripts"],
                "routing": "tier1-queue",
            },
            # Overly broad + missing metadata + unmapped + missing fp
            {
                "id": "",
                "title": "Wildcard Everything",
                "query": "index=* | search *",
                "status": "experimental",
                "level": "high",
                "enabled": True,
                "alerting": True,
            },
            # Missing condition
            {
                "id": "soc-004",
                "title": "No Condition Rule",
                "status": "stable",
                "level": "medium",
                "enabled": True,
                "author": "det-eng",
                "description": "Missing condition block.",
                "date": "2026-10-01",
                "logsource": {"category": "process_creation", "product": "linux"},
                "detection": {
                    "selection": {"Image|endswith": "/curl"},
                },
                "tags": ["attack.command_and_control", "attack.t1105"],
                "falsepositives": ["Health checks"],
                "routing": "tier2-queue",
            },
            # Invalid condition reference
            {
                "id": "soc-005",
                "title": "Broken Filter Reference",
                "status": "stable",
                "level": "high",
                "enabled": True,
                "author": "det-eng",
                "description": "Condition references missing filter.",
                "date": "2026-10-01",
                "logsource": {"category": "process_creation", "product": "windows"},
                "detection": {
                    "selection": {"Image|endswith": "\\cmd.exe"},
                    "condition": "selection and not missing_filter",
                },
                "tags": ["attack.execution", "attack.t1059.003"],
                "falsepositives": ["Admin consoles"],
                "routing": "tier1-queue",
            },
            # Disabled critical coverage rule
            {
                "id": "soc-006",
                "title": "LSASS Memory Dump",
                "status": "deprecated",
                "level": "critical",
                "enabled": False,
                "author": "det-eng",
                "description": "Detects credential dumping from LSASS.",
                "date": "2024-01-10",
                "logsource": {"category": "process_creation", "product": "windows"},
                "detection": {
                    "selection": {"TargetImage|endswith": "\\lsass.exe"},
                    "condition": "selection",
                },
                "tags": ["attack.credential_access", "attack.t1003.001"],
                "falsepositives": ["EDR sensors"],
                "routing": "tier2-queue",
            },
            # Unbounded regex + stale + missing time window on correlation rule + auto_close
            {
                "id": "soc-007",
                "title": "Brute Force Regex Correlation",
                "status": "stable",
                "level": "high",
                "enabled": True,
                "type": "correlation",
                "author": "det-eng",
                "description": "Detects brute force spikes.",
                "date": "2024-01-01",
                "modified": "2024-02-01",
                "logsource": {"category": "process_creation", "product": "windows"},
                "detection": {
                    "selection": {"CommandLine|re": "(a+)+b"},
                    "condition": "selection | count() by user > 5",
                },
                "tags": ["attack.credential_access", "attack.t1110"],
                "falsepositives": ["Password typo"],
                "auto_close": True,
            },
            # Rule with failing unit test and secret token to test redaction
            {
                "id": "soc-008",
                "title": "API Token Abuse",
                "status": "stable",
                "level": "high",
                "enabled": True,
                "author": "det-eng",
                "description": "Detects api_key=SuperSecretSocToken99999 usage.",
                "date": "2026-09-01",
                "logsource": {"category": "process_creation", "product": "windows"},
                "detection": {
                    "selection": {"CommandLine|contains": "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef1234.sig9999"},
                    "condition": "selection",
                },
                "tags": ["attack.initial_access", "attack.t1078"],
                "falsepositives": ["CI runners"],
                "routing": "tier1-queue",
            },
        ],
        "rule_tests": [
            {
                "rule_id": "soc-008",
                "passed": False,
                "true_positive_hit": False,
                "false_positive_hit": True,
            }
        ],
        "alerts": [
            # 60 noisy FP alerts for soc-001 -> high FP + storm + no-dedup burst + unactioned
            *[
                {
                    "id": f"al-{i}",
                    "rule_id": "soc-001",
                    "severity": "high",
                    "timestamp": f"2026-12-30T10:{(i % 4):02d}:{(i % 50):02d}Z",
                    "host": "web-01",
                    "user": "svc-app",
                    "status": "open" if i < 40 else "closed",
                    "disposition": "false_positive" if i >= 40 and i < 55 else (
                        "true_positive" if i >= 55 else ""
                    ),
                    "age_minutes": 180 if i < 40 else 10,
                }
                for i in range(60)
            ],
            # Alert missing severity/routing
            {
                "id": "al-orphan",
                "rule_id": "soc-003",
                "timestamp": "2026-12-30T11:00:00Z",
                "status": "open",
            },
        ],
        "suppressions": [
            {
                "id": "sup-1",
                "rule_id": "*",
                "match": {"host": "*", "user": "*"},
                "reason": "temp",
                "owner": "",
            },
            {
                "id": "sup-2",
                "rule_id": "soc-001",
                "match": {"host": "db-01"},
                "reason": "maintenance window",
                "owner": "alice@example.com",
                "expires_at": "2025-01-01",
            },
        ],
    }


def _clean_structured() -> dict:
    """Hardened clean control covering core tactics with zero findings."""
    core_tactics = [
        ("t1190", "initial_access"),
        ("t1059.001", "execution"),
        ("t1547.001", "persistence"),
        ("t1548", "privilege_escalation"),
        ("t1027", "defense_evasion"),
        ("t1003.001", "credential_access"),
        ("t1087", "discovery"),
        ("t1021", "lateral_movement"),
        ("t1119", "collection"),
        ("t1071", "command_and_control"),
        ("t1041", "exfiltration"),
        ("t1486", "impact"),
    ]
    rules = [
        {
            "id": f"clean-{idx:03d}",
            "title": f"Hardened Rule {tactic}",
            "status": "stable",
            "level": "high",
            "enabled": True,
            "author": "soc-eng",
            "description": f"Detects {tactic} technique {tech}.",
            "date": "2026-08-01",
            "modified": "2026-11-15",
            "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {
                "selection": {
                    "Image|endswith": f"\\tool_{idx}.exe",
                    "CommandLine|contains": f"--flag-{idx}",
                },
                "condition": "selection",
            },
            "tags": [f"attack.{tactic}", f"attack.{tech}"],
            "falsepositives": ["Approved admin tooling"],
            "routing": "tier1-queue",
            "playbook": f"PB-{idx:03d}",
        }
        for idx, (tech, tactic) in enumerate(core_tactics, start=1)
    ]
    return {
        "reference_date": "2026-12-30",
        "complete": True,
        "required_techniques": ["T1059.001", "T1003.001"],
        "soc_config": {
            "complete": True,
            "retention_days": 365,
            "ingest_lag_minutes": 5,
            "dropped_events": 0,
            "total_events": 50000,
            "heartbeat_enabled": True,
            "rule_version_control": True,
            "ci_validation": True,
            "dedup_enabled": True,
            "auto_close_high_alerts": False,
        },
        "log_sources": [
            {
                "name": "win_sysmon",
                "category": "process_creation",
                "product": "windows",
                "enabled": True,
                "ingesting": True,
                "last_event_age_hours": 0.2,
                "retention_days": 365,
                "drop_rate": 0.0,
                "ingest_lag_minutes": 5,
            }
        ],
        "rules": rules,
        "rule_tests": [
            {
                "rule_id": r["id"],
                "passed": True,
                "true_positive_hit": True,
                "false_positive_hit": False,
            }
            for r in rules
        ],
        "alerts": [
            {
                "id": f"c-al-{i}",
                "rule_id": rules[i % len(rules)]["id"],
                "severity": "high",
                "timestamp": f"2026-12-30T0{i}:00:00Z",
                "host": f"host-{i}",
                "user": f"user-{i}",
                "status": "closed",
                "disposition": "true_positive",
                "routing": "tier1-queue",
                "ticket": f"INC-{100 + i}",
                "age_minutes": 15,
            }
            for i in range(6)
        ],
        "suppressions": [
            {
                "id": "sup-clean",
                "rule_id": "clean-001",
                "match": {"host": "jumpbox-01", "process": "C:\\Tools\\deploy.exe"},
                "reason": "CHG-12345 scheduled deployment runner",
                "owner": "platform-team",
                "expires_at": "2027-06-30",
            }
        ],
    }


def test_planted_fires_all_28_checks_and_never_verified():
    from app.detection_soc import CHECK_IDS, analyze_detection_soc

    assert tuple(CHECK_IDS) == EXPECTED_CHECK_IDS
    res = analyze_detection_soc(_planted_structured(), source="soc.json")
    found = _check_ids(res.findings)
    missing = set(EXPECTED_CHECK_IDS) - found
    assert not missing, f"missing checks: {sorted(missing)}"
    for f in res.findings:
        assert f.confidence != "VERIFIED", f"provided data claimed VERIFIED: {f}"
        assert f.tier in ("observed", "simulated"), f"bad tier: {f.tier}"
        assert f.category == "detection_soc"
    assert res.coverage["coverage_ratio"] < 1.0
    assert "T1048" in res.coverage["uncovered_techniques"]
    assert res.rule_quality["failing_tests"] >= 1
    assert res.alert_tuning["overall_fp_rate"] >= 0.5
    assert res.log_sources["blind_spots"] >= 1
    assert res.suppressions["overbroad"] >= 1


def test_clean_control_zero_non_info_findings():
    from app.detection_soc import analyze_detection_soc

    res = analyze_detection_soc(_clean_structured(), source="clean.json")
    non_info = [f for f in res.findings if f.severity.name != "INFO"]
    assert non_info == [], [(f.metadata.get("check_id"), f.title) for f in non_info]
    assert res.coverage["coverage_ratio"] == 1.0
    assert res.rule_quality["quality_score"] >= 90


@pytest.mark.parametrize("name,payload", [
    ("scoped_wildcard_prefix", {
        "reference_date": "2026-12-30",
        "rules": [{
            "id": "trap-1",
            "title": "System32 Script Launch",
            "status": "stable",
            "level": "medium",
            "enabled": True,
            "author": "soc",
            "description": "Detects script launch from System32.",
            "date": "2026-10-01",
            "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {
                "selection": {
                    "Image|endswith": "C:\\Windows\\System32\\*.exe",
                    "CommandLine|contains": "downloadstring",
                },
                "filter_admin": {"User": "DOMAIN\\svc_patch"},
                "condition": "selection and not filter_admin",
            },
            "tags": ["attack.execution", "attack.t1059.001"],
            "falsepositives": ["Approved patch script"],
            "routing": "tier1-queue",
        }],
    }),
    ("disabled_informational_rule", {
        "reference_date": "2026-12-30",
        "rules": [{
            "id": "trap-2",
            "title": "Informational Test Stub",
            "status": "test",
            "level": "informational",
            "enabled": False,
            "alerting": False,
            "author": "soc",
            "description": "Draft rule.",
            "date": "2026-10-01",
            "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {
                "selection": {"CommandLine|contains": "whoami"},
                "condition": "selection",
            },
            "tags": ["attack.discovery", "attack.t1033"],
            "falsepositives": ["Admins"],
        }],
    }),
    ("high_volume_true_positives", {
        "reference_date": "2026-12-30",
        "alerts": [
            {
                "id": f"tp-{i}",
                "rule_id": "clean-tp",
                "severity": "high",
                "timestamp": f"2026-12-30T0{i % 9}:{(i * 7) % 60:02d}:00Z",
                "host": f"srv-{i}",
                "user": f"u-{i}",
                "status": "closed",
                "disposition": "false_positive" if i == 0 else "true_positive",
                "routing": "tier1-queue",
                "ticket": f"INC-{i}",
            }
            for i in range(10)
        ],
    }),
    ("simple_alternation_regex", {
        "reference_date": "2026-12-30",
        "rules": [{
            "id": "trap-re",
            "title": "Safe Alternation Regex",
            "status": "stable",
            "level": "medium",
            "enabled": True,
            "author": "soc",
            "description": "Simple non-nested regex.",
            "date": "2026-10-01",
            "logsource": {"category": "process_creation", "product": "linux"},
            "detection": {
                "selection": {"CommandLine|re": r"\b(curl|wget)\s+https?://[a-z0-9.-]+"},
                "condition": "selection",
            },
            "tags": ["attack.command_and_control", "attack.t1105"],
            "falsepositives": ["Updates"],
            "routing": "tier1-queue",
        }],
    }),
    ("scoped_future_suppression", {
        "reference_date": "2026-12-30",
        "suppressions": [{
            "id": "sup-ok",
            "rule_id": "soc-099",
            "match": {"host": "build-01", "user": "ci-bot"},
            "reason": "CHG-888 approved build runner",
            "owner": "secops-lead",
            "expires_at": "2028-01-01",
        }],
    }),
])
def test_trap_cases_produce_no_medium_or_higher(name, payload):
    from app.detection_soc import analyze_detection_soc

    res = analyze_detection_soc(payload, source=f"trap-{name}.json")
    bad = [f for f in res.findings if f.severity.name in ("MEDIUM", "HIGH", "CRITICAL")]
    assert bad == [], f"{name}: {[(f.severity.name, f.metadata.get('check_id'), f.title) for f in bad]}"


def test_standalone_formats_sigma_jsonl_yara_spl():
    from app.detection_soc import analyze_detection_soc

    sigma_yaml = (
        "title: Broken Sigma One\n"
        "status: experimental\n"
        "level: high\n"
        "logsource:\n"
        "  category: process_creation\n"
        "  product: windows\n"
        "detection:\n"
        "  selection:\n"
        "    CommandLine|contains: '*'\n"
        "  condition: selection and not missing_flt\n"
        "---\n"
        "title: Second Sigma Two\n"
        "id: sig-2\n"
        "level: medium\n"
        "logsource:\n"
        "  category: network_connection\n"
        "  product: linux\n"
        "detection:\n"
        "  selection:\n"
        "    DestinationPort: 4444\n"
        "  condition: selection\n"
    )
    res_s = analyze_detection_soc(sigma_yaml, source="rules.yml")
    ids_s = _check_ids(res_s.findings)
    assert "detection_soc.rule_invalid_condition_ref" in ids_s
    assert "detection_soc.rule_overly_broad_match" in ids_s
    assert res_s.summary["rules"] == 2

    jsonl = "\n".join(json.dumps({
        "id": f"j-{i}",
        "rule_id": "noisy-rule",
        "severity": "high",
        "host": "app-01",
        "timestamp": f"2026-12-30T12:00:{i:02d}Z",
        "status": "closed" if i < 6 else "open",
        "disposition": "false_positive" if i < 6 else "",
    }) for i in range(8))
    res_j = analyze_detection_soc(jsonl, source="alerts.jsonl")
    ids_j = _check_ids(res_j.findings)
    assert "detection_soc.alert_high_fp_rate" in ids_j
    assert "detection_soc.alert_no_dedup_burst" in ids_j

    yara = (
        'rule BroadYara {\n'
        '  meta:\n'
        '    author = "soc"\n'
        '    description = "Overbroad sample"\n'
        '  strings:\n'
        '    $a = /(x+)+y/\n'
        '  condition:\n'
        '    true\n'
        '}\n'
    )
    res_y = analyze_detection_soc(yara, source="sample.yar")
    ids_y = _check_ids(res_y.findings)
    assert "detection_soc.rule_overly_broad_match" in ids_y
    assert "detection_soc.rule_unbounded_regex" in ids_y

    spl = "index=* | search * | where true\n"
    res_spl = analyze_detection_soc(spl, source="search.spl")
    assert "detection_soc.rule_overly_broad_match" in _check_ids(res_spl.findings)


def test_redaction_and_determinism_and_malformed_ingest():
    from app.detection_soc import analyze_detection_soc

    payload = _planted_structured()
    r1 = analyze_detection_soc(payload, source="det.json")
    r2 = analyze_detection_soc(payload, source="det.json")
    blob1 = json.dumps(r1.to_dict(), sort_keys=True)
    blob2 = json.dumps(r2.to_dict(), sort_keys=True)
    assert blob1 == blob2
    assert "SuperSecretSocToken99999" not in blob1
    assert "sig9999" not in blob1
    assert "alice@example.com" not in blob1

    bad = analyze_detection_soc("{not valid json", source="bad.json")
    assert bad.errors
    assert bad.findings == []

    # YAML anchors/aliases must be refused safely
    bomb = "a: &a [\"x\", \"y\"]\nb: [*a, *a]\n"
    res_b = analyze_detection_soc(bomb, source="bomb.yml")
    assert res_b.errors or res_b.findings == []


def test_detection_soc_parity_registry_cli_catalog_mcp_universal(tmp_path):
    from app.check_catalog import list_checks
    from app.cli import build_parser, run_cli
    from app.detection_soc import CHECK_IDS
    from app.mcp.server import _handle_list_specialist_lanes
    from app.models import RipperSettings
    from app.specialist_registry import SPECIALIST_MODULES, get_specialist
    from app.universal import run_universal_lanes

    mod = get_specialist("detection_soc")
    assert mod is not None
    assert len(SPECIALIST_MODULES) == 29

    parser_flags = {
        opt for action in build_parser()._actions
        for opt in action.option_strings if opt.startswith("--")
    }
    for flag in mod.cli_flags:
        assert flag in parser_flags

    ids = {c.id for c in list_checks()}
    assert set(CHECK_IDS) <= ids
    from app.detection_diff import CHECK_IDS as DIFF_CHECK_IDS
    assert len(CHECK_IDS) == 28
    assert len(list_checks("detection_soc")) == 76
    assert set(DIFF_CHECK_IDS) <= {c.id for c in list_checks("detection_soc")}

    mcp_text = _handle_list_specialist_lanes({})
    assert "detection_soc" in mcp_text
    assert "76" in mcp_text

    src = tmp_path / "soc.json"
    src.write_text(json.dumps(_planted_structured()), encoding="utf-8")
    out = tmp_path / "report.json"
    rc = run_cli(["--detection-soc", str(src), "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["detection_soc"]
    assert "coverage" in report["detection_soc"]
    assert "rule_quality" in report["detection_soc"]
    assert "alert_tuning" in report["detection_soc"]
    cov = {r["id"]: r for r in report["specialist_coverage"]["modules"]}
    assert cov["detection_soc"]["status"] == "ran"
    assert cov["detection_soc"]["checks_total"] == 76
    assert cov["detection_soc"]["checks_fired"] == 28
    assert report["specialist_coverage"]["summary"]["total"] == 29

    # Universal input keys
    for key in ("detection_soc", "soc"):
        uni = tmp_path / f"uni-{key}.json"
        uni.write_text(json.dumps({key: _planted_structured()}), encoding="utf-8")
        settings = RipperSettings(url="", authorized=True, universal_input_file=str(uni))
        uout = run_universal_lanes(settings)
        assert "detection_soc" in {r.scanner_name for r in uout.get("scan_results", [])}


def test_cross_lane_chain_detection_blind_spot():
    from app.correlator import correlate
    from app.models import Finding, Severity

    def f(cat, check, title):
        return Finding(
            severity=Severity.HIGH,
            category=cat,
            title=title,
            description="",
            evidence=title,
            confidence="LIKELY",
            tier="simulated",
            metadata={"check_id": check, "tier": "simulated"},
        )

    findings = [
        f("detection_soc", "detection_soc.logsource_blind_spot",
          "Linux process telemetry offline"),
        f("network_infra", "network_infra.exposed_admin_service",
          "SSH exposed to untrusted zone"),
    ]
    chains = correlate(findings)
    assert any("detection" in c.name.lower() or "blind" in c.name.lower() for c in chains), [
        c.name for c in chains
    ]
