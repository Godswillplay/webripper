"""Wave 19: sast_whitebox D4 (corpus discovery + snapshot differential).

Offline, synthetic repository snapshots / scan-event aggregates only.
Discovery is corpus-seeded: it finds relationships inside supplied
repo snapshots and scan events, never crawls a forge or network.
Provided data never earns VERIFIED; POSSIBLE ceiling holds.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


_CLEAN_PY = (
    "from flask import request\n"
    "def view(cur):\n"
    "    name = request.args.get('name')\n"
    "    cur.execute('SELECT * FROM t WHERE n = ?', (name,))\n")
_VULN_PY = (
    "from flask import request\n"
    "def view(cur):\n"
    "    name = request.args.get('name')\n"
    "    cur.execute('SELECT * FROM t WHERE n = ' + name)\n")
_HELPER_PY = (
    "from flask import request\n"
    "def lookup(cur):\n"
    "    key = request.args.get('key')\n"
    "    cur.execute('SELECT * FROM kv WHERE k = ' + key)\n")
_SECRET_PY = "api_key = 'sk-example-1234567890abcdef'\n"


def _repo(name, **over):
    repo = {
        "service": name, "repo_id": f"repo-{name}",
        "environment": "standard", "exposure": "internal",
        "criticality": "standard", "status": "active",
        "owner": "appsec-team", "owner_status": "active",
        "policy_group": "standard", "languages": ["python"],
        "sast": {"enabled": True, "blocking": True,
                 "fail_on": "high",
                 "rulesets": ["security", "style"],
                 "excluded_paths": ["tests/**", "vendor/**"],
                 "last_scan_days_ago": 3},
        "suppressions": [
            {"rule": "sast.xss_taint", "path": "app/views.py",
             "severity": "high", "justification": "escaped upstream",
             "expires_in_days": 60}],
        "files": {"app.py": _CLEAN_PY},
    }
    repo.update(over)
    return repo


def _by_name(repos, name):
    return next(r for r in repos if r["service"] == name)


def _bad_corpus():
    alpha = _repo(
        "alpha-api", environment="prod", exposure="internet",
        criticality="critical",
        files={
            "app.py": _VULN_PY
            + "import requests, subprocess, os\n"
            + "requests.get('https://upstream.example', "
              "verify=False)\n"
            + "subprocess.run('ls ' + os.environ['DIR'], "
              "shell=True)\n",
            "helper.py": _HELPER_PY,
            "config.py": _SECRET_PY,
        })
    beta = _repo("beta-api", environment="prod",
                 files={"app.py": _CLEAN_PY, "helper.py": _HELPER_PY,
                        "config.py": _SECRET_PY})
    lab = _repo("lab-api", environment="lab",
                files={"app.py": _CLEAN_PY, "helper.py": _HELPER_PY})
    repos = [
        alpha, beta, lab,
        _repo("gamma-web", exposure="internet",
              languages=["rust"],
              files={"main.rs": "fn main() {}\n",
                     "app.py": _CLEAN_PY}),
        _repo("delta-svc", criticality="critical",
              languages=["ruby"], files={"app.py": _CLEAN_PY}),
        _repo("epsilon-svc", sast={
            "enabled": False, "blocking": True, "fail_on": "high",
            "rulesets": ["security"], "excluded_paths": ["tests/**"],
            "last_scan_days_ago": 3}),
        _repo("zeta-svc", criticality="critical", sast={
            "enabled": True, "blocking": False, "fail_on": "high",
            "rulesets": ["security"], "excluded_paths": ["tests/**"],
            "last_scan_days_ago": 3}),
        _repo("eta-svc", sast={
            "enabled": True, "blocking": True, "fail_on": "critical",
            "rulesets": ["security"], "excluded_paths": ["tests/**"],
            "last_scan_days_ago": 3}),
        _repo("theta-svc", suppressions=[
            {"rule": "*", "path": "src/**", "severity": "high",
             "justification": "legacy", "expires_in_days": 30},
            {"rule": "sast.sql_injection_taint", "path": "app.py",
             "severity": "high", "justification": "reviewed",
             "expires_in_days": -5},
            {"rule": "sast.command_injection_taint", "path": "app.py",
             "severity": "critical", "justification": "",
             "expires_in_days": 30}]),
        _repo("iota-svc", sast={
            "enabled": True, "blocking": True, "fail_on": "high",
            "rulesets": ["security"],
            "excluded_paths": ["src/**", "tests/**"],
            "last_scan_days_ago": 3}),
        _repo("kappa-web", exposure="internet", sast={
            "enabled": True, "blocking": True, "fail_on": "high",
            "rulesets": ["style", "lint"],
            "excluded_paths": ["tests/**"],
            "last_scan_days_ago": 3}),
        _repo("lambda-web", exposure="internet", owner=""),
        _repo("mu-svc", owner_status="terminated"),
        _repo("nu-svc", status="archived", exposure="internet",
              deployed=True),
        _repo("xi-one", repo_id="repo-shared-id"),
        _repo("xi-two", repo_id="repo-shared-id"),
        _repo("omicron-web", exposure="internet", sast={
            "enabled": True, "blocking": True, "fail_on": "high",
            "rulesets": ["security"], "excluded_paths": ["tests/**"],
            "last_scan_days_ago": 180}),
    ]
    events = [
        {"repo": "shadow-svc", "rule": "sast.sql_injection_taint",
         "severity": "critical", "status": "open", "age_days": 5},
        {"repo": "alpha-api", "rule": "sast.command_injection_taint",
         "severity": "critical", "status": "open", "age_days": 200},
        {"repo": "beta-api", "rule": "sast.ssrf_taint",
         "severity": "critical", "status": "suppressed",
         "age_days": 10, "expires_in_days": None},
    ]
    return repos, events


_DISCOVERY = {
    "taint_flow_internet_facing_service",
    "vulnerable_file_shared_across_services",
    "vulnerable_file_shared_prod_nonprod",
    "hardcoded_secret_shared_across_repos",
    "unsupported_language_internet_facing",
    "shell_string_command_critical_service",
    "tls_verification_disabled_internet_facing",
    "sast_disabled_active_service",
    "sast_gate_not_blocking_critical_service",
    "severity_gate_outlier",
    "broad_suppression_scope",
    "expired_suppression_still_active",
    "suppression_without_justification",
    "excluded_path_covers_source_tree",
    "security_ruleset_absent_internet_facing",
    "ownerless_internet_facing_service",
    "terminated_owner_active_service",
    "archived_service_still_exposed",
    "duplicate_service_identity",
    "scan_stale_internet_facing",
    "declared_language_without_coverage_critical",
    "scan_event_unknown_repo_open_critical",
    "scan_event_aged_open_critical",
    "scan_event_suppressed_critical_no_expiry",
}


def test_discovery_corpus_all_checks():
    from app.sast_whitebox import discover_sast_corpus
    corpus, events = _bad_corpus()
    findings, inventory = discover_sast_corpus(corpus, events=events)
    assert _ids(findings) == {
        f"sast.discovery.{name}" for name in _DISCOVERY}
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["repos"] == 17
    for f in findings:
        assert f.confidence == "POSSIBLE"
        assert f.tier == "observed"
        assert f.metadata["cwe"].startswith("CWE-")
        assert f.remediation
        # Secret values never leak; only fingerprints.
        assert "sk-example-1234567890abcdef" not in (
            f.evidence + f.title + f.description)


def test_discovery_clean_corpus_silent():
    from app.sast_whitebox import discover_sast_corpus
    repos = [_repo(f"clean-{i}", exposure="internet" if i == 0
                   else "internal") for i in range(4)]
    findings, _ = discover_sast_corpus(
        repos,
        events=[{"repo": "clean-0", "rule": "sast.xss_taint",
                 "severity": "low", "status": "open", "age_days": 2},
                {"repo": "clean-1", "rule": "sast.ssrf_taint",
                 "severity": "critical", "status": "suppressed",
                 "expires_in_days": 45}])
    assert findings == []


def test_discovery_traps_silent():
    from app.sast_whitebox import discover_sast_corpus
    repos = [
        # Taint but internal/non-critical; archived + internal +
        # not deployed with SAST off; ownerless but internal;
        # stale scan but internal.
        _repo("trap-internal", files={"app.py": _VULN_PY}),
        _repo("trap-archived", status="archived",
              sast={"enabled": False}),
        _repo("trap-ownerless", owner=""),
        _repo("trap-stale", sast={
            "enabled": True, "blocking": True, "fail_on": "high",
            "rulesets": ["security"], "excluded_paths": ["tests/**"],
            "last_scan_days_ago": 400}),
        # Same vulnerable file twice in ONE repo; same secret in
        # one repo only: not shared across services.
        _repo("trap-copies", files={
            "a/helper.py": _HELPER_PY, "b/helper.py": _HELPER_PY,
            "config.py": _SECRET_PY,
            "other.py": _SECRET_PY.replace("api_key", "token")}),
        # Scoped suppression, future expiry, justification present;
        # test/vendor exclusions only.
        _repo("trap-scoped"),
        # Unsupported language declared on a standard internal
        # service: coverage gap, but not critical/internet.
        _repo("trap-rust", languages=["rust"],
              files={"app.py": _CLEAN_PY}),
    ]
    # Policy split 2v2 is policy, not a single drift outlier.
    for i in range(4):
        repos.append(_repo(f"trap-split-{i}", policy_group="split",
                           sast={
                               "enabled": True, "blocking": True,
                               "fail_on": "critical" if i < 2
                               else "high",
                               "rulesets": ["security"],
                               "excluded_paths": ["tests/**"],
                               "last_scan_days_ago": 3}))
    findings, _ = discover_sast_corpus(
        repos,
        events=[
            {"repo": "shadow-svc", "rule": "x", "severity": "critical",
             "status": "fixed", "age_days": 500},
            {"repo": "system-scanner-1", "rule": "x",
             "severity": "critical", "status": "open"},
            {"repo": "trap-scoped", "rule": "x",
             "severity": "critical", "status": "fixed",
             "age_days": 500},
            {"repo": "trap-scoped", "rule": "y",
             "severity": "critical", "status": "suppressed",
             "expires_in_days": 90},
        ])
    assert findings == [], _ids(findings)
    # Partial export: missing fields invent no absence findings.
    findings, _ = discover_sast_corpus([
        {"service": "partial-web", "exposure": "internet"}])
    assert findings == []


def _diff_pair():
    baseline_repos = [
        _repo("alpha-api", environment="prod", exposure="internet",
              criticality="critical",
              files={"app.py": _CLEAN_PY, "helper.py": _CLEAN_PY}),
        _repo("beta-api", environment="prod",
              files={"app.py": _VULN_PY, "helper.py": _CLEAN_PY}),
        _repo("lab-api", environment="lab"),
        _repo("epsilon-svc"),
        _repo("zeta-svc", criticality="critical"),
        _repo("theta-svc", suppressions=[
            {"rule": "sast.xss_taint", "path": "app.py",
             "severity": "high", "justification": "reviewed",
             "expires_in_days": 30}]),
        _repo("iota-svc"),
        _repo("kappa-web", exposure="internet"),
        _repo("gamma-web", exposure="internet"),
        _repo("lambda-web", exposure="internet"),
        _repo("nu-svc", status="archived", exposure="internal",
              deployed=False),
        _repo("omicron-web", exposure="internet", sast={
            "enabled": True, "blocking": True, "fail_on": "high",
            "rulesets": ["security"], "excluded_paths": ["tests/**"],
            "last_scan_days_ago": 10}),
    ]
    baseline = {"repos": baseline_repos,
                "scan_events": [
                    {"repo": "alpha-api", "rule": "sast.xss_taint",
                     "severity": "low", "status": "open"}]}
    current = copy.deepcopy(baseline)
    repos = current["repos"]
    alpha = _by_name(repos, "alpha-api")
    alpha["files"]["app.py"] = (
        _VULN_PY
        + "import requests, subprocess, os\n"
        + "requests.get('https://upstream.example', verify=False)\n"
        + "subprocess.run('ls ' + os.environ['DIR'], shell=True)\n")
    alpha["files"]["helper.py"] = _HELPER_PY
    alpha["files"]["config.py"] = _SECRET_PY
    beta = _by_name(repos, "beta-api")
    beta["exposure"] = "internet"
    beta["files"]["helper.py"] = _HELPER_PY
    _by_name(repos, "lab-api")["files"]["config.py"] = _SECRET_PY
    _by_name(repos, "epsilon-svc")["sast"]["enabled"] = False
    _by_name(repos, "zeta-svc")["sast"]["blocking"] = False
    theta = _by_name(repos, "theta-svc")
    theta["suppressions"][0]["expires_in_days"] = -1
    theta["suppressions"].append(
        {"rule": "*", "path": "src/**", "severity": "high",
         "justification": "legacy", "expires_in_days": 30})
    _by_name(repos, "iota-svc")["sast"]["excluded_paths"] = \
        ["src/**", "tests/**"]
    _by_name(repos, "kappa-web")["sast"]["rulesets"] = ["style"]
    _by_name(repos, "gamma-web")["files"]["main.rs"] = \
        "fn main() {}\n"
    _by_name(repos, "lambda-web")["owner"] = ""
    nu = _by_name(repos, "nu-svc")
    nu["exposure"] = "internet"
    nu["deployed"] = True
    _by_name(repos, "omicron-web")["sast"]["last_scan_days_ago"] = 180
    current["scan_events"].append(
        {"repo": "shadow-svc", "rule": "sast.sql_injection_taint",
         "severity": "critical", "status": "open"})
    return baseline, current


_DIFF = {
    "new_taint_flow_internet_facing",
    "taint_flow_introduced_existing_file",
    "service_newly_internet_exposed_with_taint",
    "vulnerable_file_newly_shared_across_services",
    "hardcoded_secret_newly_shared_across_repos",
    "sast_disabled_since_baseline",
    "blocking_gate_weakened",
    "broad_suppression_added",
    "suppression_expired_since_baseline",
    "excluded_path_broadened",
    "security_ruleset_removed",
    "unsupported_language_added_internet_facing",
    "tls_verification_newly_disabled",
    "shell_string_command_introduced_critical",
    "service_became_ownerless_or_terminated",
    "archived_service_newly_exposed",
    "scan_staleness_crossed_threshold",
    "new_shadow_scan_event",
}


def test_differential_regressions_all_checks():
    from app.sast_whitebox import analyze_sast_differential
    baseline, current = _diff_pair()
    findings, summary = analyze_sast_differential(baseline, current)
    assert _ids(findings) == {f"sast.diff.{name}" for name in _DIFF}
    assert summary["corpus_seeded_offline"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)


def test_differential_twins_silent():
    from app.sast_whitebox import analyze_sast_differential
    baseline, current = _diff_pair()
    assert analyze_sast_differential(baseline, baseline)[0] == []
    # Improvement direction is silent.
    assert analyze_sast_differential(current, baseline)[0] == []
    # Benign growth: new clean repo.
    grown = copy.deepcopy(baseline)
    grown["repos"].append(_repo("new-clean-web",
                                 exposure="internet"))
    assert analyze_sast_differential(baseline, grown)[0] == []


def test_bundle_analyze_and_paths(tmp_path):
    from app.sast_whitebox import (
        SastWhiteboxScanner, analyze_sast, analyze_sast_paths)
    corpus, events = _bad_corpus()
    bundle = {"repo_corpus": corpus, "scan_events": events,
              "extra.py": _VULN_PY}
    result = analyze_sast(bundle)
    ids = _ids(result.findings)
    assert "sast.discovery.taint_flow_internet_facing_service" in ids
    assert "sast.sql_injection_taint" in ids
    assert result.discovery["repos"] == 17
    assert result.to_dict()["discovery"]["findings"] >= 24
    assert result.to_scan_result().metadata["discovery"]

    baseline, current = _diff_pair()
    result = analyze_sast(
        {"baseline_snapshot": baseline,
         "current_snapshot": current})
    assert _ids(result.findings) == {
        f"sast.diff.{name}" for name in _DIFF}
    assert result.differential["findings"] >= len(_DIFF)

    path = tmp_path / "corpus.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    via_paths = analyze_sast_paths([str(path)])
    assert "sast.discovery.taint_flow_internet_facing_service" in \
        _ids(via_paths.findings)
    scanner = SastWhiteboxScanner(
        None, SimpleNamespace(sast_whitebox_paths=[str(path)]))
    scan = scanner.scan()
    assert scan.metadata["discovery"]["repos"] == 17
    # JSON-string bundle form also routes to discovery.
    via_text = analyze_sast(json.dumps(
        {"repos": corpus, "scan_events": events}))
    assert "sast.discovery.taint_flow_internet_facing_service" in \
        _ids(via_text.findings)


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.lane_depth import LANE_DEPTH
    from app.sast_whitebox_diff import CHECK_IDS
    ids = {c.id for c in list_checks("sast_whitebox")}
    assert set(CHECK_IDS) <= ids
    assert len(CHECK_IDS) == 42
    entry = LANE_DEPTH["sast_whitebox"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 11
    assert {"discovery", "differential", "intel"} <= set(
        entry.features)


def test_malformed_no_crash():
    from app.sast_whitebox import (
        analyze_sast, analyze_sast_differential, discover_sast_corpus)
    deep = current = {}
    for _ in range(200):
        current["a"] = {}
        current = current["a"]
    for corpus in (None, 42, "text", [], [None, {"files": "x"}],
                   {"repos": [None, {"service": 1}]}, deep):
        findings, inventory = discover_sast_corpus(corpus)
        assert isinstance(findings, list)
        assert isinstance(inventory, dict)
    assert analyze_sast_differential(None, None)[0] == []
    result = analyze_sast(
        {"repo_corpus": deep, "scan_events": [None, {"x": 1}]})
    assert result.findings is not None
