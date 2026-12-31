"""Wave 20: cicd_pipeline D4 (corpus discovery + snapshot differential).

Offline, synthetic pipeline snapshots / run-event aggregates only.
Discovery is corpus-seeded: it finds relationships inside supplied
pipeline snapshots and run events, never crawls a forge or network.
Provided data never earns VERIFIED; POSSIBLE ceiling holds.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


_SHA = "a1b2c3d4e5" * 4
_CLEAN_WF = f"""
name: ci
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{_SHA}
      - run: make test
"""
_PWN_WF = f"""
name: pr
on: pull_request_target
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{_SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - run: make test
"""
_INJECT_WF = """
name: release
on: push
permissions:
  contents: read
jobs:
  rel:
    runs-on: ubuntu-latest
    steps:
      - run: echo "title ${{ github.event.issue.title }}"
"""
_UNPINNED_WF = """
name: ci
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
_UNTRUSTED_SECRET_WF = f"""
name: deploy
on: push
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: sketchy-org/deploy-action@{_SHA}
        with:
          token: ${{{{ secrets.DEPLOY_TOKEN }}}}
"""
_CACHE_WF = f"""
name: ci
on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@{_SHA}
        with:
          path: ~/.cache/pip
          key: pip-${{{{ github.head_ref }}}}
"""
_CURL_WF = """
name: release
on: push
permissions:
  contents: read
jobs:
  rel:
    runs-on: ubuntu-latest
    steps:
      - run: curl -fsSL https://example.invalid/install.sh | sh
"""
_INDEX_WF = """
name: ci
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: pip install --index-url https://packages.example.invalid/simple widget
"""
_SECRET_FP = "fp-shared-" + "ab" * 16


def _pipeline(name, **over):
    pipeline = {
        "pipeline": name, "pipeline_id": f"pipe-{name}",
        "environment": "standard", "visibility": "private",
        "criticality": "standard", "status": "active",
        "owner": "platform-team", "owner_status": "active",
        "policy_group": "org-standard",
        "branch_protection": True, "required_reviews": 2,
        "security_gate_blocking": True, "artifact_signing": True,
        "token_permissions": "read",
        "oidc_subjects": [f"repo:acme/{name}:environment:ci"],
        "runner_labels": ["ubuntu-latest"],
        "last_successful_run_days_ago": 2,
        "secrets": [{"name": "CI_TOKEN",
                     "fingerprint": f"fp-{name}-" + "cd" * 8}],
        "definitions": {".github/workflows/ci.yml": _CLEAN_WF},
    }
    pipeline.update(over)
    return pipeline


def _bad_corpus():
    pipelines = [
        _pipeline("alpha-prod", environment="production",
                  visibility="public", criticality="critical",
                  release_pipeline=True,
                  definitions={"pr.yml": _PWN_WF}),
        _pipeline("beta-release", environment="production",
                  release_pipeline=True,
                  definitions={"release.yml": _INJECT_WF}),
        _pipeline("gamma-ci",
                  definitions={"ci.yml": _UNPINNED_WF}),
        _pipeline("delta-ci",
                  definitions={"ci.yml": _UNPINNED_WF}),
        _pipeline("epsilon-prod", environment="production",
                  definitions={"deploy.yml": _UNTRUSTED_SECRET_WF}),
        _pipeline("zeta-prod", environment="production",
                  runner_pool="shared-runners",
                  secrets=[{"name": "DEPLOY",
                            "fingerprint": _SECRET_FP}],
                  oidc_subjects=["repo:acme/*:environment:prod",
                                 "repo:acme/shared:environment:ci"]),
        _pipeline("eta-lab", environment="lab",
                  runner_pool="shared-runners",
                  secrets=[{"name": "DEPLOY",
                            "fingerprint": _SECRET_FP}],
                  oidc_subjects=["repo:acme/shared:environment:ci"]),
        _pipeline("theta-prod", environment="production",
                  branch_protection=False, required_reviews=0,
                  security_gate_blocking=False),
        _pipeline("iota-release", release_pipeline=True,
                  artifact_signing=False),
        _pipeline("kappa-public", visibility="public", owner=""),
        _pipeline("lambda-ci", owner_status="terminated"),
        _pipeline("mu-archived", status="archived", enabled=True),
        _pipeline("nu-one", pipeline_id="pipe-duplicate"),
        _pipeline("nu-two", pipeline_id="pipe-duplicate"),
        _pipeline("xi-prod", environment="production",
                  last_successful_run_days_ago=240,
                  definitions={"ci.yml": _CACHE_WF}),
        _pipeline("omicron-release", release_pipeline=True,
                  definitions={"release.yml": _CURL_WF}),
        _pipeline("pi-prod", environment="production",
                  definitions={"ci.yml": _INDEX_WF}),
    ]
    # Token-permission drift outlier: one write-all among read peers.
    for i in range(4):
        pipelines.append(_pipeline(
            f"drift-{i}", policy_group="drift-policy",
            token_permissions="write-all" if i == 0 else "read"))
    events = [
        {"pipeline": "shadow-pipe", "workflow": "deploy",
         "actor": "mallory", "status": "success"},
        {"pipeline": "alpha-prod", "workflow": "pr",
         "actor": "fork-user", "trigger": "pull_request_target",
         "status": "success", "fork": True,
         "secrets_accessed": True},
    ]
    return pipelines, events


_DISCOVERY = {
    "dangerous_trigger_untrusted_code_prod",
    "script_injection_release_pipeline",
    "unpinned_action_shared_across_pipelines",
    "untrusted_action_with_secrets_prod",
    "secret_fingerprint_shared_across_pipelines",
    "secret_fingerprint_shared_prod_nonprod",
    "self_hosted_runner_pool_shared_prod_nonprod",
    "oidc_wildcard_subject_prod_pipeline",
    "oidc_subject_shared_across_pipelines",
    "branch_protection_absent_prod_pipeline",
    "required_reviews_absent_critical_pipeline",
    "security_gate_not_blocking_critical_pipeline",
    "artifact_signing_absent_release_pipeline",
    "token_permissions_drift_outlier",
    "ownerless_public_pipeline",
    "terminated_owner_active_pipeline",
    "archived_pipeline_still_enabled",
    "duplicate_pipeline_identity",
    "stale_successful_run_critical_pipeline",
    "cache_poisoning_key_prod_pipeline",
    "curl_pipe_shell_release_pipeline",
    "untrusted_package_index_prod_pipeline",
    "run_event_unknown_pipeline_success",
    "run_event_fork_pr_privileged_success",
}


def test_discovery_corpus_all_checks():
    from app.cicd_pipeline import discover_cicd_corpus
    corpus, events = _bad_corpus()
    findings, inventory = discover_cicd_corpus(corpus, events=events)
    assert _ids(findings) == {
        f"cicd.discovery.{name}" for name in _DISCOVERY}, _ids(findings)
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["pipelines"] == 21
    for f in findings:
        assert f.confidence == "POSSIBLE"
        assert f.tier == "observed"
        assert f.metadata["cwe"].startswith("CWE-")
        assert f.remediation


def test_discovery_clean_corpus_silent():
    from app.cicd_pipeline import discover_cicd_corpus
    pipelines = [_pipeline(f"clean-{i}", visibility="public"
                           if i == 0 else "private",
                           environment="production" if i == 1
                           else "standard",
                           release_pipeline=(i == 1))
                 for i in range(4)]
    findings, _ = discover_cicd_corpus(
        pipelines,
        events=[{"pipeline": "clean-0", "workflow": "ci",
                 "status": "success"},
                {"pipeline": "clean-1", "workflow": "ci",
                 "trigger": "pull_request", "fork": True,
                 "status": "success", "secrets_accessed": False}])
    assert findings == [], _ids(findings)


def test_discovery_traps_silent():
    from app.cicd_pipeline import discover_cicd_corpus
    pipelines = [
        # Dangerous/injection shapes but internal standard only.
        _pipeline("trap-pwn-internal",
                  definitions={"pr.yml": _PWN_WF}),
        _pipeline("trap-inject-internal",
                  definitions={"ci.yml": _INJECT_WF}),
        # Unpinned action in ONE pipeline only (twice in it).
        _pipeline("trap-unpinned-one",
                  definitions={"a.yml": _UNPINNED_WF,
                               "b.yml": _UNPINNED_WF}),
        # Shared secret fingerprint inside one pipeline only;
        # hosted runner labels shared prod/nonprod is not a pool.
        _pipeline("trap-secret-one", environment="production",
                  secrets=[{"name": "A", "fingerprint": _SECRET_FP},
                           {"name": "B", "fingerprint": _SECRET_FP}]),
        _pipeline("trap-hosted-lab", environment="lab"),
        # Explicit gaps but internal standard / non-release.
        _pipeline("trap-gaps-internal", branch_protection=False,
                  required_reviews=0, security_gate_blocking=False,
                  artifact_signing=False),
        # Ownerless private; archived disabled; stale internal.
        _pipeline("trap-ownerless-private", owner=""),
        _pipeline("trap-archived-off", status="archived",
                  enabled=False, owner_status="terminated"),
        _pipeline("trap-stale-internal",
                  last_successful_run_days_ago=400),
        # Wildcard OIDC internal standard; scoped subject repeated
        # within one pipeline only.
        _pipeline("trap-oidc-internal",
                  oidc_subjects=["repo:acme/*:environment:ci",
                                 "repo:acme/x:environment:ci",
                                 "repo:acme/x:environment:ci"]),
    ]
    # Policy split 2v2 is policy, not a single drift outlier.
    for i in range(4):
        pipelines.append(_pipeline(
            f"trap-split-{i}", policy_group="split-policy",
            token_permissions="write-all" if i < 2 else "read"))
    findings, _ = discover_cicd_corpus(
        pipelines,
        events=[
            {"pipeline": "shadow-pipe", "status": "failure"},
            {"pipeline": "system-scanner-1", "status": "success"},
            {"pipeline": "trap-pwn-internal", "fork": True,
             "status": "failure", "secrets_accessed": True},
            {"pipeline": "trap-pwn-internal", "fork": True,
             "status": "success", "secrets_accessed": False},
        ])
    assert findings == [], _ids(findings)
    # Partial export: missing fields invent no absence findings.
    findings, _ = discover_cicd_corpus([
        {"pipeline": "partial-prod", "environment": "production",
         "visibility": "public"}])
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_pipelines = [
        _pipeline("alpha-prod", environment="production",
                  visibility="public", criticality="critical"),
        _pipeline("beta-release", environment="production",
                  release_pipeline=True),
        _pipeline("gamma-ci"),
        _pipeline("delta-ci"),
        _pipeline("epsilon-prod", environment="production"),
        _pipeline("zeta-prod", environment="production",
                  runner_pool="prod-runners"),
        _pipeline("eta-lab", environment="lab",
                  runner_pool="lab-runners"),
        _pipeline("theta-prod", environment="production"),
        _pipeline("iota-release", release_pipeline=True),
        _pipeline("kappa-public", visibility="public"),
        _pipeline("mu-archived", status="archived", enabled=False),
        _pipeline("xi-prod", environment="production",
                  last_successful_run_days_ago=10),
        _pipeline("omicron-release", release_pipeline=True),
    ]
    baseline = {"pipelines": baseline_pipelines,
                "run_events": [{"pipeline": "alpha-prod",
                                "workflow": "ci",
                                "status": "success"}]}
    current = copy.deepcopy(baseline)
    by_name = {p["pipeline"]: p for p in current["pipelines"]}
    by_name["alpha-prod"]["definitions"] = {"pr.yml": _PWN_WF}
    by_name["beta-release"]["definitions"] = {
        "release.yml": _INJECT_WF}
    by_name["gamma-ci"]["definitions"] = {"ci.yml": _UNPINNED_WF}
    by_name["epsilon-prod"]["definitions"] = {
        "deploy.yml": _UNTRUSTED_SECRET_WF}
    # Secret newly shared gamma/delta; runner pool newly mixed.
    by_name["gamma-ci"]["secrets"] = [
        {"name": "DEPLOY", "fingerprint": _SECRET_FP}]
    by_name["delta-ci"]["secrets"] = [
        {"name": "DEPLOY", "fingerprint": _SECRET_FP}]
    by_name["eta-lab"]["runner_pool"] = "prod-runners"
    theta = by_name["theta-prod"]
    theta["oidc_subjects"] = ["repo:acme/*:environment:prod"]
    theta["branch_protection"] = False
    theta["required_reviews"] = 0
    theta["security_gate_blocking"] = False
    theta["token_permissions"] = "write-all"
    by_name["iota-release"]["artifact_signing"] = False
    by_name["kappa-public"]["owner"] = ""
    by_name["mu-archived"]["enabled"] = True
    by_name["xi-prod"]["last_successful_run_days_ago"] = 200
    by_name["xi-prod"]["definitions"] = {"ci.yml": _CACHE_WF}
    by_name["omicron-release"]["definitions"] = {
        "release.yml": _CURL_WF}
    current["run_events"].append(
        {"pipeline": "shadow-pipe", "workflow": "deploy",
         "status": "success"})
    return baseline, current


_DIFF = {
    "dangerous_trigger_introduced_prod",
    "script_injection_introduced_release",
    "action_pin_weakened",
    "untrusted_action_with_secrets_introduced",
    "secret_fingerprint_newly_shared",
    "runner_pool_newly_shared_prod_nonprod",
    "oidc_subject_broadened",
    "branch_protection_removed",
    "required_reviews_weakened",
    "security_gate_weakened",
    "artifact_signing_removed",
    "token_permissions_broadened",
    "pipeline_became_ownerless_or_terminated",
    "archived_pipeline_newly_enabled",
    "run_staleness_crossed_threshold",
    "new_shadow_run_event",
    "cache_poisoning_introduced_prod",
    "untrusted_install_introduced_release",
}


def test_differential_regressions_all_checks():
    from app.cicd_pipeline import analyze_cicd_differential
    baseline, current = _diff_pair()
    findings, summary = analyze_cicd_differential(baseline, current)
    assert _ids(findings) == {
        f"cicd.diff.{name}" for name in _DIFF}, _ids(findings)
    assert summary["corpus_seeded_offline"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)


def test_differential_twins_silent():
    from app.cicd_pipeline import analyze_cicd_differential
    baseline, current = _diff_pair()
    assert analyze_cicd_differential(baseline, baseline)[0] == []
    # Improvement direction is silent.
    assert analyze_cicd_differential(current, baseline)[0] == []
    # Benign growth: new clean pipeline.
    grown = copy.deepcopy(baseline)
    grown["pipelines"].append(_pipeline(
        "new-clean-prod", environment="production",
        visibility="public"))
    assert analyze_cicd_differential(baseline, grown)[0] == []


def test_bundle_analyze_and_paths(tmp_path):
    from app.cicd_pipeline import (
        CicdPipelineScanner, analyze_cicd_pipeline,
        analyze_cicd_pipeline_paths)
    corpus, events = _bad_corpus()
    bundle = {"pipeline_corpus": corpus, "run_events": events,
              "workflow": _UNPINNED_WF}
    result = analyze_cicd_pipeline(bundle)
    ids = _ids(result.findings)
    assert "cicd.discovery.dangerous_trigger_untrusted_code_prod" \
        in ids
    assert "cicd_pipeline.unpinned_action_tag" in ids
    assert result.discovery["pipelines"] == 21
    assert result.to_dict()["discovery"]["findings"] >= 24
    assert result.to_scan_result().metadata["discovery"]

    baseline, current = _diff_pair()
    result = analyze_cicd_pipeline(
        {"baseline_snapshot": baseline,
         "current_snapshot": current})
    assert _ids(result.findings) == {
        f"cicd.diff.{name}" for name in _DIFF}
    assert result.differential["findings"] >= len(_DIFF)

    path = tmp_path / "corpus.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    via_paths = analyze_cicd_pipeline_paths([str(path)])
    assert "cicd.discovery.dangerous_trigger_untrusted_code_prod" \
        in _ids(via_paths.findings)
    scanner = CicdPipelineScanner(
        None, SimpleNamespace(cicd_pipeline_paths=[str(path)]))
    scan = scanner.scan()
    assert scan.metadata["discovery"]["pipelines"] == 21
    # JSON-string bundle form also routes to discovery.
    via_text = analyze_cicd_pipeline(json.dumps(
        {"pipelines": corpus, "run_events": events}))
    assert "cicd.discovery.dangerous_trigger_untrusted_code_prod" \
        in _ids(via_text.findings)


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.cicd_pipeline_diff import CHECK_IDS
    from app.lane_depth import LANE_DEPTH
    ids = {c.id for c in list_checks("cicd_pipeline")}
    assert set(CHECK_IDS) <= ids
    assert len(CHECK_IDS) == 42
    entry = LANE_DEPTH["cicd_pipeline"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 10
    assert {"discovery", "differential", "intel"} <= set(
        entry.features)


def test_malformed_no_crash():
    from app.cicd_pipeline import (
        analyze_cicd_differential, analyze_cicd_pipeline,
        discover_cicd_corpus)
    deep = current = {}
    for _ in range(200):
        current["a"] = {}
        current = current["a"]
    for corpus in (None, 42, "text", [], [None, {"secrets": "x"}],
                   {"pipelines": [None, {"pipeline": 1}]}, deep):
        findings, inventory = discover_cicd_corpus(corpus)
        assert isinstance(findings, list)
        assert isinstance(inventory, dict)
    assert analyze_cicd_differential(None, None)[0] == []
    result = analyze_cicd_pipeline(
        {"pipeline_corpus": deep, "run_events": [None, {"x": 1}]})
    assert result.findings is not None
