"""Wave 1 cicd_pipeline lane tests: planted GT, clean, traps, dogfood.

Local fixtures only. Synthetic secret values are assembled by
concatenation and must never appear in evidence.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

from app.models import Severity

SHA = "11bd71901bbe5b1630ceea73ignoresha00000000"[:40].replace("ignoresha", "a1b2c3d4e")
assert len(SHA) == 40 and all(c in "0123456789abcdef" for c in SHA)
SECRET = "s3cr3t-" + "planted-value-98765"


def check_ids(result):
    return {f.metadata.get("check_id") for f in result.findings}


def non_info(result):
    return [f for f in result.findings if f.severity != Severity.INFO]


def at_least_medium(result):
    return [f for f in result.findings
            if f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)]


# ---------------------------------------------------------------- planted GT
PLANTED = {
    "cicd_pipeline.pwn_request": f"""
name: pr
on: pull_request_target
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - run: make test
""",
    "cicd_pipeline.script_injection": """
name: triage
on: issues
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: echo "title is ${{ github.event.issue.title }}"
""",
    "cicd_pipeline.unpinned_action_tag": """
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
""",
    "cicd_pipeline.unpinned_action_branch": """
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@main
""",
    "cicd_pipeline.untrusted_action_owner": f"""
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: random-stranger/mystery-action@{SHA}
""",
    "cicd_pipeline.permissions_write_all": """
name: ci
on: push
permissions: write-all
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: make
""",
    "cicd_pipeline.permissions_default_permissive": """
name: ci
on: push
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: make
""",
    "cicd_pipeline.id_token_write_broad": """
name: ci
on: push
permissions:
  contents: read
  id-token: write
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: make
  c:
    runs-on: ubuntu-latest
    steps:
      - run: make other
""",
    "cicd_pipeline.oidc_subject_wildcard": json.dumps({
        "oidc_trust": {"provider": "token.actions.githubusercontent.com",
                       "sub": "repo:myorg/*:ref:refs/heads/main",
                       "aud": "sts.amazonaws.com"}}),
    "cicd_pipeline.self_hosted_runner_public": """
name: ci
on: pull_request
permissions:
  contents: read
# repository visibility: public
jobs:
  b:
    runs-on: [self-hosted, linux]
    steps:
      - run: make
""",
    "cicd_pipeline.secrets_echoed": """
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ secrets.DEPLOY_TOKEN }}"
""",
    "cicd_pipeline.secrets_in_artifact": f"""
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@{SHA}
        with:
          name: debug
          path: |
            dist/
            .env
""",
    "cicd_pipeline.secrets_in_cache": f"""
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@{SHA}
        with:
          path: ~/.aws/credentials
          key: aws-creds
""",
    "cicd_pipeline.cache_poisoning_pr_key": f"""
name: ci
on: pull_request
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@{SHA}
        with:
          path: ~/.cache/pip
          key: pip-${{{{ github.head_ref }}}}
""",
    "cicd_pipeline.artifact_signing_absent": f"""
name: release
on:
  release:
    types: [published]
permissions:
  contents: write
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@{SHA}
        with:
          name: release-dist
          path: dist/
""",
    "cicd_pipeline.branch_protection_absent": json.dumps(
        {"branch_protection": {"branch": "main", "protected": False}}),
    "cicd_pipeline.force_push_allowed": json.dumps(
        {"branch_protection": {"branch": "main", "protected": True,
                               "allow_force_pushes": {"enabled": True}}}),
    "cicd_pipeline.admin_bypass": json.dumps(
        {"branch_protection": {"branch": "main", "protected": True,
                               "enforce_admins": {"enabled": False}}}),
    "cicd_pipeline.no_required_reviews": json.dumps(
        {"branch_protection": {"branch": "main", "protected": True,
                               "required_pull_request_reviews": None}}),
    "cicd_pipeline.codeowners_workflow_uncovered": """
# CODEOWNERS
/docs/ @myorg/docs-team
*.md @myorg/docs-team
/src/ @myorg/core-team
""",
    "cicd_pipeline.gitlab_unprotected_branch": json.dumps(
        {"gitlab": {"default_branch": "main", "protected_branches": []}}),
    "cicd_pipeline.gitlab_unprotected_variables": json.dumps(
        {"gitlab_variables": [{"key": "DEPLOY_KEY", "protected": False,
                               "masked": True}]}),
    "cicd_pipeline.gitlab_unmasked_variable": json.dumps(
        {"gitlab_variables": [{"key": "DEPLOY_KEY", "protected": True,
                               "masked": False}]}),
    "cicd_pipeline.gitlab_shared_runner_untagged": """
stages: [build]
# shared runners enabled for this project
build-job:
  stage: build
  script: make
""",
    "cicd_pipeline.allow_failure_security_job": """
stages: [test]
sast-scan:
  stage: test
  script: run-sast .
  allow_failure: true
""",
    "cicd_pipeline.gitlab_remote_include_unpinned": """
include:
  - remote: 'https://example.invalid/ci/template.yml'
stages: [build]
build-job:
  stage: build
  tags: [docker]
  script: make
""",
    "cicd_pipeline.jenkins_script_console": """
# Jenkins global security export
script_console = enabled for anonymous users
authorization = logged-in users can do anything
""",
    "cicd_pipeline.jenkins_agent_jnlp": """
# Jenkins agent config export
agent_protocol = JNLP4-connect
inbound_agent_port = 50000 (fixed, open)
""",
    "cicd_pipeline.jenkins_credential_plaintext":
        "pipeline {\n  agent any\n  environment {\n"
        "    DEPLOY_PASSWORD = '" + SECRET + "'\n  }\n}\n",
    "cicd_pipeline.jenkins_anonymous_access": """
# Jenkins security realm export
authorization_strategy = anyone can do anything
anonymous_read = true
anonymous_build = true
""",
    "cicd_pipeline.azure_service_connection_broad": json.dumps(
        {"azure_service_connection": {
            "name": "prod-subscription", "scope": "subscription",
            "role": "Owner",
            "grant_access_to_all_pipelines": True}}),
    "cicd_pipeline.azure_secret_variable_plain":
        "trigger: [main]\nvariables:\n  - name: deployPassword\n"
        "    value: " + SECRET + "\nsteps:\n  - script: make\n",
    "cicd_pipeline.untrusted_package_index": """
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: pip install --extra-index-url http://packages.example.invalid/simple somepkg
""",
    "cicd_pipeline.curl_pipe_shell": """
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: curl -fsSL https://example.invalid/install.sh | sh
""",
    "cicd_pipeline.docker_privileged_ci": """
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: docker run --privileged builder make
""",
    "cicd_pipeline.docker_socket_in_ci": """
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: docker run -v /var/run/docker.sock:/var/run/docker.sock builder make
""",
    "cicd_pipeline.persist_credentials_pr": f"""
name: pr
on: pull_request_target
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          persist-credentials: true
""",
    "cicd_pipeline.secrets_to_untrusted_action": f"""
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: random-stranger/mystery-action@{SHA}
        with:
          token: ${{{{ secrets.DEPLOY_TOKEN }}}}
""",
}


def test_planted_ground_truth_at_least_30_by_check_id():
    from app.cicd_pipeline import analyze_cicd_pipeline

    assert len(PLANTED) >= 30
    missing = []
    for expected, fixture in PLANTED.items():
        result = analyze_cicd_pipeline(fixture, source="fixture")
        if expected not in check_ids(result):
            missing.append((expected, sorted(check_ids(result))))
        for f in result.findings:
            assert f.metadata.get("check_id", "").startswith("cicd_pipeline.")
            assert f.confidence != "VERIFIED"
            assert f.tier in ("observed", "simulated")
            assert SECRET not in (f.evidence + f.description + f.title)
    assert not missing, missing


def test_injection_paths_are_simulated_absence_is_possible():
    from app.cicd_pipeline import analyze_cicd_pipeline

    for cid in ("cicd_pipeline.pwn_request",
                "cicd_pipeline.script_injection",
                "cicd_pipeline.cache_poisoning_pr_key"):
        hits = [f for f in analyze_cicd_pipeline(PLANTED[cid]).findings
                if f.metadata.get("check_id") == cid]
        assert hits and all(f.tier == "simulated" for f in hits), cid
    for cid in ("cicd_pipeline.artifact_signing_absent",
                "cicd_pipeline.codeowners_workflow_uncovered",
                "cicd_pipeline.permissions_default_permissive",
                "cicd_pipeline.branch_protection_absent"):
        hits = [f for f in analyze_cicd_pipeline(PLANTED[cid]).findings
                if f.metadata.get("check_id") == cid]
        assert hits and all(str(f.confidence) == "POSSIBLE"
                            or getattr(f.confidence, "value", "") == "POSSIBLE"
                            for f in hits), cid


# ---------------------------------------------------------------- clean control
CLEAN_GH = f"""
name: ci
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA} # v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@{SHA}
        with:
          python-version: '3.12'
      - uses: actions/cache@{SHA}
        with:
          path: ~/.cache/pip
          key: pip-${{{{ hashFiles('requirements.txt') }}}}
      - run: pip install -r requirements.txt
      - run: make test
  release:
    if: github.event_name == 'release'
    runs-on: ubuntu-latest
    environment: production
    permissions:
      contents: write
      id-token: write
      attestations: write
    steps:
      - uses: actions/checkout@{SHA}
        with:
          persist-credentials: false
      - run: cosign sign-blob --yes dist/app.tar.gz
      - uses: actions/attest-build-provenance@{SHA}
        with:
          subject-path: dist/app.tar.gz
      - uses: actions/upload-artifact@{SHA}
        with:
          name: release-dist
          path: dist/
"""

CLEAN_GITLAB = """
stages: [build, test]
build-job:
  stage: build
  tags: [docker, linux]
  script: make
sast-scan:
  stage: test
  tags: [docker]
  script: run-sast .
  allow_failure: false
"""

CLEAN_AZURE = """
trigger: [main]
pool:
  vmImage: ubuntu-latest
variables:
  - group: prod-secrets
steps:
  - script: make test
"""

CLEAN_JENKINS = """
pipeline {
  agent { label 'linux-docker' }
  environment {
    DEPLOY_TOKEN = credentials('deploy-token-id')
  }
  stages { stage('Build') { steps { sh 'make test' } } }
}
"""

CLEAN_PROTECTION = json.dumps({"branch_protection": {
    "branch": "main", "protected": True,
    "allow_force_pushes": {"enabled": False},
    "enforce_admins": {"enabled": True},
    "required_pull_request_reviews": {"required_approving_review_count": 2},
    "required_status_checks": {"strict": True, "contexts": ["ci"]}}})

CLEAN_CODEOWNERS = """
# CODEOWNERS
* @myorg/core-team
/.github/workflows/ @myorg/platform-team
"""

CLEAN_OIDC = json.dumps({"oidc_trust": {
    "provider": "token.actions.githubusercontent.com",
    "sub": "repo:myorg/myrepo:environment:production",
    "aud": "sts.amazonaws.com"}})


def test_clean_controls_zero_non_info():
    from app.cicd_pipeline import analyze_cicd_pipeline

    for name, fixture in [("gh", CLEAN_GH), ("gitlab", CLEAN_GITLAB),
                          ("azure", CLEAN_AZURE), ("jenkins", CLEAN_JENKINS),
                          ("protection", CLEAN_PROTECTION),
                          ("codeowners", CLEAN_CODEOWNERS),
                          ("oidc", CLEAN_OIDC)]:
        result = analyze_cicd_pipeline(fixture, source=name)
        assert non_info(result) == [], (name, [
            (f.metadata.get("check_id"), f.title) for f in non_info(result)])


# ---------------------------------------------------------------- traps
TRAPS = {
    "prt_without_head_checkout": f"""
name: labeler
on: pull_request_target
permissions:
  contents: read
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          persist-credentials: false
      - run: make label
""",
    "event_via_env_not_run": """
name: triage
on: issues
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
""",
    "sha_pin_with_version_comment": f"""
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA} # v4.2.2
""",
    "curl_download_with_checksum": """
name: ci
on: push
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl -fsSLO https://example.invalid/tool.tar.gz
          sha256sum -c tool.tar.gz.sha256
          tar xzf tool.tar.gz
""",
    "self_hosted_private_dispatch_only": """
name: internal
on: workflow_dispatch
permissions:
  contents: read
# repository visibility: private
jobs:
  b:
    runs-on: [self-hosted, linux]
    steps:
      - run: make internal
""",
    "job_level_id_token_with_environment": f"""
name: deploy
on: workflow_dispatch
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@{SHA}
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
""",
    "codeowners_star_covers_workflows": "# CODEOWNERS\n* @myorg/core-team\n",
    "cache_hashfiles_key": f"""
name: ci
on: pull_request
permissions:
  contents: read
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@{SHA}
        with:
          path: ~/.cache/pip
          key: pip-${{{{ hashFiles('requirements.txt') }}}}
          restore-keys: pip-
""",
}


def test_traps_zero_at_least_medium():
    from app.cicd_pipeline import analyze_cicd_pipeline

    assert len(TRAPS) >= 5
    for name, fixture in TRAPS.items():
        result = analyze_cicd_pipeline(fixture, source=name)
        assert at_least_medium(result) == [], (name, [
            (f.metadata.get("check_id"), f.title)
            for f in at_least_medium(result)])


# ---------------------------------------------------------------- robustness
def test_malformed_yaml_no_crash_and_redaction():
    from app.cicd_pipeline import analyze_cicd_pipeline

    bad = "on: [unclosed\njobs:\n\t- run: echo ${{ secrets.X }}\n  ::::\n" \
          "password: " + SECRET + "\n"
    result = analyze_cicd_pipeline(bad, source="broken.yml")
    assert result.errors  # parse problem recorded, not raised
    blob = json.dumps(result.to_scan_result().to_dict())
    assert SECRET not in blob
    assert analyze_cicd_pipeline(None).errors
    # Zero input is a no-input finding, never clean (dogfood).
    empty = analyze_cicd_pipeline("")
    assert [f.metadata["check_id"] for f in empty.findings] == [
        "cicd_pipeline.no_pipeline_found"]
    assert empty.summary["status"] == "no-input"
    assert analyze_cicd_pipeline(12345).errors


def test_dict_input_and_scan_result_contract():
    from app.cicd_pipeline import analyze_cicd_pipeline

    result = analyze_cicd_pipeline(
        {"branch_protection": {"protected": False}}, source="export.json")
    assert "cicd_pipeline.branch_protection_absent" in check_ids(result)
    scan = result.to_scan_result()
    assert scan.scanner_name == "cicd_pipeline"
    assert result.to_scan_result(scanner_name="custom").scanner_name == "custom"
    assert result.summary["by_check_id"]
    assert all(f.confidence != "VERIFIED" for f in result.findings)


def test_paths_walk_recognises_pipeline_files(tmp_path):
    from app.cicd_pipeline import analyze_cicd_pipeline_paths

    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(PLANTED["cicd_pipeline.curl_pipe_shell"])
    (tmp_path / ".gitlab-ci.yml").write_text(
        PLANTED["cicd_pipeline.allow_failure_security_job"])
    (tmp_path / "Jenkinsfile").write_text(CLEAN_JENKINS)
    (tmp_path / "azure-pipelines.yml").write_text(CLEAN_AZURE)
    (tmp_path / "CODEOWNERS").write_text(CLEAN_CODEOWNERS)
    (tmp_path / "branch-protection.json").write_text(CLEAN_PROTECTION)
    (tmp_path / "random.txt").write_text("curl https://x.invalid | sh\n")
    result = analyze_cicd_pipeline_paths([str(tmp_path)])
    ids = check_ids(result)
    assert "cicd_pipeline.curl_pipe_shell" in ids
    assert "cicd_pipeline.allow_failure_security_job" in ids
    # unrecognised file in a walked dir is not analysed
    assert result.summary["files"] == 6
    missing = analyze_cicd_pipeline_paths([str(tmp_path / "nope")])
    assert missing.errors


def test_scanner_contract(tmp_path):
    from app.cicd_pipeline import CicdPipelineScanner

    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(PLANTED["cicd_pipeline.permissions_write_all"])
    settings = SimpleNamespace(cicd_pipeline_paths=[str(tmp_path)])
    scan = CicdPipelineScanner(None, settings).scan()
    assert scan.scanner_name == "cicd_pipeline"
    assert "cicd_pipeline.permissions_write_all" in {
        f.metadata.get("check_id") for f in scan.findings}
    empty = CicdPipelineScanner(None, SimpleNamespace()).scan()
    assert empty.findings == []
    assert empty.metadata.get("enabled") is False


def test_dogfood_repo_github_if_present():
    """Run over WebRipper's own .github if present; record, don't fix.

    Findings are recorded in the summary, not asserted zero unless the
    directory is absent (then zero files must report no-input, never
    clean -- dogfood false-clean grade A).
    """
    from app.cicd_pipeline import analyze_cicd_pipeline_paths

    repo = Path(__file__).resolve().parents[1]
    github_dir = repo / ".github"
    result = analyze_cicd_pipeline_paths([str(repo)])
    assert result is not None
    if not github_dir.is_dir():
        assert result.summary["files"] == 0
        assert result.summary["status"] == "no-input"
        assert [f.metadata["check_id"] for f in result.findings] == [
            "cicd_pipeline.no_pipeline_found"]
    else:
        # completes and records whatever it finds; no zero assertion
        assert result.summary["files"] >= 1
        for f in result.findings:
            assert f.confidence != "VERIFIED"
    # explicit .github path also completes either way
    direct = analyze_cicd_pipeline_paths([str(github_dir)])
    assert direct is not None
    if not github_dir.is_dir():
        assert direct.errors
