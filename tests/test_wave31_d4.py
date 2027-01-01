"""Wave 31 D4: container_k8s corpus discovery + differential.

Local fixtures only (provided cluster/workload/image/registry
snapshots + admission/deploy/pull activity aggregates).
Discovery is corpus-seeded offline; aggregates are provided data,
never VERIFIED; no cluster/registry API is called and no
credential is used.
"""
from __future__ import annotations

import copy
import json

from app.container_k8s import (
    ContainerK8sScanner, analyze_container_differential,
    analyze_container_k8s_files, discover_container_corpus)
from app.models import RipReport, RipperSettings

_FP = "fp-pull-" + "ab" * 16
_POLICY = "policy-" + "cd" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _workload(name, **over):
    workload = {
        "workload": name, "workload_id": f"id-{name}",
        "namespace": f"ns-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "platform-team",
        "owner_status": "active", "enabled": True,
        "image": "registry.example.invalid/app:1.2.3@sha256:"
                 + "a" * 64,
        "base_image": "python:3.12",
        "image_signature_verification_enabled": True,
        "admission_policy_enforced": True,
        "pod_security_enforced": True,
        "network_policy_default_deny_enabled": True,
        "runtime_monitoring_enabled": True,
        "registry_scanning_enabled": True,
        "audit_logging_enabled": True,
        "audit_retention_days": 365,
        "service_account_token_age_days": 30,
        "namespace_count": 10,
        "support_status": "supported",
        "last_review_days_ago": 30, "last_activity_days_ago": 0,
        "image_pull_secret_fingerprints": [
            f"fp-{name}-" + "12" * 8],
    }
    workload.update(over)
    return workload


def _bad_corpus():
    prod = {"environment": "production"}
    unpinned_export = {"deploy.yaml": (
        "apiVersion: apps/v1\nkind: Deployment\n"
        "metadata: {name: unpinned, namespace: prod}\n"
        "spec:\n  template:\n    metadata: "
        "{labels: {app: unpinned}}\n    spec:\n"
        "      containers:\n      - name: c\n"
        "        image: nginx:latest\n"
        "        securityContext: {runAsUser: 1000, "
        "runAsNonRoot: true}\n")}
    workloads = [
        _workload("sig-off",
                  image_signature_verification_enabled=False,
                  **prod),
        _workload("admission-off",
                  admission_policy_enforced=False, **prod),
        _workload("pss-off", pod_security_enforced=False, **prod),
        _workload("netpol-off",
                  network_policy_default_deny_enabled=False,
                  **prod),
        _workload("runtime-off", runtime_monitoring_enabled=False,
                  **prod),
        _workload("scan-off", registry_scanning_enabled=False,
                  **prod),
        _workload("audit-off", audit_logging_enabled=False,
                  **prod),
        _workload("retention-short", audit_retention_days=14,
                  **prod),
        _workload("stale-token",
                  service_account_token_age_days=400, **prod),
        _workload("ns-sprawl", namespace_count=120, **prod),
        # Base-analyzer driven: nested export floats the image.
        _workload("unpinned-wl", export=unpinned_export, **prod),
        _workload("privileged-wl", capabilities=["SYS_ADMIN"],
                  **prod),
        _workload("root-wl", run_as_user=0, **prod),
        _workload("hostns-wl", host_network=True, **prod),
        _workload("eol-wl", base_image="ubuntu:18.04", **prod),
        _workload("vuln-wl", vuln_ids=["VULN-WAVE31-1"], **prod),
        _workload("cred-prod", namespace="prod-a",
                  image_pull_secret_fingerprints=[_FP], **prod),
        _workload("cred-lab", namespace="lab-a",
                  environment="lab",
                  image_pull_secret_fingerprints=[_FP]),
        _workload("policy-a",
                  admission_policy_fingerprints=[_POLICY], **prod),
        _workload("policy-b",
                  admission_policy_fingerprints=[_POLICY]),
        _workload("ownerless", owner="", **prod),
        _workload("legacy-owner", owner_status="terminated"),
        _workload("retired-wl", status="decommissioned",
                  enabled=True),
        _workload("dup-a", workload_id="id-duplicate"),
        _workload("dup-b", workload_id="id-duplicate"),
        _workload("stale-review", criticality="critical",
                  last_review_days_ago=500),
        _workload("silent-wl", criticality="critical",
                  last_activity_days_ago=45),
    ]
    for i in range(4):
        workloads.append(_workload(
            f"drift-{i}", policy_group="acme-container",
            image_signature_verification_enabled=(i != 0)))
    events = [
        {"workload": "ghost-wl", "status": "success",
         "kind": "deploy"},
        {"workload": "sig-off", "status": "success",
         "action": "create_cluster_role_binding"},
    ]
    return workloads, events


_DISCOVERY_EXPECTED = {
    "container_k8s.discovery.image_signature_verification_disabled_prod_workload",
    "container_k8s.discovery.admission_policy_enforcement_disabled_prod_workload",
    "container_k8s.discovery.pod_security_enforcement_disabled_prod_workload",
    "container_k8s.discovery.network_policy_default_deny_disabled_prod_workload",
    "container_k8s.discovery.runtime_monitoring_disabled_prod_workload",
    "container_k8s.discovery.registry_scanning_disabled_prod_workload",
    "container_k8s.discovery.audit_logging_disabled_prod_workload",
    "container_k8s.discovery.short_audit_retention_prod_workload",
    "container_k8s.discovery.stale_service_account_token_prod_workload",
    "container_k8s.discovery.namespace_sprawl_prod_workload",
    "container_k8s.discovery.unpinned_image_indicator_prod_workload",
    "container_k8s.discovery.privileged_container_indicator_prod_workload",
    "container_k8s.discovery.root_user_indicator_prod_workload",
    "container_k8s.discovery.host_namespace_indicator_prod_workload",
    "container_k8s.discovery.eol_base_image_indicator_prod_workload",
    "container_k8s.discovery.vulnerable_image_indicator_prod_workload",
    "container_k8s.discovery.image_pull_secret_fingerprint_shared_across_namespaces",
    "container_k8s.discovery.image_pull_secret_fingerprint_shared_prod_nonprod",
    "container_k8s.discovery.admission_policy_fingerprint_shared_across_workloads",
    "container_k8s.discovery.policy_drift_outlier",
    "container_k8s.discovery.ownerless_prod_workload",
    "container_k8s.discovery.terminated_owner_active_workload",
    "container_k8s.discovery.decommissioned_workload_still_running",
    "container_k8s.discovery.duplicate_workload_identity",
    "container_k8s.discovery.stale_review_critical_workload",
    "container_k8s.discovery.silent_critical_workload",
    "container_k8s.discovery.activity_unknown_workload",
    "container_k8s.discovery.activity_privileged_deploy_aggregate",
}


def test_discovery_bad_corpus_all_checks_possible_ceiling():
    workloads, events = _bad_corpus()
    findings, inventory = discover_container_corpus(
        workloads, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert inventory["workloads"] == len(workloads)
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["provided_data_only"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert all(f.metadata["tier"] == "observed" for f in findings)
    assert _FP not in " ".join(
        f.title + f.evidence + f.description for f in findings)
    assert _POLICY not in " ".join(
        f.title + f.evidence + f.description for f in findings)


def test_discovery_clean_corpus_quiet():
    workloads = [_workload(
        f"clean-{i}",
        environment="production" if i == 0 else "standard",
        criticality="critical" if i == 1 else "standard")
        for i in range(4)]
    events = [{"workload": "clean-0", "status": "success",
               "kind": "deploy"}]
    findings, _ = discover_container_corpus(
        workloads, events=events)
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_workloads = [
        _workload("controls", environment="production"),
        _workload("cred-a", namespace="ns-a",
                  image_pull_secret_fingerprints=[
                      "fp-a-" + "34" * 8]),
        _workload("cred-b", namespace="ns-b",
                  image_pull_secret_fingerprints=[
                      "fp-b-" + "56" * 8]),
        _workload("owner-src"),
        _workload("retired-wl", status="decommissioned",
                  enabled=False),
        _workload("review-src", last_review_days_ago=200),
    ]
    baseline = {"workloads": baseline_workloads,
                "activity_aggregates": [{
                    "workload": "controls", "status": "success",
                    "kind": "deploy"}]}
    current = copy.deepcopy(baseline)
    by_name = {w["workload"]: w for w in current["workloads"]}
    by_name["controls"].update(
        image_signature_verification_enabled=False,
        admission_policy_enforced=False,
        pod_security_enforced=False,
        network_policy_default_deny_enabled=False,
        runtime_monitoring_enabled=False,
        registry_scanning_enabled=False,
        audit_logging_enabled=False,
        audit_retention_days=7,
        service_account_token_age_days=300,
        namespace_count=80, image="nginx:latest",
        privileged=True, run_as_user=0, host_network=True,
        support_status="deprecated")
    by_name["cred-a"]["image_pull_secret_fingerprints"] = [_FP]
    by_name["cred-b"]["image_pull_secret_fingerprints"] = [_FP]
    by_name["owner-src"]["owner"] = ""
    by_name["retired-wl"]["enabled"] = True
    by_name["review-src"]["last_review_days_ago"] = 700
    current["activity_aggregates"].append(
        {"workload": "shadow-wl", "status": "success",
         "kind": "deploy"})
    return baseline, current


_DIFF_EXPECTED = {
    "container_k8s.diff.image_signature_verification_disabled",
    "container_k8s.diff.admission_policy_enforcement_disabled",
    "container_k8s.diff.pod_security_enforcement_disabled",
    "container_k8s.diff.network_policy_default_deny_disabled",
    "container_k8s.diff.runtime_monitoring_disabled",
    "container_k8s.diff.registry_scanning_disabled",
    "container_k8s.diff.audit_logging_disabled",
    "container_k8s.diff.retention_crossed_threshold",
    "container_k8s.diff.service_account_token_age_crossed_threshold",
    "container_k8s.diff.namespace_count_crossed_threshold",
    "container_k8s.diff.unpinned_image_indicator_appeared",
    "container_k8s.diff.privileged_container_indicator_appeared",
    "container_k8s.diff.root_user_indicator_appeared",
    "container_k8s.diff.host_namespace_indicator_appeared",
    "container_k8s.diff.support_ended",
    "container_k8s.diff.image_pull_secret_fingerprint_newly_shared",
    "container_k8s.diff.workload_became_ownerless_or_terminated",
    "container_k8s.diff.decommissioned_workload_newly_running",
    "container_k8s.diff.review_staleness_crossed_threshold",
    "container_k8s.diff.new_shadow_activity_source",
}


def test_differential_regressions():
    baseline, current = _diff_pair()
    findings, inventory = analyze_container_differential(
        baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert inventory["baseline_workloads"] == 6
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_container_differential(baseline, baseline)[0] == []
    assert analyze_container_differential(current, baseline)[0] == []


def test_traps_nonprod_partial_failed_known_workload_events():
    workloads = [
        _workload("trap-dev", environment="dev",
                  image_signature_verification_enabled=False,
                  admission_policy_enforced=False, owner="",
                  registry_scanning_enabled=False,
                  audit_retention_days=1),
        _workload("trap-retired", status="decommissioned",
                  enabled=False, owner_status="terminated"),
        {"workload": "trap-partial", "environment": "production"},
        # Digest-pinned public image, supported base, non-root:
        # none is an indicator.
        _workload("trap-pinned", environment="production",
                  image="docker.io/library/nginx:1.27@sha256:"
                        + "b" * 64,
                  run_as_user=1000),
    ]
    events = [
        {"workload": "trap-ghost", "status": "failed",
         "action": "deploy_privileged"},
        {"workload": "kube-system-coredns", "status": "success",
         "kind": "deploy"},
        {"workload": "trap-dev", "status": "denied",
         "action": "create_cluster_role_binding"},
    ]
    findings, _ = discover_container_corpus(
        workloads, events=events)
    assert findings == [], _ids(findings)


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    workloads, events = _bad_corpus()
    bundle = {"container_corpus": workloads,
              "container_activity_aggregates": events}
    manifest = (
        "apiVersion: apps/v1\nkind: Deployment\n"
        "metadata: {name: base, namespace: prod}\n"
        "spec:\n  template:\n    metadata: {labels: {app: base}}\n"
        "    spec:\n      containers:\n      - name: c\n"
        "        image: nginx:latest\n")
    result = analyze_container_k8s_files(
        {"container-bundle.json": json.dumps(bundle),
         "deploy.yaml": manifest})
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    # Base findings are untouched by the additive bundle merge.
    assert "k8s.image_unpinned" in _ids(result.findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert result.discovery["workloads"] == len(workloads)
    baseline, current = _diff_pair()
    result2 = analyze_container_k8s_files(
        {}, container_baseline_snapshot=baseline,
        container_current_snapshot=current)
    assert _DIFF_EXPECTED <= _ids(result2.findings)
    assert result2.differential["baseline_workloads"] == 6
    (tmp_path / "container-bundle.json").write_text(
        json.dumps(bundle), encoding="utf-8")
    scanner = ContainerK8sScanner(
        RipReport(url="http://127.0.0.1:8080"),
        RipperSettings(url="http://127.0.0.1:8080",
                       container_k8s_dir=str(tmp_path)))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= {
        f.metadata.get("check_id") for f in scan.findings}
    assert scan.metadata["discovery"]["workloads"] == len(workloads)
    assert all(f.confidence != "VERIFIED" for f in scan.findings)
    assert all(f.tier == "observed" for f in scan.findings)


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.container_diff import CHECK_IDS as DIFF_IDS
    from app.lane_depth import LANE_DEPTH
    catalog = {c.id for c in list_checks("container_k8s")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 151
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["container_k8s"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 12
