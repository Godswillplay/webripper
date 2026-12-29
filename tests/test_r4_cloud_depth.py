"""Round 4 Cloud Depth: AWS/Azure/GCP posture, IAM, storage, IMDS, IaC, secrets."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.approvals import classify_action
from app.models import FileResult, RipReport, RipperSettings, Severity
from app.scan_plan import get_scanner_family
from app.universal import KillSwitch, KillSwitchEngaged, UniversalContext, run_universal_lanes

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cloud"


def _check_ids(result) -> set[str]:
    return {str(f.metadata.get("check_id", "")) for f in result.findings}


def _findings_for_resource(result, needle: str):
    return [
        f for f in result.findings
        if needle in str(f.metadata.get("resource", ""))
        or needle in f.title
        or needle in f.evidence
    ]


# ---------------------------------------------------------------------------
# 1. AWS IAM policies, trust policies, account hygiene, S3, EC2/EKS metadata
# ---------------------------------------------------------------------------

def test_aws_iam_policy_and_trust_checks():
    from app.cloud import analyze_cloud_data

    aws = json.loads((FIXTURES / "aws_posture.json").read_text(encoding="utf-8"))
    ctx = UniversalContext(mode="audit")
    res = analyze_cloud_data(ctx, {"aws": aws})
    ids = _check_ids(res)

    assert res.scanner_name == "cloud_posture"
    assert all(f.tier == "observed" for f in res.findings)
    assert all(f.category == "cloud" for f in res.findings)

    # IAM account hygiene
    assert "aws.iam.root_access_key" in ids
    assert "aws.iam.root_mfa_disabled" in ids
    assert "aws.iam.password_policy_weak" in ids
    assert "aws.iam.user_mfa_disabled" in ids
    assert "aws.iam.stale_access_key" in ids

    # IAM policy checks
    assert "aws.iam.wildcard_admin" in ids
    assert "aws.iam.privilege_escalation" in ids
    assert "aws.iam.not_action_allow" in ids
    assert "aws.iam.not_resource_allow" in ids
    assert "aws.iam.unscoped_secret_access" in ids

    # Trust policies
    assert "aws.iam.trust_wildcard_principal" in ids
    assert "aws.iam.trust_cross_account_no_external_id" in ids
    assert "aws.iam.trust_federated_unrestricted" in ids

    # False-positive guards: deny-guard, scoped assume-role, same-account & ExternalId trusts, alice
    assert not _findings_for_resource(res, "deny-guard-only")
    assert not _findings_for_resource(res, "scoped-assume-role")
    assert not _findings_for_resource(res, "cross-account-with-ext-id")
    assert not _findings_for_resource(res, "same-account-trust")
    assert not _findings_for_resource(res, "alice")

    # Severity checks for critical wildcard admin
    admin_findings = [f for f in res.findings if f.metadata.get("check_id") == "aws.iam.wildcard_admin"]
    assert admin_findings and admin_findings[0].severity == Severity.CRITICAL


def test_aws_s3_and_metadata_checks():
    from app.cloud import analyze_cloud_data

    aws = json.loads((FIXTURES / "aws_posture.json").read_text(encoding="utf-8"))
    ctx = UniversalContext(mode="audit")
    res = analyze_cloud_data(ctx, {"aws": aws})
    ids = _check_ids(res)

    # S3 exposed bucket
    assert "aws.s3.public_access_block_disabled" in ids
    assert "aws.s3.public_acl" in ids
    assert "aws.s3.public_policy" in ids
    assert "aws.s3.encryption_disabled" in ids
    assert "aws.s3.transport_not_enforced" in ids
    assert "aws.s3.versioning_disabled" in ids
    assert "aws.s3.logging_disabled" in ids

    # Hardened bucket emits zero findings
    assert not _findings_for_resource(res, "acme-hardened-artifacts")

    # EC2 / EKS metadata
    assert "aws.metadata.imdsv1_enabled" in ids
    assert "aws.metadata.hop_limit_high" in ids
    assert "aws.metadata.instance_tags_exposed" in ids
    assert "aws.metadata.eks_imdsv1_or_hop_limit" in ids

    # Hardened EC2 emits zero findings
    assert not _findings_for_resource(res, "i-0hardened")


# ---------------------------------------------------------------------------
# 2. Azure RBAC, Entra, Storage/SAS (with redaction), VM/AKS metadata
# ---------------------------------------------------------------------------

def test_azure_rbac_storage_and_metadata_checks():
    from app.cloud import analyze_cloud_data

    azure = json.loads((FIXTURES / "azure_posture.json").read_text(encoding="utf-8"))
    ctx = UniversalContext(mode="audit")
    res = analyze_cloud_data(ctx, {"azure": azure})
    ids = _check_ids(res)

    # RBAC & Entra
    assert "azure.rbac.overbroad_role" in ids
    assert "azure.rbac.custom_role_wildcard" in ids
    assert "azure.rbac.dangerous_permissions" in ids
    assert "azure.auth.legacy_auth_allowed" in ids
    assert "azure.auth.privileged_mfa_missing" in ids
    assert "azure.auth.guest_invite_unrestricted" in ids

    # Storage exposure
    assert "azure.storage.public_blob_access" in ids
    assert "azure.storage.http_allowed" in ids
    assert "azure.storage.tls_outdated" in ids
    assert "azure.storage.shared_key_enabled" in ids
    assert "azure.storage.network_open" in ids
    assert "azure.storage.sas_overbroad" in ids

    # SAS signature must be redacted
    blob = json.dumps(res.to_dict(), default=str)
    assert "SYNTHETICFAKESIGNATURE123456" not in blob

    # Metadata / managed identity / AKS
    assert "azure.metadata.imds_unrestricted" in ids
    assert "azure.metadata.managed_identity_overbroad" in ids
    assert "azure.metadata.aks_workload_identity_off" in ids

    # False-positive guards: hardened resources and scoped reader
    assert not _findings_for_resource(res, "acmehardenedstore")
    assert not _findings_for_resource(res, "app-vm-hardened")
    assert not _findings_for_resource(res, "readonly-sp")


# ---------------------------------------------------------------------------
# 3. GCP IAM, SA keys, org policies, GCS, GCE/GKE metadata
# ---------------------------------------------------------------------------

def test_gcp_iam_storage_and_metadata_checks():
    from app.cloud import analyze_cloud_data

    gcp = json.loads((FIXTURES / "gcp_posture.json").read_text(encoding="utf-8"))
    ctx = UniversalContext(mode="audit")
    res = analyze_cloud_data(ctx, {"gcp": gcp})
    ids = _check_ids(res)

    # IAM & Org policies
    assert "gcp.iam.public_member" in ids
    assert "gcp.iam.primitive_role" in ids
    assert "gcp.iam.privilege_escalation" in ids
    assert "gcp.iam.workload_identity_unrestricted" in ids
    assert "gcp.iam.sa_user_managed_key" in ids
    assert "gcp.iam.org_policy_weak" in ids

    # Storage exposure
    assert "gcp.storage.public_binding" in ids
    assert "gcp.storage.public_access_prevention_off" in ids
    assert "gcp.storage.ubla_disabled" in ids
    assert "gcp.storage.versioning_disabled" in ids
    assert "gcp.storage.logging_disabled" in ids

    # Metadata / GKE
    assert "gcp.metadata.legacy_endpoints_enabled" in ids
    assert "gcp.metadata.gke_concealment_disabled" in ids
    assert "gcp.metadata.default_sa_full_scopes" in ids
    assert "gcp.metadata.project_ssh_keys_allowed" in ids

    # False-positive guards
    assert not _findings_for_resource(res, "acme-gcs-hardened")
    assert not _findings_for_resource(res, "gce-hardened")
    assert not _findings_for_resource(res, "gke-hardened")
    assert not _findings_for_resource(res, "sre@example.com")


# ---------------------------------------------------------------------------
# 4. Snapshot directory: standalone IAM JSON, GCP SA key, Terraform, CFN, ARM
# ---------------------------------------------------------------------------

def test_cloud_snapshot_parsing_and_secret_redaction():
    from app.cloud import analyze_cloud_snapshot, has_cloud_snapshot_files

    snap = FIXTURES / "snapshot"
    assert has_cloud_snapshot_files(str(snap)) is True

    ctx = UniversalContext(mode="audit")
    res = analyze_cloud_snapshot(ctx, str(snap))
    ids = _check_ids(res)

    # Standalone IAM admin policy JSON
    assert "aws.iam.wildcard_admin" in ids
    # Standalone GCP service account key JSON
    assert "gcp.iam.sa_private_key_exposed" in ids
    # Terraform HCL
    assert "aws.s3.public_access_block_disabled" in ids
    assert "aws.metadata.imdsv1_enabled" in ids
    assert "aws.metadata.hop_limit_high" in ids
    assert "azure.storage.http_allowed" in ids
    assert "azure.storage.public_blob_access" in ids
    assert "azure.storage.tls_outdated" in ids
    assert "gcp.metadata.gke_concealment_disabled" in ids
    assert "gcp.metadata.legacy_endpoints_enabled" in ids
    # CloudFormation YAML
    assert "aws.s3.public_acl" in ids
    # ARM JSON
    assert "azure.storage.network_open" in ids

    # Private key material MUST be redacted in all outputs
    blob = json.dumps(res.to_dict(), default=str)
    assert "SYNTHETICTESTKEYMATERIALNOTREAL1234567890" not in blob

    # Safe policy file produces no findings
    assert not [f for f in res.findings if "safe_policy.json" in f.file_path]


# ---------------------------------------------------------------------------
# 5. YAML loader, kill switch, approvals, scan_plan, universal lane wiring
# ---------------------------------------------------------------------------

def test_cloud_yaml_input_and_kill_switch(tmp_path):
    from app.cloud import analyze_cloud_data, load_cloud_input

    yaml_file = tmp_path / "cloud.yaml"
    yaml_file.write_text(
        "aws:\n"
        "  ec2_instances:\n"
        "    - instance_id: i-0yaml\n"
        "      metadata_options:\n"
        "        httpTokens: optional\n"
        "        httpPutResponseHopLimit: 3\n",
        encoding="utf-8",
    )
    data = load_cloud_input(str(yaml_file))
    res = analyze_cloud_data(UniversalContext(mode="audit"), data)
    assert "aws.metadata.imdsv1_enabled" in _check_ids(res)
    assert "aws.metadata.hop_limit_high" in _check_ids(res)

    ctx_killed = UniversalContext(mode="audit", kill_switch=KillSwitch(engaged=True))
    with pytest.raises(KillSwitchEngaged):
        analyze_cloud_data(ctx_killed, data)


def test_cloud_posture_wiring_in_universal_approvals_and_scan_plan(tmp_path):
    assert classify_action("cloud_posture") == "passive"
    assert get_scanner_family("cloud_posture") == "passive"

    aws = json.loads((FIXTURES / "aws_posture.json").read_text(encoding="utf-8"))
    inp = tmp_path / "universal.json"
    inp.write_text(json.dumps({"cloud": {"aws": aws}}), encoding="utf-8")

    settings = RipperSettings(mode="audit", universal_input_file=str(inp))
    out = run_universal_lanes(settings)
    names = {r.scanner_name for r in out["scan_results"]}
    assert "cloud_posture" in names
    assert out["tiers"]["observed"] > 0
    assert any(e["action"] == "cloud_posture" for e in out["audit_log"]["entries"])

    # Also auto-runs from snapshot_dir when cloud files are present
    settings_snap = RipperSettings(
        mode="audit",
        snapshot_dir=str(FIXTURES / "snapshot"),
    )
    out_snap = run_universal_lanes(settings_snap)
    assert "cloud_posture" in {r.scanner_name for r in out_snap["scan_results"]}


def test_cloud_posture_hardened_all_providers_zero_findings():
    from app.cloud import analyze_cloud_data

    clean = {
        "aws": {
            "account_id": "111122223333",
            "iam": {
                "account_summary": {"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1},
                "password_policy": {
                    "MinimumPasswordLength": 16,
                    "RequireSymbols": True,
                    "RequireNumbers": True,
                    "RequireUppercaseCharacters": True,
                    "MaxPasswordAge": 60,
                    "PasswordReusePrevention": 24,
                },
                "policies": [
                    {
                        "name": "least-priv",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": ["s3:GetObject"],
                                    "Resource": "arn:aws:s3:::my-app/config/*",
                                }
                            ],
                        },
                    }
                ],
            },
            "s3_buckets": [
                {
                    "name": "hardened-bkt",
                    "public_access_block": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                    "policy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "s3:*",
                                "Resource": ["arn:aws:s3:::hardened-bkt", "arn:aws:s3:::hardened-bkt/*"],
                                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                            }
                        ],
                    },
                    "encryption": {"enabled": True, "algorithm": "aws:kms"},
                    "versioning": True,
                    "logging": True,
                }
            ],
            "ec2_instances": [
                {
                    "instance_id": "i-clean",
                    "metadata_options": {
                        "httpTokens": "required",
                        "httpPutResponseHopLimit": 1,
                        "httpEndpoint": "enabled",
                        "instanceMetadataTags": "disabled",
                    },
                }
            ],
        },
        "azure": {
            "storage_accounts": [
                {
                    "name": "cleanstore",
                    "allowBlobPublicAccess": False,
                    "supportsHttpsTrafficOnly": True,
                    "minimumTlsVersion": "TLS1_2",
                    "allowSharedKeyAccess": False,
                    "networkAcls": {"defaultAction": "Deny"},
                }
            ],
            "vms": [{"name": "clean-vm", "metadata_egress_restricted": True}],
            "aks_clusters": [
                {
                    "name": "clean-aks",
                    "oidc_issuer_enabled": True,
                    "workload_identity_enabled": True,
                }
            ],
        },
        "gcp": {
            "storage_buckets": [
                {
                    "name": "clean-gcs",
                    "uniformBucketLevelAccess": {"enabled": True},
                    "publicAccessPrevention": "enforced",
                    "versioning": True,
                    "logging": True,
                }
            ],
            "compute_instances": [
                {
                    "name": "clean-gce",
                    "metadata": {
                        "disable-legacy-endpoints": "true",
                        "block-project-ssh-keys": "true",
                    },
                    "service_accounts": [
                        {
                            "email": "app@proj.iam.gserviceaccount.com",
                            "scopes": ["https://www.googleapis.com/auth/logging.write"],
                        }
                    ],
                }
            ],
            "gke_clusters": [
                {
                    "name": "clean-gke",
                    "workloadMetadataConfig": {"mode": "GKE_METADATA"},
                    "disable_legacy_endpoints": True,
                }
            ],
        },
    }
    res = analyze_cloud_data(UniversalContext(mode="audit"), clean)
    assert res.findings == []


# ---------------------------------------------------------------------------
# 6. Cloud credential & metadata SSRF detection gaps in existing scanners
# ---------------------------------------------------------------------------

def test_secret_scanner_detects_aws_temp_key_azure_sas_and_gcp_sa_storage(tmp_path):
    from app.scanners.secrets import SecretScanner

    sample = tmp_path / "cloud_leaks.txt"
    sample.write_text(
        "aws_key = ASIAIOSFODNN7ABCDEF1\n"
        "sas_url = https://acct.blob.core.windows.net/c/f?sv=2021-06-08&ss=b&srt=sco&sp=rwdl&se=2028-01-01T00:00:00Z&sig=FAKEsigVALUE1234567890\n"
        "gcs_url = https://storage.googleapis.com/acme-private-backups/db.sql\n",
        encoding="utf-8",
    )
    report = RipReport(url="https://example.local")
    report.files.append(FileResult(url="https://example.local/cloud_leaks.txt", local_path=str(sample), status=200))
    scanner = SecretScanner(report, RipperSettings())
    res = scanner.scan()
    titles = {f.title for f in res.findings}
    assert "AWS Temporary Access Key" in titles
    assert "Azure SAS Token" in titles
    assert "GCP Storage Bucket" in titles


def test_vulns_imds_signatures_cover_aws_azure_gcp():
    from app.scanners.vulns import _IMDS_SIGNATURES, _SSRF_PAYLOADS

    joined_sigs = " ".join(_IMDS_SIGNATURES).lower()
    joined_payloads = " ".join(_SSRF_PAYLOADS).lower()
    # Azure IMDS
    assert "azenvironment" in joined_sigs
    assert "subscriptionid" in joined_sigs
    # GCP metadata
    assert "metadata.google.internal" in joined_payloads
    assert "computemetadata" in joined_sigs or "service-accounts/default" in joined_sigs


# ---------------------------------------------------------------------------
# 7. Edge cases & bypasses: fake S3 condition, bool SecureTransport, *:*, TF
# ---------------------------------------------------------------------------

def test_cloud_edge_cases_and_bypasses(tmp_path):
    from app.cloud import analyze_cloud_data, analyze_cloud_snapshot

    edge = {
        "aws": {
            "iam": {
                "policies": [
                    {
                        "name": "star-colon-star",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": {"Effect": "Allow", "Action": "*:*", "Resource": "*"},
                        },
                    },
                    {
                        "name": "deny-not-action-safe",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {"Effect": "Deny", "NotAction": "sts:GetCallerIdentity", "Resource": "*"}
                            ],
                        },
                    },
                ]
            },
            "s3_buckets": [
                {
                    "name": "fake-cond-public",
                    "public_access_block": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                    "policy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": "*",
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::fake-cond-public/*",
                                "Condition": {"Bool": {"aws:SecureTransport": "true"}},
                            },
                            {
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "s3:*",
                                "Resource": ["arn:aws:s3:::fake-cond-public", "arn:aws:s3:::fake-cond-public/*"],
                                "Condition": {"Bool": {"aws:SecureTransport": False}},
                            },
                        ],
                    },
                    "encryption": {"enabled": True},
                    "versioning": True,
                    "logging": True,
                }
            ],
        }
    }
    res = analyze_cloud_data(UniversalContext(mode="audit"), edge)
    assert any(
        f.metadata.get("check_id") == "aws.iam.wildcard_admin" and f.metadata.get("resource") == "star-colon-star"
        for f in res.findings
    )
    assert not _findings_for_resource(res, "deny-not-action-safe")
    fake_cond_ids = {f.metadata.get("check_id") for f in _findings_for_resource(res, "fake-cond-public")}
    assert "aws.s3.public_policy" in fake_cond_ids
    assert "aws.s3.transport_not_enforced" not in fake_cond_ids

    # Malformed files in snapshot dir must not crash analyzer; TF GCS binding detected
    (tmp_path / "broken.json").write_text("{not valid json", encoding="utf-8")
    (tmp_path / "broken.yaml").write_text(":\n  - [unclosed", encoding="utf-8")
    (tmp_path / "gcs.tf").write_text(
        'resource "google_storage_bucket_iam_binding" "pub" {\n'
        '  bucket  = "tf-pub-gcs"\n'
        '  role    = "roles/storage.objectViewer"\n'
        '  members = ["allUsers"]\n'
        '}\n',
        encoding="utf-8",
    )
    snap_res = analyze_cloud_snapshot(UniversalContext(mode="audit"), str(tmp_path))
    assert "gcp.storage.public_binding" in _check_ids(snap_res)

    # Empty cloud input returns clean zero-finding ScanResult
    empty_res = analyze_cloud_data(UniversalContext(mode="audit"), {})
    assert empty_res.findings == []
    assert empty_res.metadata["providers"] == []


def test_universal_credential_patterns_include_temp_aws_and_sas(tmp_path):
    from app.universal import analyze_post_exploitation

    (tmp_path / "notes.txt").write_text(
        "temp=ASIAIOSFODNN7ABCDEF1\n"
        "sas=sv=2021-06-08&ss=b&sp=rl&sig=SYNTHETICSASSECRET12345\n",
        encoding="utf-8",
    )
    ctx = UniversalContext(mode="redteam", redteam=True, authorized=True)
    res = analyze_post_exploitation(ctx, snapshot_dir=str(tmp_path))
    cred_types = {f.metadata.get("credential_type") for f in res.findings if f.metadata.get("credential_type")}
    assert "AWS temporary access key id" in cred_types
    assert "Azure SAS token" in cred_types
    blob = json.dumps(res.to_dict(), default=str)
    assert "SYNTHETICSASSECRET12345" not in blob

