"""Round 11 cloud depth: effective-access semantics, network exposure,
storage/policy interplay, guardrails/logging, compute secrets, TF plan JSON.

All inputs are operator-provided fixtures; findings must stay tier=observed
(never VERIFIED from provided data) and secrets must be redacted.
"""

from __future__ import annotations

import json

from app.models import RipperSettings, Severity
from app.universal import UniversalContext


def _run(data):
    from app.cloud import analyze_cloud_data

    res = analyze_cloud_data(UniversalContext(mode="audit"), data)
    assert all(f.tier == "observed" for f in res.findings)
    assert all(f.confidence != "VERIFIED" for f in res.findings)
    return res


def _ids(res):
    return {str(f.metadata.get("check_id", "")) for f in res.findings}


def _for(res, needle):
    return [f for f in res.findings
            if needle in str(f.metadata.get("resource", "")) or needle in f.title]


def _pol(name, statements):
    return {"name": name, "document": {"Version": "2012-10-17",
                                       "Statement": statements}}


# ---------------------------------------------------------------------------
# AWS IAM policy semantics: wildcard patterns, resource breadth, conditions
# ---------------------------------------------------------------------------

def test_aws_action_wildcard_patterns_expand_to_privesc_and_secret_actions():
    res = _run({"aws": {"iam": {"policies": [
        _pol("pattern-privesc", [{"Effect": "Allow",
                                  "Action": ["iam:Attach*", "iam:CreatePolicy*",
                                             "lambda:UpdateFunction*"],
                                  "Resource": "*"}]),
        _pol("pattern-secret", [{"Effect": "Allow",
                                 "Action": "secretsmanager:GetSecret*",
                                 "Resource": "arn:aws:secretsmanager:*:*:secret:*"}]),
        _pol("pattern-readonly", [{"Effect": "Allow",
                                   "Action": ["iam:Get*", "iam:List*", "s3:Get*"],
                                   "Resource": "*"}]),
        _pol("scoped-pattern", [{"Effect": "Allow", "Action": "iam:Attach*",
                                 "Resource": "arn:aws:iam::111122223333:user/ci"}]),
    ]}}})
    assert "aws.iam.privilege_escalation" in _ids(res)
    assert _for(res, "pattern-privesc")
    assert any(f.metadata["check_id"] == "aws.iam.unscoped_secret_access"
               for f in _for(res, "pattern-secret"))
    assert not _for(res, "pattern-readonly")
    assert not _for(res, "scoped-pattern")


def test_aws_resource_breadth_all_roles_and_all_buckets():
    res = _run({"aws": {"iam": {"policies": [
        _pol("all-roles", [{"Effect": "Allow", "Action": "iam:PassRole",
                            "Resource": "arn:aws:iam::111122223333:role/*"}]),
        _pol("any-account-role", [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                   "Resource": "arn:aws:iam::*:role/Admin"}]),
        _pol("all-buckets", [{"Effect": "Allow",
                              "Action": "secretsmanager:GetSecretValue",
                              "Resource": "arn:aws:secretsmanager:us-east-1:111122223333:secret:*"}]),
        _pol("one-role", [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Resource": "arn:aws:iam::111122223333:role/Worker"}]),
    ]}}})
    assert _for(res, "all-roles") and _for(res, "any-account-role")
    assert any(f.metadata["check_id"] == "aws.iam.unscoped_secret_access"
               for f in _for(res, "all-buckets"))
    assert not _for(res, "one-role")


def test_aws_ineffective_conditions_do_not_narrow_admin_or_trust_or_bucket():
    res = _run({"aws": {
        "iam": {
            "policies": [
                _pol("admin-open-ip", [{"Effect": "Allow", "Action": "*",
                                        "Resource": "*",
                                        "Condition": {"IpAddress":
                                                      {"aws:SourceIp": "0.0.0.0/0"}}}]),
                _pol("admin-star-org", [{"Effect": "Allow", "Action": "*",
                                         "Resource": "*",
                                         "Condition": {"StringLike":
                                                       {"aws:PrincipalOrgID": "*"}}}]),
                _pol("admin-mfa", [{"Effect": "Allow", "Action": "*",
                                    "Resource": "*",
                                    "Condition": {"Bool":
                                                  {"aws:MultiFactorAuthPresent": "true"}}}]),
            ],
            "roles": [{
                "name": "wildcard-trust-open-ip",
                "trust_policy": {"Statement": [{
                    "Effect": "Allow", "Principal": "*",
                    "Action": "sts:AssumeRole",
                    "Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}}]},
            }],
        },
        "s3_buckets": [{
            "name": "open-ip-public",
            "public_access_block": {"BlockPublicAcls": False,
                                    "IgnorePublicAcls": False,
                                    "BlockPublicPolicy": False,
                                    "RestrictPublicBuckets": False},
            "policy": {"Statement": [
                {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                 "Resource": "arn:aws:s3:::open-ip-public/*",
                 "Condition": {"IpAddress": {"aws:SourceIp": "::/0"}}},
                {"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                 "Resource": "arn:aws:s3:::open-ip-public/*",
                 "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]},
            "encryption": {"enabled": True}, "versioning": True, "logging": True,
        }],
    }})
    for name in ("admin-open-ip", "admin-star-org"):
        hits = [f for f in _for(res, name)
                if f.metadata["check_id"] == "aws.iam.wildcard_admin"]
        assert hits and hits[0].severity == Severity.CRITICAL, name
        assert any(f.metadata["check_id"] == "aws.iam.ineffective_condition"
                   for f in _for(res, name)), name
    mfa = [f for f in _for(res, "admin-mfa")
           if f.metadata["check_id"] == "aws.iam.wildcard_admin"]
    assert mfa and mfa[0].severity == Severity.HIGH
    assert not any(f.metadata["check_id"] == "aws.iam.ineffective_condition"
                   for f in _for(res, "admin-mfa"))
    assert any(f.metadata["check_id"] == "aws.iam.trust_wildcard_principal"
               for f in _for(res, "wildcard-trust-open-ip"))
    assert any(f.metadata["check_id"] == "aws.s3.public_policy"
               and f.severity == Severity.HIGH
               for f in _for(res, "open-ip-public"))


def test_aws_attached_managed_admin_boundary_and_inline_policies():
    res = _run({"aws": {"iam": {
        "roles": [
            {"name": "admin-no-boundary",
             "attached_policies": ["arn:aws:iam::aws:policy/AdministratorAccess"]},
            {"name": "admin-capped",
             "attached_policies": ["AdministratorAccess"],
             "permission_boundary": {"name": "app-boundary", "document": {
                 "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"],
                                "Resource": "arn:aws:s3:::app/*"}]}}},
            {"name": "admin-fake-boundary",
             "attached_policies": ["PowerUserAccess"],
             "permission_boundary": {"name": "AdministratorAccess"}},
            {"name": "inline-admin",
             "inline_policies": [_pol("inline", [{"Effect": "Allow",
                                                  "Action": "*", "Resource": "*"}])]},
        ],
        "users": [{"user_name": "svc", "mfa_active": True,
                   "attached_policies": ["IAMFullAccess"]}],
        "groups": [{"name": "devs", "attached_policies": ["AdministratorAccess"]}],
    }}})
    assert any(f.metadata["check_id"] == "aws.iam.managed_admin_policy"
               for f in _for(res, "admin-no-boundary"))
    assert not _for(res, "admin-capped")
    assert any(f.metadata["check_id"] == "aws.iam.permission_boundary_ineffective"
               for f in _for(res, "admin-fake-boundary"))
    assert any(f.metadata["check_id"] == "aws.iam.wildcard_admin"
               for f in _for(res, "inline-admin"))
    assert any(f.metadata["check_id"] == "aws.iam.managed_admin_policy"
               for f in _for(res, "svc"))
    assert any(f.metadata["check_id"] == "aws.iam.managed_admin_policy"
               for f in _for(res, "devs"))


def test_aws_scp_guardrail_gaps_and_covering_deny_negative():
    weak = _run({"aws": {"organizations": {"service_control_policies": [
        {"name": "FullAWSAccess", "document": {"Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"}]}},
    ]}}})
    gaps = [f for f in weak.findings
            if f.metadata["check_id"] == "aws.org.scp_guardrail_gap"]
    assert gaps
    blob = " ".join(f.description + f.evidence for f in gaps).lower()
    assert "leaveorganization" in blob and "cloudtrail" in blob

    strong = _run({"aws": {"organizations": {"service_control_policies": [
        {"name": "guardrails", "document": {"Statement": [
            {"Effect": "Deny",
             "Action": ["organizations:LeaveOrganization",
                        "cloudtrail:StopLogging", "cloudtrail:DeleteTrail",
                        "guardduty:DeleteDetector"],
             "Resource": "*"}]}},
    ]}}})
    assert "aws.org.scp_guardrail_gap" not in _ids(strong)
    # No SCP data provided at all -> no guardrail claim from a partial snapshot.
    assert "aws.org.scp_guardrail_gap" not in _ids(_run({"aws": {"iam": {}}}))


def test_aws_passrole_chain_needs_passed_to_service_scoping():
    res = _run({"aws": {"iam": {"policies": [
        _pol("passrole-lambda", [
            {"Effect": "Allow", "Action": "iam:PassRole",
             "Resource": "arn:aws:iam::111122223333:role/*"},
            {"Effect": "Allow", "Action": "lambda:CreateFunction",
             "Resource": "*"}]),
        _pol("passrole-scoped", [
            {"Effect": "Allow", "Action": "iam:PassRole",
             "Resource": "arn:aws:iam::111122223333:role/app-exec",
             "Condition": {"StringEquals":
                           {"iam:PassedToService": "lambda.amazonaws.com"}}},
            {"Effect": "Allow", "Action": "lambda:CreateFunction",
             "Resource": "arn:aws:lambda:us-east-1:111122223333:function:app-*"}]),
        _pol("passrole-alone-scoped", [
            {"Effect": "Allow", "Action": "iam:PassRole",
             "Resource": "arn:aws:iam::111122223333:role/app-exec"}]),
    ]}}})
    assert any(f.metadata["check_id"] == "aws.iam.passrole_chain"
               for f in _for(res, "passrole-lambda"))
    assert not any(f.metadata["check_id"] == "aws.iam.passrole_chain"
                   for f in _for(res, "passrole-scoped"))
    assert not _for(res, "passrole-alone-scoped")


# ---------------------------------------------------------------------------
# Network exposure: SG / NSG / GCP firewall (world, v6, wide ranges, deny wins)
# ---------------------------------------------------------------------------

def test_aws_security_groups_world_sensitive_wide_v6_and_negatives():
    res = _run({"aws": {"security_groups": [
        {"name": "sg-ssh", "ingress": [
            {"protocol": "tcp", "from_port": 22, "to_port": 22,
             "cidr_blocks": ["0.0.0.0/0"]}]},
        {"name": "sg-db-v6", "ingress": [
            {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306,
             "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]},
        {"name": "sg-all", "ingress": [
            {"protocol": "-1", "from_port": 0, "to_port": 0,
             "cidr_blocks": ["0.0.0.0/0"]}],
         "egress": [{"protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}]},
        {"name": "sg-wide", "ingress": [
            {"protocol": "tcp", "from_port": 8000, "to_port": 9000,
             "cidr_blocks": ["0.0.0.0/0"]}]},
        {"name": "sg-range-covers-rdp", "ingress": [
            {"protocol": "tcp", "from_port": 3000, "to_port": 4000,
             "cidr_blocks": ["0.0.0.0/0"]}]},
        {"name": "sg-web", "ingress": [
            {"protocol": "tcp", "from_port": 443, "to_port": 443,
             "cidr_blocks": ["0.0.0.0/0", "::/0"]},
            {"protocol": "tcp", "from_port": 22, "to_port": 22,
             "cidr_blocks": ["203.0.113.10/32"]},
            {"protocol": "tcp", "from_port": 5432, "to_port": 5432,
             "security_groups": ["sg-app"]}],
         "egress": [{"protocol": "tcp", "from_port": 443, "to_port": 443,
                     "cidr_blocks": ["0.0.0.0/0"]}]},
    ]}})
    assert any(f.metadata["check_id"] == "aws.network.sg_world_open_sensitive"
               for f in _for(res, "sg-ssh"))
    assert any(f.metadata["check_id"] == "aws.network.sg_world_open_sensitive"
               for f in _for(res, "sg-db-v6"))
    assert any(f.metadata["check_id"] == "aws.network.sg_world_open_wide"
               for f in _for(res, "sg-all"))
    assert any(f.metadata["check_id"] == "aws.network.sg_egress_unrestricted"
               for f in _for(res, "sg-all"))
    assert any(f.metadata["check_id"] == "aws.network.sg_world_open_wide"
               for f in _for(res, "sg-wide"))
    assert any(f.metadata["check_id"] == "aws.network.sg_world_open_sensitive"
               for f in _for(res, "sg-range-covers-rdp"))
    assert not _for(res, "sg-web")


def test_azure_nsg_world_open_and_earlier_deny_suppresses():
    def rule(name, prio, access, ports, src="Internet"):
        return {"name": name, "priority": prio, "direction": "Inbound",
                "access": access, "protocol": "Tcp",
                "source_address_prefix": src, "destination_port_range": ports}

    res = _run({"azure": {"network_security_groups": [
        {"name": "nsg-rdp", "security_rules": [rule("rdp", 100, "Allow", "3389")]},
        {"name": "nsg-wide", "security_rules": [rule("wide", 100, "Allow", "1024-65535", "*")]},
        {"name": "nsg-guarded", "security_rules": [
            rule("deny-ssh", 90, "Deny", "22"),
            rule("allow-ssh", 100, "Allow", "22")]},
        {"name": "nsg-web", "security_rules": [
            rule("https", 100, "Allow", "443"),
            rule("ssh-office", 110, "Allow", "22", "203.0.113.0/24")]},
    ]}})
    assert any(f.metadata["check_id"] == "azure.network.nsg_world_open_sensitive"
               for f in _for(res, "nsg-rdp"))
    assert any(f.metadata["check_id"] == "azure.network.nsg_world_open_wide"
               for f in _for(res, "nsg-wide"))
    assert not _for(res, "nsg-guarded")
    assert not _for(res, "nsg-web")


def test_gcp_firewall_world_open_disabled_and_deny_priority():
    res = _run({"gcp": {"firewall_rules": [
        {"name": "fw-ssh", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
         "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
        {"name": "fw-all", "direction": "INGRESS", "sourceRanges": ["::/0"],
         "allowed": [{"IPProtocol": "all"}]},
        {"name": "fw-disabled", "direction": "INGRESS", "disabled": True,
         "sourceRanges": ["0.0.0.0/0"],
         "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
        {"name": "fw-guarded-allow", "direction": "INGRESS", "priority": 1000,
         "sourceRanges": ["0.0.0.0/0"],
         "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}]},
        {"name": "fw-guarded-deny", "direction": "INGRESS", "priority": 500,
         "sourceRanges": ["0.0.0.0/0"],
         "denied": [{"IPProtocol": "tcp", "ports": ["5432"]}]},
        {"name": "fw-web", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
         "allowed": [{"IPProtocol": "tcp", "ports": ["80", "443"]}]},
    ]}})
    assert any(f.metadata["check_id"] == "gcp.network.firewall_world_open_sensitive"
               for f in _for(res, "fw-ssh"))
    assert any(f.metadata["check_id"] == "gcp.network.firewall_world_open_wide"
               for f in _for(res, "fw-all"))
    assert not _for(res, "fw-disabled")
    assert not _for(res, "fw-guarded")
    assert not _for(res, "fw-web")


# ---------------------------------------------------------------------------
# S3 interplay, KMS, Lambda resource policies, RDS/EBS
# ---------------------------------------------------------------------------

def _bucket(name, pab_all, statements, **kw):
    b = {"name": name,
         "public_access_block": {"BlockPublicAcls": pab_all,
                                 "IgnorePublicAcls": pab_all,
                                 "BlockPublicPolicy": pab_all,
                                 "RestrictPublicBuckets": pab_all},
         "policy": {"Statement": statements},
         "encryption": {"enabled": True}, "versioning": True, "logging": True}
    b.update(kw)
    return b


_TLS_DENY = {"Effect": "Deny", "Principal": "*", "Action": "s3:*",
             "Resource": "arn:aws:s3:::x/*",
             "Condition": {"Bool": {"aws:SecureTransport": "false"}}}


def test_s3_public_access_block_neutralizes_but_latent_policy_remains():
    pub = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
           "Resource": "arn:aws:s3:::x/*"}
    res = _run({"aws": {"account_id": "111122223333", "s3_buckets": [
        _bucket("latent-public", True, [pub, _TLS_DENY]),
        _bucket("live-public", False, [pub, _TLS_DENY]),
        _bucket("not-principal", True, [
            {"Effect": "Allow", "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"},
             "Action": "s3:GetObject", "Resource": "arn:aws:s3:::x/*"}, _TLS_DENY]),
        _bucket("external-writer", True, [
            {"Effect": "Allow",
             "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
             "Action": "s3:PutObject", "Resource": "arn:aws:s3:::x/*"}, _TLS_DENY]),
        _bucket("external-org-scoped", True, [
            {"Effect": "Allow",
             "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
             "Action": "s3:GetObject", "Resource": "arn:aws:s3:::x/*",
             "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}},
            _TLS_DENY]),
        _bucket("acls-enabled", True, [_TLS_DENY],
                object_ownership="BucketOwnerPreferred"),
        _bucket("acls-enforced-off", True, [_TLS_DENY],
                object_ownership="BucketOwnerEnforced"),
    ]}})
    latent = [f for f in _for(res, "latent-public")
              if f.metadata["check_id"] == "aws.s3.public_policy"]
    assert latent and latent[0].severity == Severity.LOW
    assert latent[0].metadata.get("neutralized_by_pab") is True
    live = [f for f in _for(res, "live-public")
            if f.metadata["check_id"] == "aws.s3.public_policy"]
    assert live and live[0].severity == Severity.HIGH
    assert any(f.metadata["check_id"] == "aws.s3.not_principal_allow"
               for f in _for(res, "not-principal"))
    assert any(f.metadata["check_id"] == "aws.s3.external_principal"
               for f in _for(res, "external-writer"))
    assert not _for(res, "external-org-scoped")
    assert any(f.metadata["check_id"] == "aws.s3.acls_enabled"
               for f in _for(res, "acls-enabled"))
    assert not _for(res, "acls-enforced-off")


def test_aws_kms_lambda_rds_ebs_eks_exposure():
    res = _run({"aws": {
        "account_id": "111122223333",
        "kms_keys": [
            {"name": "key-public", "enable_key_rotation": False,
             "policy": {"Statement": [{"Effect": "Allow", "Principal": "*",
                                       "Action": "kms:Decrypt", "Resource": "*"}]}},
            {"name": "key-external", "enable_key_rotation": True,
             "policy": {"Statement": [{
                 "Effect": "Allow",
                 "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                 "Action": "kms:Decrypt", "Resource": "*"}]}},
            {"name": "key-scoped", "enable_key_rotation": True,
             "policy": {"Statement": [{
                 "Effect": "Allow",
                 "Principal": {"AWS": "arn:aws:iam::111122223333:role/app"},
                 "Action": "kms:Decrypt", "Resource": "*",
                 "Condition": {"StringEquals":
                               {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}}]}},
        ],
        "lambda_functions": [
            {"name": "fn-public", "resource_policy": {"Statement": [
                {"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"}]},
             "environment": {"variables": {"DB_PASSWORD": "SyntheticPw!23456789",
                                           "TABLE": "orders"}}},
            {"name": "fn-deputy", "resource_policy": {"Statement": [
                {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                 "Action": "lambda:InvokeFunction"}]}},
            {"name": "fn-scoped", "resource_policy": {"Statement": [
                {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                 "Action": "lambda:InvokeFunction",
                 "Condition": {"ArnLike": {"aws:SourceArn":
                                           "arn:aws:s3:::app-bucket"}}}]},
             "environment": {"variables": {
                 "SECRET_ARN": "arn:aws:secretsmanager:us-east-1:111122223333:secret:app"}}},
        ],
        "rds_instances": [
            {"name": "db-public", "publicly_accessible": True,
             "storage_encrypted": False, "backup_retention_period": 0},
            {"name": "db-private", "publicly_accessible": False,
             "storage_encrypted": True, "backup_retention_period": 7},
        ],
        "ebs_snapshots": [
            {"id": "snap-public", "encrypted": False, "shared_with": ["all"]},
            {"id": "snap-private", "encrypted": True, "shared_with": []},
        ],
        "eks_clusters": [
            {"name": "eks-public", "endpoint_public_access": True,
             "public_access_cidrs": ["0.0.0.0/0"],
             "secrets_encryption_enabled": False,
             "control_plane_logging": False,
             "node_metadata_options": {"httpTokens": "required",
                                       "httpPutResponseHopLimit": 1}},
            {"name": "eks-private", "endpoint_public_access": False,
             "secrets_encryption_enabled": True, "control_plane_logging": True,
             "node_metadata_options": {"httpTokens": "required",
                                       "httpPutResponseHopLimit": 1}},
        ],
    }})
    ids = _ids(res)
    for expected in ("aws.kms.public_key_policy", "aws.kms.rotation_disabled",
                     "aws.kms.external_access", "aws.lambda.public_resource_policy",
                     "aws.lambda.confused_deputy", "aws.lambda.env_secret",
                     "aws.rds.publicly_accessible", "aws.rds.unencrypted",
                     "aws.rds.backups_disabled", "aws.ebs.snapshot_public",
                     "aws.ebs.unencrypted", "aws.eks.public_endpoint",
                     "aws.eks.secrets_encryption_disabled",
                     "aws.eks.control_plane_logging_disabled"):
        assert expected in ids, expected
    for clean in ("key-scoped", "fn-scoped", "db-private", "snap-private",
                  "eks-private"):
        assert not _for(res, clean), clean
    assert "SyntheticPw!23456789" not in json.dumps(res.to_dict(), default=str)


# ---------------------------------------------------------------------------
# Logging / guardrails (presence-gated) and compute-config secrets
# ---------------------------------------------------------------------------

def test_logging_guardrails_only_when_section_provided():
    res = _run({"aws": {"logging": {
        "cloudtrail": {"enabled": True, "multi_region": False,
                       "log_file_validation": False, "encrypted": False},
        "guardduty": {"enabled": False},
        "config": {"enabled": False},
        "vpc_flow_logs": {"enabled": False},
    }}, "azure": {"logging": {
        "activity_log_retention_days": 30,
        "defender": {"enabled": False},
        "diagnostic_settings": {"enabled": False},
    }}, "gcp": {"logging": {"audit_log_config": [
        {"service": "storage.googleapis.com", "log_types": ["ADMIN_READ"],
         "data_read_enabled": False}]}}})
    ids = _ids(res)
    for expected in ("aws.logging.cloudtrail_gap",
                     "aws.logging.guardduty_disabled",
                     "aws.logging.config_disabled",
                     "aws.logging.vpc_flow_logs_disabled",
                     "azure.logging.defender_disabled",
                     "azure.logging.diagnostic_gap",
                     "gcp.logging.audit_log_gap"):
        assert expected in ids, expected

    clean = _run({"aws": {"logging": {
        "cloudtrail": {"enabled": True, "multi_region": True,
                       "log_file_validation": True, "encrypted": True},
        "guardduty": {"enabled": True}, "config": {"enabled": True},
        "vpc_flow_logs": {"enabled": True}}}})
    assert clean.findings == []
    # Partial snapshots without a logging section make no logging claim.
    assert not [f for f in _run({"aws": {"iam": {}}}).findings
                if "logging" in f.metadata["check_id"]]


def test_user_data_and_custom_data_secrets_redacted_placeholders_ignored():
    secret = "SyntheticUserDataPw!98765"
    res = _run({
        "aws": {"ec2_instances": [
            {"instance_id": "i-secret",
             "metadata_options": {"httpTokens": "required",
                                  "httpPutResponseHopLimit": 1},
             "user_data": "#!/bin/bash\nexport DB_PASSWORD=" + secret +
                          "\ncurl -H 'Authorization: Bearer synthetic-token-1234567890' x"},
            {"instance_id": "i-clean",
             "metadata_options": {"httpTokens": "required",
                                  "httpPutResponseHopLimit": 1},
             "user_data": "#!/bin/bash\nyum install -y httpd\n"
                          "TOKEN=$(curl -X PUT http://169.254.169.254/latest/api/token)\n"
                          "DB_PASSWORD=${DB_PASSWORD}\n# password=CHANGE_ME"},
        ]},
        "azure": {"vms": [
            {"name": "vm-secret", "metadata_egress_restricted": True,
             "custom_data": "admin_password = '" + secret + "'"},
            {"name": "vm-clean", "metadata_egress_restricted": True,
             "custom_data": "apt-get update && apt-get install -y nginx"},
        ]},
    })
    assert any(f.metadata["check_id"] == "aws.ec2.userdata_secret"
               for f in _for(res, "i-secret"))
    assert any(f.metadata["check_id"] == "azure.vm.customdata_secret"
               for f in _for(res, "vm-secret"))
    assert not _for(res, "i-clean") and not _for(res, "vm-clean")
    blob = json.dumps(res.to_dict(), default=str)
    assert secret not in blob and "synthetic-token-1234567890" not in blob


# ---------------------------------------------------------------------------
# Azure KeyVault / SQL / AKS, custom-role effective actions, PIM + guest
# ---------------------------------------------------------------------------

def test_azure_keyvault_sql_aks_and_rbac_effective_actions():
    res = _run({"azure": {
        "rbac": {
            "role_assignments": [
                {"principal": "guest-vendor", "principal_type": "Guest",
                 "role": "Contributor",
                 "scope": "/subscriptions/sub-1"},
                {"principal": "pim-admin", "principal_type": "User",
                 "role": "Owner", "scope": "/subscriptions/sub-1",
                 "assignment_type": "eligible"},
            ],
            "role_definitions": [
                {"name": "near-owner", "properties": {
                    "assignableScopes": ["/subscriptions/sub-1"],
                    "permissions": [{"actions": ["*"],
                                     "notActions": [
                                         "Microsoft.Authorization/roleAssignments/write"]}]}},
                {"name": "data-wildcard", "properties": {
                    "assignableScopes": ["/subscriptions/sub-1/resourceGroups/app"],
                    "permissions": [{"actions": ["Microsoft.Storage/storageAccounts/read"],
                                     "dataActions": ["*"], "notDataActions": []}]}},
                {"name": "scoped-reader", "properties": {
                    "assignableScopes": ["/subscriptions/sub-1/resourceGroups/app"],
                    "permissions": [{"actions": [
                        "Microsoft.Storage/storageAccounts/read"],
                        "notActions": []}]}},
            ],
        },
        "key_vaults": [
            {"name": "kv-open", "properties": {
                "enablePurgeProtection": False, "enableSoftDelete": False,
                "publicNetworkAccess": "Enabled",
                "networkAcls": {"defaultAction": "Allow"},
                "enableRbacAuthorization": False},
             "access_policies": [{"object_id": "sp-1", "permissions": {
                 "secrets": ["get", "list", "set", "delete"],
                 "keys": ["get", "list"]}}]},
            {"name": "kv-hardened", "properties": {
                "enablePurgeProtection": True, "enableSoftDelete": True,
                "publicNetworkAccess": "Disabled",
                "networkAcls": {"defaultAction": "Deny"},
                "enableRbacAuthorization": True}},
        ],
        "sql_servers": [
            {"name": "sql-open", "public_network_access_enabled": True,
             "minimal_tls_version": "1.0",
             "firewall_rules": [{"name": "world", "start_ip": "0.0.0.0",
                                 "end_ip": "255.255.255.255"}]},
            {"name": "sql-azure-svc", "public_network_access_enabled": True,
             "firewall_rules": [{"name": "azure", "start_ip": "0.0.0.0",
                                 "end_ip": "0.0.0.0"}]},
            {"name": "sql-private", "public_network_access_enabled": False,
             "minimal_tls_version": "1.2", "firewall_rules": []},
        ],
        "aks_clusters": [
            {"name": "aks-public", "oidc_issuer_enabled": True,
             "workload_identity_enabled": True,
             "private_cluster_enabled": False,
             "authorized_ip_ranges": ["0.0.0.0/0"],
             "local_accounts_enabled": True, "azure_rbac_enabled": False},
            {"name": "aks-private", "oidc_issuer_enabled": True,
             "workload_identity_enabled": True,
             "private_cluster_enabled": True,
             "local_accounts_enabled": False, "azure_rbac_enabled": True},
        ],
    }})
    ids = _ids(res)
    for expected in ("azure.rbac.guest_privileged",
                     "azure.rbac.custom_role_wildcard",
                     "azure.keyvault.purge_protection_disabled",
                     "azure.keyvault.soft_delete_disabled",
                     "azure.keyvault.public_network_access",
                     "azure.keyvault.access_policy_broad",
                     "azure.sql.firewall_world_open",
                     "azure.sql.tls_outdated",
                     "azure.aks.public_api",
                     "azure.aks.local_accounts_enabled"):
        assert expected in ids, expected
    assert any(f.metadata["check_id"] == "azure.rbac.custom_role_wildcard"
               for f in _for(res, "near-owner"))
    assert any(f.metadata["check_id"] == "azure.rbac.custom_role_wildcard"
               for f in _for(res, "data-wildcard"))
    # 0.0.0.0-0.0.0.0 is "allow Azure services", not the whole internet.
    assert not any(f.metadata["check_id"] == "azure.sql.firewall_world_open"
                   for f in _for(res, "sql-azure-svc"))
    for clean in ("pim-admin", "scoped-reader", "kv-hardened", "sql-private",
                  "aks-private"):
        assert not _for(res, clean), clean


# ---------------------------------------------------------------------------
# GCP custom roles, conditional bindings, SA impersonation, org policy, SQL/GKE
# ---------------------------------------------------------------------------

def test_gcp_custom_roles_conditions_and_impersonation_chain():
    res = _run({"gcp": {
        "project_id": "acme-prod",
        "iam_policy": {"bindings": [
            {"role": "roles/owner",
             "members": ["serviceAccount:deployer@acme-prod.iam.gserviceaccount.com"]},
            {"role": "roles/viewer",
             "members": ["serviceAccount:reader@acme-prod.iam.gserviceaccount.com"]},
            {"role": "roles/iam.securityAdmin", "members": ["user:dev@example.com"],
             "condition": {"expression": "true"}},
            {"role": "roles/iam.serviceAccountTokenCreator",
             "members": ["user:ops@example.com"],
             "condition": {"expression":
                           "resource.name == 'projects/acme-prod/serviceAccounts/"
                           "reader@acme-prod.iam.gserviceaccount.com' && "
                           "request.time < timestamp('2099-01-01T00:00:00Z')"}},
        ]},
        "custom_roles": [
            {"name": "projects/acme-prod/roles/danger", "title": "danger-role",
             "includedPermissions": ["iam.serviceAccounts.actAs",
                                     "iam.serviceAccounts.getAccessToken",
                                     "resourcemanager.projects.setIamPolicy",
                                     "storage.objects.get"]},
            {"name": "projects/acme-prod/roles/reader", "title": "reader-role",
             "includedPermissions": ["storage.objects.get",
                                     "storage.objects.list"]},
        ],
        "service_accounts": [
            {"email": "deployer@acme-prod.iam.gserviceaccount.com",
             "user_managed_keys": 0,
             "iam_policy": {"bindings": [
                 {"role": "roles/iam.serviceAccountTokenCreator",
                  "members": ["user:dev@example.com"]}]}},
            {"email": "reader@acme-prod.iam.gserviceaccount.com",
             "user_managed_keys": 0,
             "iam_policy": {"bindings": [
                 {"role": "roles/iam.serviceAccountTokenCreator",
                  "members": ["user:dev@example.com"]}]}},
        ],
    }})
    assert any(f.metadata["check_id"] == "gcp.iam.custom_role_dangerous"
               for f in _for(res, "danger-role"))
    assert not _for(res, "reader-role")
    assert any(f.metadata["check_id"] == "gcp.iam.ineffective_condition"
               for f in res.findings)
    chains = [f for f in res.findings
              if f.metadata["check_id"] == "gcp.iam.sa_impersonation_chain"]
    assert len(chains) == 1 and "deployer@" in chains[0].title + chains[0].evidence
    # Strongly conditioned token-creator binding is not flagged as privesc.
    assert not any(f.metadata["check_id"] == "gcp.iam.privilege_escalation"
                   and "ops@example.com" in f.evidence for f in res.findings)


def test_gcp_org_policy_list_sql_gke_and_bucket_acl():
    res = _run({"gcp": {
        "project_id": "acme-prod",
        "org_policies": {
            "iam.allowedPolicyMemberDomains": {"allowed_values": ["all"]},
            "compute.vmExternalIpAccess": {"allowed_values": ["projects/acme-prod/zones/z/instances/vm1"]},
            "sql.restrictPublicIp": {"enforced": True},
        },
        "storage_buckets": [{
            "name": "gcs-acl-public",
            "uniformBucketLevelAccess": {"enabled": True},
            "publicAccessPrevention": "inherited",
            "versioning": True, "logging": True,
            "acl": [{"entity": "allUsers", "role": "WRITER"},
                    {"entity": "project-owners-123", "role": "OWNER"}],
        }],
        "cloud_sql_instances": [
            {"name": "sql-public", "settings": {"ipConfiguration": {
                "ipv4Enabled": True, "requireSsl": False,
                "authorizedNetworks": [{"value": "0.0.0.0/0"}]}}},
            {"name": "sql-private", "settings": {"ipConfiguration": {
                "ipv4Enabled": False, "requireSsl": True,
                "authorizedNetworks": []}}},
        ],
        "gke_clusters": [
            {"name": "gke-public", "workloadMetadataConfig": {"mode": "GKE_METADATA"},
             "disable_legacy_endpoints": True,
             "private_cluster_config": {"enable_private_nodes": False},
             "master_authorized_networks": ["0.0.0.0/0"],
             "enable_legacy_abac": True},
            {"name": "gke-private", "workloadMetadataConfig": {"mode": "GKE_METADATA"},
             "disable_legacy_endpoints": True,
             "private_cluster_config": {"enable_private_nodes": True},
             "master_authorized_networks": ["203.0.113.0/24"],
             "enable_legacy_abac": False},
        ],
    }})
    ids = _ids(res)
    for expected in ("gcp.iam.org_policy_weak", "gcp.storage.public_binding",
                     "gcp.sql.public_ip", "gcp.sql.authorized_network_world",
                     "gcp.sql.ssl_not_required", "gcp.gke.public_nodes",
                     "gcp.gke.master_authorized_networks_open",
                     "gcp.gke.legacy_abac_enabled"):
        assert expected in ids, expected
    assert not any("vmExternalIpAccess" in f.evidence for f in res.findings)
    for clean in ("sql-private", "gke-private"):
        assert not _for(res, clean), clean


# ---------------------------------------------------------------------------
# Terraform plan JSON + HCL network resources, wired through existing paths
# ---------------------------------------------------------------------------

_PLAN = {
    "terraform_version": "1.7.0",
    "variables": {
        "db_password": {"value": "SyntheticPlanPw!13579", "sensitive": False},
        "region": {"value": "us-east-1", "sensitive": False},
    },
    "planned_values": {"root_module": {"resources": [
        {"address": "aws_security_group.web", "type": "aws_security_group",
         "name": "web", "values": {"name": "plan-sg", "ingress": [
             {"protocol": "tcp", "from_port": 22, "to_port": 22,
              "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": []},
             {"protocol": "tcp", "from_port": 443, "to_port": 443,
              "cidr_blocks": ["0.0.0.0/0"]}]}},
        {"address": "aws_iam_policy.admin", "type": "aws_iam_policy",
         "name": "admin", "values": {"name": "plan-admin", "policy": json.dumps(
             {"Statement": [{"Effect": "Allow", "Action": "*",
                             "Resource": "*"}]})}},
        {"address": "aws_db_instance.main", "type": "aws_db_instance",
         "name": "main", "values": {"identifier": "plan-db",
                                    "publicly_accessible": True,
                                    "storage_encrypted": False}},
        {"address": "aws_instance.app", "type": "aws_instance", "name": "app",
         "values": {"id": "i-plan", "user_data": "password=SyntheticPlanPw!13579",
                    "metadata_options": [{"http_tokens": "optional",
                                          "http_put_response_hop_limit": 2}]}},
        {"address": "azurerm_network_security_group.nsg",
         "type": "azurerm_network_security_group", "name": "nsg",
         "values": {"name": "plan-nsg", "security_rule": [
             {"name": "rdp", "priority": 100, "direction": "Inbound",
              "access": "Allow", "protocol": "Tcp",
              "source_address_prefix": "*",
              "destination_port_range": "3389"}]}},
        {"address": "google_compute_firewall.fw",
         "type": "google_compute_firewall", "name": "fw",
         "values": {"name": "plan-fw", "direction": "INGRESS",
                    "source_ranges": ["0.0.0.0/0"],
                    "allow": [{"protocol": "tcp", "ports": ["22"]}]}},
        {"address": "google_project_iam_member.pub",
         "type": "google_project_iam_member", "name": "pub",
         "values": {"role": "roles/storage.admin", "member": "allUsers"}},
    ], "child_modules": [{"resources": [
        {"address": "module.kv.azurerm_key_vault.kv",
         "type": "azurerm_key_vault", "name": "kv",
         "values": {"name": "plan-kv", "purge_protection_enabled": False,
                    "public_network_access_enabled": True}},
    ]}]}},
    "resource_changes": [
        {"address": "aws_security_group.deleted", "type": "aws_security_group",
         "change": {"actions": ["delete"], "after": None,
                    "before": {"name": "gone-sg", "ingress": [
                        {"protocol": "tcp", "from_port": 22, "to_port": 22,
                         "cidr_blocks": ["0.0.0.0/0"]}]}}},
    ],
}


def test_terraform_plan_json_through_data_snapshot_and_scanner(tmp_path):
    from app.cloud import (CloudScanner, analyze_cloud_snapshot,
                           has_cloud_snapshot_files)

    res = _run({"terraform_plan": _PLAN})
    ids = _ids(res)
    for expected in ("aws.network.sg_world_open_sensitive",
                     "aws.iam.wildcard_admin", "aws.rds.publicly_accessible",
                     "aws.ec2.userdata_secret", "aws.metadata.imdsv1_enabled",
                     "azure.network.nsg_world_open_sensitive",
                     "gcp.network.firewall_world_open_sensitive",
                     "gcp.iam.public_member",
                     "azure.keyvault.purge_protection_disabled",
                     "cloud.terraform.plan_secret"):
        assert expected in ids, expected
    assert not _for(res, "gone-sg")
    assert "SyntheticPlanPw!13579" not in json.dumps(res.to_dict(), default=str)

    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(_PLAN), encoding="utf-8")
    assert has_cloud_snapshot_files(str(tmp_path)) is True
    snap = analyze_cloud_snapshot(UniversalContext(mode="audit"), str(tmp_path))
    assert "aws.network.sg_world_open_sensitive" in _ids(snap)

    settings = RipperSettings(mode="audit", cloud_paths=[str(plan_file)])
    scanned = CloudScanner(settings=settings).scan()
    assert "aws.network.sg_world_open_sensitive" in _ids(scanned)
    assert all(f.tier == "observed" for f in scanned.findings)


def test_terraform_hcl_network_and_db_resources(tmp_path):
    from app.cloud import analyze_cloud_snapshot

    (tmp_path / "main.tf").write_text(
        'resource "aws_security_group" "ssh" {\n'
        '  name = "tf-sg-ssh"\n'
        '  ingress {\n    from_port = 22\n    to_port = 22\n'
        '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n'
        '  ingress {\n    from_port = 443\n    to_port = 443\n'
        '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
        'resource "aws_db_instance" "db" {\n'
        '  identifier = "tf-db"\n  publicly_accessible = true\n'
        '  storage_encrypted = false\n}\n'
        'resource "google_compute_firewall" "fw" {\n'
        '  name = "tf-fw"\n  source_ranges = ["0.0.0.0/0"]\n'
        '  allow {\n    protocol = "tcp"\n    ports = ["3389"]\n  }\n}\n',
        encoding="utf-8")
    res = analyze_cloud_snapshot(UniversalContext(mode="audit"), str(tmp_path))
    ids = _ids(res)
    assert "aws.network.sg_world_open_sensitive" in ids
    assert "aws.rds.publicly_accessible" in ids
    assert "gcp.network.firewall_world_open_sensitive" in ids


def test_cloud_depth_bounded_and_malformed_inputs_do_not_crash():
    res = _run({
        "aws": {"security_groups": [{"name": f"sg-{i}", "ingress": "junk"}
                                    for i in range(50)],
                "iam": {"policies": [{"name": "junk", "document": "junk"},
                                     {"name": "junk2",
                                      "document": {"Statement": [None, 42, "x"]}}]},
                "logging": "junk", "kms_keys": [None, {"policy": "junk"}]},
        "azure": {"key_vaults": [{"name": "kv", "properties": "junk"}],
                  "network_security_groups": [{"name": "n", "security_rules": [None]}]},
        "gcp": {"firewall_rules": [{"name": "f", "allowed": "junk"}],
                "custom_roles": [{"title": "t", "includedPermissions": "junk"}]},
        "terraform_plan": {"planned_values": {"root_module": {
            "resources": [{"type": "aws_security_group", "values": "junk"}] * 20,
            "child_modules": "junk"}}},
    })
    assert isinstance(res.findings, list)


def test_cloud_scanner_standalone_files_and_universal_plan(tmp_path):
    from app.cloud import CloudScanner
    from app.universal import run_universal_lanes

    policy = tmp_path / "admin.json"
    policy.write_text(json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"}]}),
        encoding="utf-8")
    tf = tmp_path / "sg.tf"
    tf.write_text(
        'resource "aws_security_group" "ssh" {\n'
        '  ingress {\n    from_port = 22\n    to_port = 22\n'
        '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n',
        encoding="utf-8")
    settings = RipperSettings(mode="audit",
                              cloud_paths=[str(policy), str(tf)])
    res = CloudScanner(settings=settings).scan()
    assert "aws.iam.wildcard_admin" in _ids(res)
    assert "aws.network.sg_world_open_sensitive" in _ids(res)

    inp = tmp_path / "universal.json"
    inp.write_text(json.dumps({"cloud": {"terraform_plan": _PLAN}}),
                   encoding="utf-8")
    out = run_universal_lanes(
        RipperSettings(mode="audit", universal_input_file=str(inp)))
    cloud = [r for r in out["scan_results"]
             if r.scanner_name == "cloud_posture"]
    assert cloud and "aws.network.sg_world_open_sensitive" in _ids(cloud[0])
    assert all(f.tier == "observed" for f in cloud[0].findings)


def test_terraform_plan_bounded_at_scale():
    import time

    plan = {"terraform_version": "1.7.0",
            "planned_values": {"root_module": {"resources": [
                {"address": f"aws_security_group.sg{i}",
                 "type": "aws_security_group", "name": f"sg{i}",
                 "values": {"name": f"sg-{i}", "ingress": [
                     {"protocol": "tcp", "from_port": 443, "to_port": 443,
                      "cidr_blocks": ["0.0.0.0/0"]}]}}
                for i in range(5000)]}}}
    started = time.time()
    res = _run({"terraform_plan": plan})
    assert time.time() - started < 10
    assert res.findings == []  # public HTTPS only, and capped at 2000
