"""Cloud CIEM lane: effective-permission evaluation + privesc graphs.

Offline analysis of operator-provided cloud identity exports (the same
``{"aws": ..., "azure": ..., "gcp": ...}`` snapshot shape ``app.cloud``
consumes, plus standalone IAM policy / GCP binding documents).  Where
``app.cloud`` reports posture facts, this lane does the policy math:

* AWS effective access across identity policies, resource policies,
  SCPs, permission boundaries and session policies -- explicit deny
  wins, SCP/boundary/session act as ceilings, wildcard action/resource
  patterns expand against a bounded known-action catalog, and
  condition strength is classified (weak/absent conditions never
  suppress a grant; strong conditions make it conditional and are
  noted, and can be satisfied by a caller-supplied context).
* Azure RBAC role assignments (built-in + custom roles, ``notActions``
  carve-outs, scope coverage, deny assignments, PIM-eligible state).
* GCP IAM bindings (primitive/predefined/custom roles, conditional
  bindings, IAM deny policies, public-access-prevention interplay).
* Privilege-escalation and public-exposure graphs on
  ``app.graph_engine.Graph`` (PassRole+consumer, AssumeRole chains,
  IAM policy attach/create-version, Azure roleAssignment write, GCP
  service-account impersonation chains; bucket policy/ACL/PAB and
  org-policy interplay for public exposure).
* ``can_principal(principal, action, resource)`` -- a simulated-tier
  decision API citing the policy math (layer, policy, statement,
  condition strength) behind every allow/deny.

Tiering: policy-math conclusions are ``simulated``; configuration
facts (a wildcard custom role, a weak condition, a latent public
grant neutralised by PAB) are ``observed``; absence claims (SCP
guardrail gaps) are ``POSSIBLE``.  Nothing is ever VERIFIED from
provided exports alone.  The action/permission catalogs are bounded
and known: wildcard expansion only ever names catalog actions, and a
query for an action outside the catalog is still answered by pattern
math with a note saying so.  Parsing is bounded and malformed-input
safe; secret condition values (e.g. ``sts:ExternalId``) are never
cited, and evidence is redacted via ``app.forensics.redact_text``.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote

from .forensics import redact_text as _forensics_redact
from .graph_engine import Graph
from .models import Finding, ScanResult, Severity
from .templates.yaml_loader import YamlParseError, load_yaml

MAX_FINDINGS = 1000
MAX_FILE_BYTES = 4_000_000
MAX_FILES = 200
MAX_WALK_DIRS = 5000
MAX_PRINCIPALS = 2000
MAX_STATEMENTS_PER_POLICY = 256
MAX_PATTERNS = 128
MAX_GRAPH_PATHS = 200
EVIDENCE_CHARS = 400

CATEGORY = "cloud_ciem"

CHECK_IDS = (
    "cloud_ciem.aws_effective_admin",
    "cloud_ciem.aws_wildcard_action_expansion",
    "cloud_ciem.aws_not_action_broad",
    "cloud_ciem.aws_ineffective_condition",
    "cloud_ciem.aws_strong_condition_grant",
    "cloud_ciem.aws_boundary_ineffective",
    "cloud_ciem.aws_scp_guardrail_gap",
    "cloud_ciem.aws_privesc_path",
    "cloud_ciem.aws_passrole_escalation",
    "cloud_ciem.aws_wildcard_trust",
    "cloud_ciem.aws_cross_account_trust",
    "cloud_ciem.aws_public_exposure",
    "cloud_ciem.aws_public_exposure_latent",
    "cloud_ciem.aws_external_exposure",
    "cloud_ciem.azure_privileged_assignment",
    "cloud_ciem.azure_custom_role_wildcard",
    "cloud_ciem.azure_custom_role_dangerous",
    "cloud_ciem.azure_privesc_path",
    "cloud_ciem.azure_public_exposure",
    "cloud_ciem.azure_public_exposure_latent",
    "cloud_ciem.gcp_primitive_role_effective",
    "cloud_ciem.gcp_public_binding",
    "cloud_ciem.gcp_public_binding_latent",
    "cloud_ciem.gcp_service_account_impersonation",
    "cloud_ciem.gcp_privesc_path",
    "cloud_ciem.gcp_custom_role_dangerous",
    "cloud_ciem.gcp_ineffective_condition",
    "cloud_ciem.gcp_strong_condition_grant",
)

_REMEDIATION = {
    "aws": "Scope identity policies to specific actions/resources, cap "
           "principals with a restrictive permission boundary and SCP "
           "guardrails, and remove PassRole/AssumeRole/policy-write "
           "paths to more privileged roles.",
    "azure": "Grant least-privilege roles at resource-group/resource "
             "scope, remove roleAssignment-write and wildcard custom "
             "roles, and use PIM-eligible assignments for privilege.",
    "gcp": "Replace primitive roles with granular predefined/custom "
           "roles, remove impersonation grants on powerful service "
           "accounts, and enforce public-access-prevention/org policy.",
    "public": "Remove public/external grants or neutralise them with "
              "Public Access Block / public-access-prevention and an "
              "explicit deny; keep the latent grant deleted, not just "
              "blocked.",
}

# --------------------------------------------------------------------------
# Bounded known-action catalogs.  Wildcard expansion names only these;
# the catalogs are deliberately the security-relevant slice, not every
# API action each cloud offers.
# --------------------------------------------------------------------------

AWS_ACTIONS = (
    "iam:AttachGroupPolicy", "iam:AttachRolePolicy",
    "iam:AttachUserPolicy", "iam:AddUserToGroup", "iam:CreateAccessKey",
    "iam:CreateLoginProfile", "iam:CreatePolicy", "iam:CreatePolicyVersion",
    "iam:CreateRole", "iam:CreateUser", "iam:DeleteRole",
    "iam:DeleteUser", "iam:GetPolicy", "iam:GetRole", "iam:GetUser",
    "iam:ListPolicies", "iam:ListRoles", "iam:ListUsers", "iam:PassRole",
    "iam:PutGroupPolicy", "iam:PutRolePolicy", "iam:PutUserPolicy",
    "iam:SetDefaultPolicyVersion", "iam:UpdateAssumeRolePolicy",
    "iam:UpdateLoginProfile",
    "sts:AssumeRole", "sts:AssumeRoleWithSAML",
    "sts:AssumeRoleWithWebIdentity", "sts:GetCallerIdentity",
    "sts:GetSessionToken",
    "s3:CreateBucket", "s3:DeleteBucket", "s3:DeleteObject",
    "s3:GetBucketAcl", "s3:GetBucketPolicy", "s3:GetObject",
    "s3:ListAllMyBuckets", "s3:ListBucket", "s3:PutBucketAcl",
    "s3:PutBucketPolicy", "s3:PutObject",
    "ec2:DescribeInstances", "ec2:DescribeSecurityGroups",
    "ec2:ModifyInstanceAttribute", "ec2:RunInstances",
    "ec2:StartInstances", "ec2:StopInstances", "ec2:TerminateInstances",
    "lambda:CreateFunction", "lambda:DeleteFunction",
    "lambda:GetFunction", "lambda:InvokeFunction", "lambda:ListFunctions",
    "lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration",
    "kms:CreateKey", "kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey",
    "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion",
    "secretsmanager:CreateSecret", "secretsmanager:DeleteSecret",
    "secretsmanager:GetSecretValue", "secretsmanager:ListSecrets",
    "secretsmanager:PutSecretValue",
    "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",
    "ssm:PutParameter", "ssm:SendCommand", "ssm:StartSession",
    "organizations:CreateAccount", "organizations:LeaveOrganization",
    "organizations:ListAccounts",
    "cloudtrail:DeleteTrail", "cloudtrail:PutEventSelectors",
    "cloudtrail:StartLogging", "cloudtrail:StopLogging",
    "guardduty:DeleteDetector", "guardduty:DeleteMembers",
    "rds:CreateDBInstance", "rds:DeleteDBInstance",
    "rds:DescribeDBInstances", "rds:ModifyDBInstance",
    "dynamodb:DeleteTable", "dynamodb:GetItem", "dynamodb:PutItem",
    "dynamodb:Query", "dynamodb:Scan",
    "sqs:DeleteMessage", "sqs:ReceiveMessage", "sqs:SendMessage",
    "sns:Publish", "sns:Subscribe",
    "ecs:CreateService", "ecs:RegisterTaskDefinition", "ecs:RunTask",
    "cloudformation:CreateStack", "cloudformation:DeleteStack",
    "cloudformation:UpdateStack",
    "glue:CreateDevEndpoint", "glue:CreateJob",
    "codebuild:CreateProject", "codebuild:StartBuild",
    "sagemaker:CreateNotebookInstance", "sagemaker:CreateTrainingJob",
    "states:CreateStateMachine", "states:StartExecution",
    "batch:SubmitJob", "datapipeline:CreatePipeline",
    "elasticmapreduce:RunJobFlow",
    "ecr:GetAuthorizationToken", "ecr:PutImage",
    "eks:CreateCluster", "eks:DescribeCluster",
    "route53:ChangeResourceRecordSets", "route53:ListHostedZones",
)
AWS_CATALOG = frozenset(a.lower() for a in AWS_ACTIONS)
_AWS_CANONICAL = {a.lower(): a for a in AWS_ACTIONS}

AZURE_ACTIONS = (
    "Microsoft.Authorization/roleAssignments/read",
    "Microsoft.Authorization/roleAssignments/write",
    "Microsoft.Authorization/roleAssignments/delete",
    "Microsoft.Authorization/roleDefinitions/read",
    "Microsoft.Authorization/roleDefinitions/write",
    "Microsoft.Authorization/roleDefinitions/delete",
    "Microsoft.Authorization/denyAssignments/read",
    "Microsoft.Authorization/policyAssignments/write",
    "Microsoft.Compute/virtualMachines/read",
    "Microsoft.Compute/virtualMachines/write",
    "Microsoft.Compute/virtualMachines/delete",
    "Microsoft.Compute/virtualMachines/start/action",
    "Microsoft.Compute/virtualMachines/runCommand/action",
    "Microsoft.ManagedIdentity/userAssignedIdentities/read",
    "Microsoft.ManagedIdentity/userAssignedIdentities/write",
    "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action",
    "Microsoft.Storage/storageAccounts/read",
    "Microsoft.Storage/storageAccounts/write",
    "Microsoft.Storage/storageAccounts/listKeys/action",
    "Microsoft.Storage/storageAccounts/blobServices/containers/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete",
    "Microsoft.KeyVault/vaults/read",
    "Microsoft.KeyVault/vaults/write",
    "Microsoft.KeyVault/vaults/secrets/read",
    "Microsoft.KeyVault/vaults/secrets/write",
    "Microsoft.KeyVault/vaults/secrets/delete",
    "Microsoft.Network/networkSecurityGroups/read",
    "Microsoft.Network/networkSecurityGroups/write",
    "Microsoft.Resources/subscriptions/resourceGroups/read",
    "Microsoft.Resources/subscriptions/resourceGroups/write",
    "Microsoft.Resources/subscriptions/resourceGroups/delete",
    "Microsoft.Sql/servers/read",
    "Microsoft.Sql/servers/write",
    "Microsoft.ContainerService/managedClusters/read",
    "Microsoft.ContainerService/managedClusters/write",
    "Microsoft.Web/sites/read",
    "Microsoft.Web/sites/write",
)
AZURE_CATALOG = frozenset(a.lower() for a in AZURE_ACTIONS)
_AZURE_CANONICAL = {a.lower(): a for a in AZURE_ACTIONS}

GCP_PERMISSIONS = (
    "iam.serviceAccounts.actAs", "iam.serviceAccounts.create",
    "iam.serviceAccounts.delete", "iam.serviceAccounts.get",
    "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.list",
    "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt",
    "iam.serviceAccounts.update",
    "iam.serviceAccountKeys.create", "iam.serviceAccountKeys.delete",
    "iam.serviceAccountKeys.list",
    "iam.roles.create", "iam.roles.delete", "iam.roles.get",
    "iam.roles.list", "iam.roles.update",
    "resourcemanager.projects.get",
    "resourcemanager.projects.getIamPolicy",
    "resourcemanager.projects.setIamPolicy",
    "resourcemanager.folders.getIamPolicy",
    "resourcemanager.folders.setIamPolicy",
    "resourcemanager.organizations.getIamPolicy",
    "resourcemanager.organizations.setIamPolicy",
    "storage.buckets.create", "storage.buckets.delete",
    "storage.buckets.get", "storage.buckets.getIamPolicy",
    "storage.buckets.list", "storage.buckets.setIamPolicy",
    "storage.objects.create", "storage.objects.delete",
    "storage.objects.get", "storage.objects.list",
    "storage.objects.update",
    "secretmanager.secrets.create", "secretmanager.secrets.delete",
    "secretmanager.secrets.get", "secretmanager.secrets.list",
    "secretmanager.versions.access", "secretmanager.versions.add",
    "compute.instances.create", "compute.instances.delete",
    "compute.instances.get", "compute.instances.list",
    "compute.instances.setMetadata",
    "compute.instances.setServiceAccount",
    "compute.firewalls.create", "compute.firewalls.delete",
    "cloudfunctions.functions.create", "cloudfunctions.functions.delete",
    "cloudfunctions.functions.get", "cloudfunctions.functions.update",
    "cloudfunctions.functions.call",
    "run.services.create", "run.services.delete", "run.services.get",
    "run.services.update",
    "deploymentmanager.deployments.create",
    "deploymentmanager.deployments.update",
    "container.clusters.create", "container.clusters.delete",
    "container.clusters.get",
)
GCP_CATALOG = frozenset(p.lower() for p in GCP_PERMISSIONS)
_GCP_CANONICAL = {p.lower(): p for p in GCP_PERMISSIONS}

_CATALOGS = {"aws": (AWS_CATALOG, _AWS_CANONICAL),
             "azure": (AZURE_CATALOG, _AZURE_CANONICAL),
             "gcp": (GCP_CATALOG, _GCP_CANONICAL)}


def expand_action_pattern(pattern: str, provider: str = "aws") -> List[str]:
    """Expand one wildcard action pattern against the bounded catalog.

    Returns canonical catalog actions matching *pattern* (sorted).
    Patterns matching nothing in the catalog return ``[]`` -- the
    catalog is a known-action slice, so absence here means "no known
    sensitive action", never "the pattern grants nothing".
    """
    catalog, canonical = _CATALOGS.get(str(provider).lower(),
                                       _CATALOGS["aws"])
    pat = str(pattern or "").strip().lower()
    if not pat:
        return []
    return sorted(canonical[a] for a in catalog
                  if fnmatch.fnmatchcase(a, pat))


def _expand_patterns(patterns: Sequence[str],
                     provider: str = "aws") -> List[str]:
    out: Set[str] = set()
    for pattern in patterns:
        out.update(expand_action_pattern(pattern, provider))
    return sorted(out)


# Sensitive / escalation action sets (lowercase, catalog form).
_AWS_PRIVESC_ACTIONS = frozenset({
    "iam:attachuserpolicy", "iam:attachrolepolicy",
    "iam:attachgrouppolicy", "iam:putuserpolicy", "iam:putrolepolicy",
    "iam:putgrouppolicy", "iam:createpolicyversion",
    "iam:setdefaultpolicyversion", "iam:createaccesskey",
    "iam:createloginprofile", "iam:updateloginprofile",
    "iam:addusertogroup", "iam:updateassumerolepolicy", "iam:passrole",
    "sts:assumerole", "lambda:updatefunctioncode",
})
_AWS_PASSROLE_CONSUMERS = frozenset({
    "lambda:createfunction", "ec2:runinstances",
    "cloudformation:createstack", "cloudformation:updatestack",
    "ecs:runtask", "ecs:registertaskdefinition", "ecs:createservice",
    "glue:createdevendpoint", "glue:createjob", "codebuild:startbuild",
    "sagemaker:createnotebookinstance", "sagemaker:createtrainingjob",
    "datapipeline:createpipeline", "states:createstatemachine",
    "batch:submitjob",
})
_AWS_SENSITIVE_ACTIONS = _AWS_PRIVESC_ACTIONS | frozenset({
    "secretsmanager:getsecretvalue", "ssm:getparameter",
    "ssm:getparameters", "ssm:getparametersbypath", "kms:decrypt",
    "kms:putkeypolicy", "organizations:leaveorganization",
    "cloudtrail:stoplogging", "cloudtrail:deletetrail",
    "guardduty:deletedetector", "s3:putbucketpolicy", "s3:putbucketacl",
    "ec2:terminateinstances", "rds:deletedbinstance",
})
_SCP_GUARDRAILS = ("organizations:leaveorganization",
                   "cloudtrail:stoplogging", "cloudtrail:deletetrail",
                   "guardduty:deletedetector")

# AWS managed policies we can expand by name (bounded, approximate).
_AWS_MANAGED_POLICIES: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    # name -> (action patterns, not-action patterns)
    "administratoraccess": (("*",), ()),
    "poweruseraccess": ((), ("iam:*", "organizations:*", "account:*")),
    "iamfullaccess": (("iam:*",), ()),
    "amazons3fullaccess": (("s3:*",), ()),
    "amazonec2fullaccess": (("ec2:*",), ()),
    "awslambdafullaccess": (("lambda:*",), ()),
    "secretsmanagerreadwrite": (("secretsmanager:*",), ()),
    "readonlyaccess": (("*:get*", "*:list*", "*:describe*"), ()),
    "securityaudit": (("*:get*", "*:list*", "*:describe*"), ()),
    "viewonlyaccess": (("*:list*", "*:describe*"), ()),
}

_AZURE_BUILTIN_ROLES: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "owner": {"actions": ("*",), "not_actions": (),
              "data_actions": ("*",), "not_data_actions": ()},
    "contributor": {
        "actions": ("*",),
        "not_actions": ("Microsoft.Authorization/*/write",
                        "Microsoft.Authorization/*/delete",
                        "Microsoft.Authorization/elevateAccess/action"),
        "data_actions": ("*",), "not_data_actions": ()},
    "user access administrator": {
        "actions": ("Microsoft.Authorization/*",), "not_actions": (),
        "data_actions": (), "not_data_actions": ()},
    "reader": {"actions": ("*/read",), "not_actions": (),
               "data_actions": (), "not_data_actions": ()},
    "role based access control administrator": {
        "actions": ("Microsoft.Authorization/roleAssignments/*",),
        "not_actions": (), "data_actions": (), "not_data_actions": ()},
    "virtual machine contributor": {
        "actions": ("Microsoft.Compute/virtualMachines/*",
                    "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action"),
        "not_actions": (), "data_actions": (), "not_data_actions": ()},
    "storage blob data owner": {
        "actions": ("Microsoft.Storage/storageAccounts/read",),
        "not_actions": (),
        "data_actions": ("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*",),
        "not_data_actions": ()},
    "storage blob data contributor": {
        "actions": ("Microsoft.Storage/storageAccounts/read",),
        "not_actions": (),
        "data_actions": ("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
                         "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
                         "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete"),
        "not_data_actions": ()},
    "storage blob data reader": {
        "actions": ("Microsoft.Storage/storageAccounts/read",),
        "not_actions": (),
        "data_actions": ("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",),
        "not_data_actions": ()},
    "key vault administrator": {
        "actions": ("Microsoft.KeyVault/vaults/*",), "not_actions": (),
        "data_actions": ("Microsoft.KeyVault/vaults/secrets/*",),
        "not_data_actions": ()},
    "managed identity operator": {
        "actions": ("Microsoft.ManagedIdentity/userAssignedIdentities/*/assign/action",
                    "Microsoft.ManagedIdentity/userAssignedIdentities/read"),
        "not_actions": (), "data_actions": (), "not_data_actions": ()},
}
_AZURE_DANGEROUS_ACTIONS = (
    "microsoft.authorization/roleassignments/write",
    "microsoft.authorization/roledefinitions/write",
    "microsoft.compute/virtualmachines/runcommand/action",
    "microsoft.managedidentity/userassignedidentities/assign/action",
    "microsoft.keyvault/vaults/secrets/read",
    "microsoft.storage/storageaccounts/listkeys/action",
)

_GCP_ROLE_PERMISSIONS: Dict[str, Tuple[str, ...]] = {
    "roles/owner": ("*",),
    "roles/editor": ("compute.*", "storage.*", "cloudfunctions.*",
                     "run.*", "secretmanager.*", "container.*",
                     "deploymentmanager.*",
                     "iam.serviceaccounts.actas",
                     "resourcemanager.projects.get"),
    "roles/viewer": ("*.get", "*.list"),
    "roles/iam.securityadmin": (
        "resourcemanager.*.setiampolicy", "resourcemanager.*.getiampolicy",
        "iam.roles.*", "iam.serviceaccounts.*",
        "storage.buckets.setiampolicy"),
    "roles/resourcemanager.projectiamadmin": (
        "resourcemanager.projects.setiampolicy",
        "resourcemanager.projects.getiampolicy"),
    "roles/resourcemanager.organizationadmin": ("*",),
    "roles/iam.serviceaccountadmin": ("iam.serviceaccounts.*",),
    "roles/iam.serviceaccounttokencreator": (
        "iam.serviceaccounts.getaccesstoken",
        "iam.serviceaccounts.signblob", "iam.serviceaccounts.signjwt",
        "iam.serviceaccounts.get", "iam.serviceaccounts.list"),
    "roles/iam.serviceaccountuser": ("iam.serviceaccounts.actas",
                                     "iam.serviceaccounts.get",
                                     "iam.serviceaccounts.list"),
    "roles/iam.workloadidentityuser": ("iam.serviceaccounts.actas",
                                       "iam.serviceaccounts.getaccesstoken"),
    "roles/iam.serviceaccountkeyadmin": ("iam.serviceaccountkeys.*",
                                         "iam.serviceaccounts.get"),
    "roles/iam.roleadmin": ("iam.roles.*",),
    "roles/storage.admin": ("storage.*",),
    "roles/storage.objectadmin": ("storage.objects.*",
                                  "storage.buckets.get",
                                  "storage.buckets.list"),
    "roles/storage.objectviewer": ("storage.objects.get",
                                   "storage.objects.list",
                                   "storage.buckets.get",
                                   "storage.buckets.list"),
    "roles/secretmanager.secretaccessor": (
        "secretmanager.versions.access", "secretmanager.secrets.get"),
    "roles/secretmanager.admin": ("secretmanager.*",),
    "roles/compute.admin": ("compute.*", "iam.serviceaccounts.actas"),
    "roles/compute.instanceadmin": (
        "compute.instances.*", "iam.serviceaccounts.actas"),
    "roles/cloudfunctions.admin": ("cloudfunctions.*",
                                   "iam.serviceaccounts.actas"),
    "roles/cloudfunctions.developer": ("cloudfunctions.functions.create",
                                       "cloudfunctions.functions.update",
                                       "iam.serviceaccounts.actas"),
    "roles/run.admin": ("run.*", "iam.serviceaccounts.actas"),
    "roles/run.developer": ("run.services.create", "run.services.update",
                            "iam.serviceaccounts.actas"),
    "roles/deploymentmanager.editor": ("deploymentmanager.*",
                                       "iam.serviceaccounts.actas"),
    "roles/container.admin": ("container.*",),
}
_GCP_PRIMITIVE_ROLES = frozenset({"roles/owner", "roles/editor"})
_GCP_POWERFUL_ROLES = _GCP_PRIMITIVE_ROLES | frozenset({
    "roles/iam.securityadmin", "roles/iam.serviceaccountadmin",
    "roles/resourcemanager.projectiamadmin",
    "roles/resourcemanager.organizationadmin",
})
_GCP_DANGEROUS_PERMISSIONS = frozenset({
    "iam.serviceaccounts.actas", "iam.serviceaccounts.getaccesstoken",
    "iam.serviceaccounts.signblob", "iam.serviceaccounts.signjwt",
    "iam.serviceaccountkeys.create", "iam.roles.create",
    "iam.roles.update", "resourcemanager.projects.setiampolicy",
    "resourcemanager.folders.setiampolicy",
    "resourcemanager.organizations.setiampolicy",
    "storage.buckets.setiampolicy", "secretmanager.versions.access",
    "compute.instances.setserviceaccount",
})
_GCP_IMPERSONATION_ROLES = frozenset({
    "roles/iam.serviceaccounttokencreator",
    "roles/iam.serviceaccountuser",
    "roles/iam.workloadidentityuser",
})
_GCP_PUBLIC_MEMBERS = frozenset({"allusers", "allauthenticatedusers"})


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    return _forensics_redact(value, max_chars)


# --------------------------------------------------------------------------
# Small parsing helpers (bounded, malformed-safe)
# --------------------------------------------------------------------------

def _as_list(value: Any, cap: int = 2000) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)[:cap]
    return [value]


def _str_list(value: Any, cap: int = MAX_PATTERNS) -> List[str]:
    return [str(v).strip() for v in _as_list(value, cap)
            if v is not None and str(v).strip()][:cap]


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes", "enabled", "enforced"):
            return True
        if low in ("false", "0", "no", "disabled", "inherited",
                   "unspecified"):
            return False
    return None


def _first(d: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if isinstance(d, dict) and d.get(key) not in (None, "", [], {}):
            return d.get(key)
    return None


def _pattern_match(pattern: str, value: str) -> bool:
    return fnmatch.fnmatchcase(str(value).lower(),
                               str(pattern).strip().lower())


def _any_pattern(patterns: Sequence[str], value: str) -> bool:
    return any(_pattern_match(p, value) for p in patterns)


_BROAD_TAILS = ("role/*", "user/*", "group/*", "policy/*", "key/*",
                "table/*", "function:*", "secret:*", "bucket/*")


def _is_broad_resource(resource: str) -> bool:
    rs = str(resource or "").strip()
    if rs in ("*", "*:*", ""):
        return True
    parts = rs.split(":", 5)
    if len(parts) == 6 and parts[0] == "arn":
        _arn, _part, service, _region, account, tail = parts
        if account == "*":
            return True
        tail_low = tail.lower()
        if tail_low in ("*", "*/*") or tail_low.endswith(":*"):
            return True
        if any(tail_low == t or tail_low.endswith("/" + t)
               for t in _BROAD_TAILS):
            return True
        if service == "s3" and tail_low.split("/")[0] in ("*", ""):
            return True
        return False
    return rs.endswith("/*") and rs.count(":") <= 2


def _resource_match(pattern: str, resource: str) -> bool:
    pat = str(pattern or "").strip()
    res = str(resource or "*").strip() or "*"
    if pat in ("*", "*:*"):
        return True
    if res == "*":
        # A probe for "any resource" is only satisfied by broad grants;
        # a grant on one bucket/role must not read as admin-on-*.
        return _is_broad_resource(pat)
    return fnmatch.fnmatchcase(res, pat) or \
        fnmatch.fnmatchcase(res.lower(), pat.lower())


# --------------------------------------------------------------------------
# Condition strength + evaluation
# --------------------------------------------------------------------------

_AWS_STRONG_COND_KEYS = frozenset({
    "sts:externalid", "aws:principalorgid", "aws:principalorgpaths",
    "aws:sourcearn", "aws:sourceaccount", "aws:principalaccount",
    "aws:principalarn", "aws:sourcevpc", "aws:sourcevpce",
    "aws:multifactorauthpresent", "iam:passedtoservice",
    "kms:viaservice",
})


def _condition_entries(condition: Any) -> List[Tuple[str, str, List[str]]]:
    rows: List[Tuple[str, str, List[str]]] = []
    if not isinstance(condition, dict):
        return rows
    for operator, kv in list(condition.items())[:32]:
        if not isinstance(kv, dict):
            continue
        for key, vals in list(kv.items())[:32]:
            rows.append((str(operator), str(key).lower(),
                         [str(v) for v in _as_list(vals, 16)][:16]))
    return rows


def _condition_strength(condition: Any) -> Tuple[str, List[str]]:
    """'strong'|'partial'|'weak'|'none' plus weak-entry labels.

    A strong key with a world-open value (``aws:SourceIp: 0.0.0.0/0``,
    ``aws:PrincipalOrgID: "*"``) narrows nothing and is weak: it must
    never suppress or downgrade a grant.
    """
    rows = _condition_entries(condition)
    if not rows:
        return "none", []
    weak: List[str] = []
    strong = False
    partial = False
    for operator, key, values in rows:
        lowered = [v.strip().lower() for v in values]
        op = operator.lower()
        if key in ("aws:sourceip", "aws:sourceipv6") or \
                key.endswith(":sourceip"):
            if any(v in ("0.0.0.0/0", "::/0", "*", "0.0.0.0", "::")
                   for v in lowered):
                weak.append(key)
            elif lowered and "not" not in op:
                strong = True
            continue
        if key == "aws:multifactorauthpresent":
            if any(v in ("true", "1") for v in lowered) and \
                    "not" not in op:
                strong = True
            elif any(v in ("false", "0") for v in lowered):
                weak.append(key + "=false")
            continue
        if key in _AWS_STRONG_COND_KEYS or \
                key.startswith("kms:encryptioncontext"):
            if any(v in ("*", "*:*", "") or ":*:" in v for v in lowered):
                weak.append(key)
            elif lowered and "not" not in op:
                strong = True
            continue
        if key.endswith(":sub"):
            if any(v in ("*", "*:*") or v.endswith(":*")
                   for v in lowered):
                weak.append(key)
            elif lowered:
                strong = True
            continue
        if lowered and not any(v in ("*", "*:*") for v in lowered):
            partial = True
    if strong:
        return "strong", weak
    if weak and not partial:
        return "weak", weak
    if partial:
        return "partial", weak
    return "weak", weak


def _condition_status(condition: Any,
                      context: Dict[str, Any]) -> str:
    """'full'|'conditional'|'failed' for a statement condition.

    No/weak condition -> full (narrows nothing).  Strong/partial ->
    evaluated against *context* when every key is supplied, otherwise
    conditional: the grant exists but is gated, and we say so instead
    of calling it unconditional or absent.
    """
    rows = _condition_entries(condition)
    if not rows:
        return "full"
    ctx = {str(k).lower(): str(v) for k, v in (context or {}).items()}
    unknown = False
    for operator, key, values in rows:
        lowered_values = [v.strip().lower() for v in values]
        if lowered_values and all(
                v in ("*", "*:*", "0.0.0.0/0", "::/0")
                for v in lowered_values):
            continue  # world-open value narrows nothing
        if key not in ctx:
            unknown = True
            continue
        actual = ctx[key]
        op = operator.lower().replace("ifexists", "")
        lowered = [v.lower() for v in values]
        if op in ("stringequals", "bool", "arn equals".replace(" ", "")):
            ok = actual.lower() in lowered
        elif op in ("stringlike", "arnlike"):
            ok = any(fnmatch.fnmatchcase(actual.lower(), v)
                     for v in lowered)
        elif op in ("stringnotequals", "arnnotequals"):
            ok = actual.lower() not in lowered
        elif op in ("stringnotlike", "arnnotlike"):
            ok = not any(fnmatch.fnmatchcase(actual.lower(), v)
                         for v in lowered)
        elif op in ("ipaddress", "notipaddress"):
            ok = False
            try:
                addr = ipaddress.ip_address(actual)
                ok = any(addr in ipaddress.ip_network(v, strict=False)
                         for v in values)
            except ValueError:
                ok = actual in values
            if op == "notipaddress":
                ok = not ok
        elif op.startswith("numeric"):
            try:
                num = float(actual)
                nums = [float(v) for v in values]
            except ValueError:
                unknown = True
                continue
            if "lessthanequals" in op:
                ok = any(num <= n for n in nums)
            elif "lessthan" in op:
                ok = any(num < n for n in nums)
            elif "greaterthanequals" in op:
                ok = any(num >= n for n in nums)
            elif "greaterthan" in op:
                ok = any(num > n for n in nums)
            else:
                ok = any(num == n for n in nums)
        elif op.startswith("date"):
            if "lessthan" in op:
                ok = any(actual <= v for v in values)
            elif "greaterthan" in op:
                ok = any(actual >= v for v in values)
            else:
                ok = actual in values
        elif op == "null":
            ok = (actual.lower() in ("", "null")) == \
                (lowered[:1] == ["true"])
        else:
            unknown = True
            continue
        if not ok:
            return "failed"
    return "conditional" if unknown else "full"


def _gcp_condition_strength(condition: Any) -> str:
    """'strong'|'weak'|'none' for a GCP CEL binding condition."""
    if not isinstance(condition, dict):
        return "none"
    expr = str(condition.get("expression") or "").strip()
    if not expr:
        return "none"
    low = expr.lower()
    if low in ("true", "1 == 1") or "|| true" in low or \
            "true ||" in low:
        return "weak"
    expiry = re.search(r"request\.time\s*<\s*timestamp\('([^']+)'\)", low)
    if expiry:
        try:
            from datetime import datetime, timezone
            when = datetime.fromisoformat(
                expiry.group(1).replace("z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if when < datetime.now(timezone.utc):
                return "weak"  # expired: condition spent
        except ValueError:
            pass
    if re.search(r"resource\.name\s*==\s*'[^']+'", low):
        return "strong"
    if re.search(r"resource\.name\.startswith\('projects/[^/']+/"
                 r"(?:serviceaccounts|buckets|instances)/[^']+'\)", low):
        return "strong"
    if expiry:
        return "strong"
    compact = low.replace(" ", "")
    if "resource.name.startswith('projects/')" in compact or \
            'resource.name.startswith("projects/")' in compact:
        return "weak"
    return "weak" if "true" in low else "none"


def _azure_condition_strength(condition: Any) -> str:
    if condition is None or condition == "":
        return "none"
    expr = ""
    if isinstance(condition, dict):
        expr = str(condition.get("expression") or
                   condition.get("condition") or "")
    else:
        expr = str(condition)
    low = expr.strip().lower()
    if not low:
        return "none"
    if low in ("true", "1 == 1") or "|| true" in low:
        return "weak"
    return "strong"


# --------------------------------------------------------------------------
# Normalised model
# --------------------------------------------------------------------------

@dataclass
class Statement:
    effect: str                      # allow | deny
    actions: Tuple[str, ...] = ()
    not_actions: Tuple[str, ...] = ()
    resources: Tuple[str, ...] = ("*",)
    not_resources: Tuple[str, ...] = ()
    principals: Tuple[str, ...] = ()
    not_principals: Tuple[str, ...] = ()
    condition: Any = None
    policy: str = ""
    sid: str = ""
    layer: str = "identity"

    @property
    def condition_strength(self) -> str:
        return _condition_strength(self.condition)[0]

    def action_matches(self, action: str) -> bool:
        if self.not_actions:
            return not _any_pattern(self.not_actions, action)
        return _any_pattern(self.actions, action)

    def resource_matches(self, resource: str) -> bool:
        if self.not_resources:
            return not any(_resource_match(p, resource)
                           for p in self.not_resources)
        return any(_resource_match(p, resource) for p in self.resources)

    def citation(self, status: str) -> Dict[str, Any]:
        keys = sorted({k for _op, k, _v in
                       _condition_entries(self.condition)})
        return {"layer": self.layer, "policy": self.policy,
                "sid": self.sid, "effect": self.effect,
                "actions": list(self.actions or
                                tuple("NotAction:" + a
                                      for a in self.not_actions))[:6],
                "resources": list(self.resources)[:4],
                "condition_strength": self.condition_strength,
                "condition_keys": keys, "status": status}


@dataclass
class AwsPrincipal:
    kind: str                        # user | role | group
    name: str
    arn: str = ""
    account: str = ""
    statements: List[Statement] = field(default_factory=list)
    boundary_statements: Optional[List[Statement]] = None
    boundary_state: str = "none"     # none|restrictive|ineffective|unknown
    session_statements: Optional[List[Statement]] = None
    trust_statements: List[Statement] = field(default_factory=list)
    groups: List[str] = field(default_factory=list)

    @property
    def node_id(self) -> str:
        return f"aws:{self.kind}/{self.name}"

    @property
    def label(self) -> str:
        return self.arn or f"{self.kind}:{self.name}"


@dataclass
class AwsBucket:
    name: str
    pab: Optional[Dict[str, Any]] = None
    acl_grants: List[Tuple[str, bool]] = field(default_factory=list)
    # (permission, is_public_group)
    policy_statements: List[Statement] = field(default_factory=list)

    @property
    def arn(self) -> str:
        return f"arn:aws:s3:::{self.name}"

    def pab_flag(self, key: str, account_pab: Any) -> Optional[bool]:
        for source in (self.pab, account_pab):
            if isinstance(source, dict) and key in source:
                return _bool(source.get(key))
        return None


@dataclass
class AzureAssignment:
    principal: str
    role: str
    scope: str
    principal_type: str = ""
    condition: Any = None
    eligible: bool = False


@dataclass
class GcpBinding:
    role: str
    members: Tuple[str, ...]
    condition: Any = None
    resource: str = ""               # projects/x | bucket name | SA email
    resource_kind: str = "project"   # project|bucket|service_account


@dataclass
class Decision:
    """Simulated-tier can_principal answer with cited policy math."""
    principal: str
    action: str
    resource: str
    allowed: bool
    effect: str          # allow|conditional_allow|explicit_deny|
                         # conditional_deny|implicit_deny
    conditional: bool = False
    tier: str = "simulated"
    provider: str = ""
    citations: List[Dict[str, Any]] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"principal": self.principal, "action": self.action,
                "resource": self.resource, "allowed": self.allowed,
                "effect": self.effect, "conditional": self.conditional,
                "tier": self.tier, "provider": self.provider,
                "citations": self.citations, "reasons": self.reasons,
                "notes": self.notes}


class CiemModel:
    """Parsed identity estate across providers (bounded)."""

    def __init__(self, source: str = "") -> None:
        self.source = source
        self.errors: List[str] = []
        self.providers: Set[str] = set()
        self.aws_account = ""
        self.aws_principals: List[AwsPrincipal] = []
        self.aws_buckets: List[AwsBucket] = []
        self.resource_statements: List[Tuple[str, Statement]] = []
        # (resource pattern the policy is attached to, statement)
        self.scp_statements: List[Statement] = []
        self.scp_present = False
        self.account_pab: Any = None
        self.lambda_roles: Dict[str, str] = {}   # function -> role name
        self.azure_assignments: List[AzureAssignment] = []
        self.azure_role_defs: Dict[str, Dict[str, Tuple[str, ...]]] = {}
        self.azure_deny: List[Dict[str, Any]] = []
        self.azure_storage: List[Dict[str, Any]] = []
        self.azure_groups: Dict[str, List[str]] = {}
        self.gcp_project = ""
        self.gcp_bindings: List[GcpBinding] = []
        self.gcp_custom_roles: Dict[str, Tuple[str, ...]] = {}
        self.gcp_deny: List[Dict[str, Any]] = []
        self.gcp_buckets: List[Dict[str, Any]] = []
        self.gcp_org_policies: Dict[str, Any] = {}
        self.gcp_service_accounts: List[str] = []
        self.statement_count = 0
        self.graph: Optional[Graph] = None
        self.privesc_paths: List[Dict[str, Any]] = []
        self.public_exposures: List[Dict[str, Any]] = []
        self.latent_exposures: List[Dict[str, Any]] = []
        self.choke_points: List[Dict[str, Any]] = []
        self.direct_admin_sources: Set[str] = set()

    # -- lookups ---------------------------------------------------------

    def aws_principal(self, query: str) -> Optional[AwsPrincipal]:
        q = str(query or "").strip()
        q_low = q.lower()
        for prefix in ("aws:", "user:", "role:", "group:"):
            if q_low.startswith(prefix):
                q = q[len(prefix):]
                q_low = q.lower()
                break
        for principal in self.aws_principals:
            if q_low in (principal.name.lower(),
                         principal.arn.lower(),
                         principal.node_id.lower(),
                         f"{principal.kind}:{principal.name}".lower(),
                         f"{principal.kind}/{principal.name}".lower()):
                return principal
        # ARN tail match (role path etc.)
        tail = q.rsplit("/", 1)[-1].lower()
        matches = [p for p in self.aws_principals
                   if p.name.lower() == tail and "/" in q]
        return matches[0] if len(matches) == 1 else None


def _parse_policy_doc(doc: Any) -> Optional[Dict[str, Any]]:
    if isinstance(doc, str):
        text = doc.strip()
        if text.startswith("%7B") or text.startswith("%7b"):
            text = unquote(text)
        if text[:1] in ("{", "["):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                return None
        else:
            return None
    if isinstance(doc, list):
        return {"Statement": doc}
    if isinstance(doc, dict):
        if "Statement" in doc or "statement" in doc:
            return doc
        inner = _first(doc, "document", "PolicyDocument", "policy",
                       "policy_document")
        if inner is not None:
            return _parse_policy_doc(inner)
    return None


def _principal_values(value: Any) -> Tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, dict):
        out: List[str] = []
        for vals in list(value.values())[:16]:
            out.extend(_str_list(vals, 32))
        return tuple(out[:64])
    return tuple(_str_list(value, 64))


def _statements(doc: Any, policy: str, layer: str) -> List[Statement]:
    parsed = _parse_policy_doc(doc)
    if not parsed:
        return []
    raw = parsed.get("Statement", parsed.get("statement"))
    out: List[Statement] = []
    for idx, stmt in enumerate(_as_list(raw, MAX_STATEMENTS_PER_POLICY)):
        if not isinstance(stmt, dict):
            continue
        effect = str(_first(stmt, "Effect", "effect") or "").strip().lower()
        if effect not in ("allow", "deny"):
            continue
        resources = tuple(_str_list(
            _first(stmt, "Resource", "resource", "resources"))) or ("*",)
        out.append(Statement(
            effect=effect,
            actions=tuple(_str_list(_first(stmt, "Action", "action",
                                           "actions"))),
            not_actions=tuple(_str_list(_first(stmt, "NotAction",
                                               "not_action"))),
            resources=resources,
            not_resources=tuple(_str_list(_first(stmt, "NotResource",
                                                 "not_resource"))),
            principals=_principal_values(
                _first(stmt, "Principal", "principal")),
            not_principals=_principal_values(
                _first(stmt, "NotPrincipal", "not_principal")),
            condition=_first(stmt, "Condition", "condition"),
            policy=policy,
            sid=str(_first(stmt, "Sid", "sid") or f"stmt-{idx}"),
            layer=layer))
    return out


def _managed_statements(name: str, policy_label: str) -> List[Statement]:
    short = str(name or "").rsplit("/", 1)[-1].strip().lower()
    spec = _AWS_MANAGED_POLICIES.get(short)
    if spec is None:
        return []
    actions, not_actions = spec
    return [Statement(effect="allow", actions=actions,
                      not_actions=not_actions, resources=("*",),
                      policy=policy_label, sid="managed",
                      layer="identity")]


def _policy_entries_statements(
        entries: Any, named_policies: Dict[str, Any],
        owner_label: str) -> List[Statement]:
    out: List[Statement] = []
    for entry in _as_list(entries, 128):
        if isinstance(entry, dict):
            label = str(_first(entry, "name", "Name", "arn", "Arn",
                               "PolicyArn", "policy_arn") or owner_label)
            doc = _first(entry, "document", "PolicyDocument", "policy",
                         "policy_document")
            if doc is None and "Statement" in entry:
                doc = entry
            if doc is not None:
                out.extend(_statements(doc, label, "identity"))
                continue
            short = label.rsplit("/", 1)[-1].lower()
            if short in named_policies:
                out.extend(_statements(named_policies[short], label,
                                       "identity"))
            else:
                out.extend(_managed_statements(label, label))
        elif isinstance(entry, str):
            short = entry.rsplit("/", 1)[-1].lower()
            if short in named_policies:
                out.extend(_statements(named_policies[short], entry,
                                       "identity"))
            else:
                out.extend(_managed_statements(entry, entry))
    return out


def _boundary(principal: Dict[str, Any],
              named_policies: Dict[str, Any],
              owner_label: str) -> Tuple[Optional[List[Statement]], str]:
    boundary = _first(principal, "permission_boundary",
                      "permissions_boundary", "PermissionsBoundary",
                      "PermissionBoundary")
    if not boundary:
        return None, "none"
    name, doc = "", None
    if isinstance(boundary, str):
        name = boundary
    elif isinstance(boundary, dict):
        name = str(_first(boundary, "name", "Name", "arn", "Arn",
                          "PermissionsBoundaryArn") or "")
        doc = _first(boundary, "document", "PolicyDocument", "policy")
        if doc is None and "Statement" in boundary:
            doc = boundary
    short = name.rsplit("/", 1)[-1].lower()
    if doc is None and short in named_policies:
        doc = named_policies[short]
    if doc is not None:
        statements = _statements(doc, name or "permission-boundary",
                                 "boundary")
        for stmt in statements:
            if stmt.effect == "allow" and (
                    any(a in ("*", "*:*") for a in stmt.actions)
                    or stmt.not_actions) and \
                    any(_is_broad_resource(r) for r in stmt.resources):
                return statements, "ineffective"
        return statements, "restrictive"
    if short in _AWS_MANAGED_POLICIES:
        actions, not_actions = _AWS_MANAGED_POLICIES[short]
        statements = [Statement(effect="allow", actions=actions,
                                not_actions=not_actions, resources=("*",),
                                policy=name, sid="managed",
                                layer="boundary")]
        ineffective = any(a in ("*", "*:*") for a in actions) or \
            bool(not_actions)
        return statements, "ineffective" if ineffective else "restrictive"
    if name:
        # A boundary exists but its document was not provided: it caps
        # *something*, we just cannot compute what.  Conditional, not
        # ignored and not invented.
        return None, "unknown"
    return None, "none"


_ACCOUNT_ARN_RE = re.compile(r"arn:aws[a-z-]*:[^:]*::(\d{12}):")


def _account_of_arn(arn: str) -> str:
    m = _ACCOUNT_ARN_RE.search(str(arn or ""))
    return m.group(1) if m else ""


def _parse_aws(model: CiemModel, aws: Dict[str, Any]) -> None:
    model.providers.add("aws")
    model.aws_account = str(_first(aws, "account_id", "AccountId",
                                   "account") or "")
    iam = aws.get("iam") if isinstance(aws.get("iam"), dict) else {}

    named_policies: Dict[str, Any] = {}
    for pol in _as_list(_first(iam, "policies") or
                        _first(aws, "policies"), 512):
        if isinstance(pol, dict):
            name = str(_first(pol, "name", "Name", "PolicyName", "arn",
                              "Arn") or "")
            doc = _first(pol, "document", "PolicyDocument", "policy")
            if name and doc is not None:
                named_policies[name.rsplit("/", 1)[-1].lower()] = doc

    def collect(kind: str, entries: Any) -> List[AwsPrincipal]:
        out: List[AwsPrincipal] = []
        for entry in _as_list(entries, MAX_PRINCIPALS):
            if not isinstance(entry, dict):
                continue
            name = str(_first(entry, "name", "Name", "user_name",
                              "UserName", "role_name", "RoleName",
                              "group_name", "GroupName") or "")
            arn = str(_first(entry, "arn", "Arn") or "")
            if not name and arn:
                name = arn.rsplit("/", 1)[-1]
            if not name:
                continue
            principal = AwsPrincipal(
                kind=kind, name=name, arn=arn,
                account=_account_of_arn(arn) or model.aws_account)
            statements: List[Statement] = []
            for key in ("attached_policies", "attached_policy_arns",
                        "managed_policies", "ManagedPolicyArns",
                        "policies"):
                statements.extend(_policy_entries_statements(
                    entry.get(key), named_policies, name))
            for key in ("inline_policies", "policy_documents",
                        "inline_policy_documents"):
                statements.extend(_policy_entries_statements(
                    entry.get(key), named_policies, name))
            single = _first(entry, "policy_document", "PolicyDocument",
                            "document")
            if single is not None:
                statements.extend(_statements(single, name, "identity"))
            principal.statements = statements[:MAX_STATEMENTS_PER_POLICY * 4]
            boundary_stmts, boundary_state = _boundary(
                entry, named_policies, name)
            principal.boundary_statements = boundary_stmts
            principal.boundary_state = boundary_state
            session = _first(entry, "session_policy", "session_policies",
                             "SessionPolicy")
            if session is not None:
                session_stmts: List[Statement] = []
                for doc_entry in _as_list(session, 16):
                    session_stmts.extend(_statements(
                        doc_entry, f"{name}-session", "session"))
                principal.session_statements = session_stmts
            trust = _first(entry, "trust_policy",
                           "AssumeRolePolicyDocument", "trust_document")
            if trust is not None:
                principal.trust_statements = _statements(
                    trust, f"{name}-trust", "trust")
            principal.groups = [g.rsplit("/", 1)[-1]
                                for g in _str_list(
                                    _first(entry, "groups", "Groups"),
                                    64)]
            out.append(principal)
        return out

    users = collect("user", _first(iam, "users") or _first(aws, "users"))
    roles = collect("role", _first(iam, "roles") or _first(aws, "roles"))
    groups = collect("group", _first(iam, "groups") or
                     _first(aws, "groups"))
    group_by_name = {g.name.lower(): g for g in groups}
    for principal in users + roles:
        for group_name in principal.groups:
            group = group_by_name.get(group_name.lower())
            if group is not None:
                # Inherited group identity policies are part of the
                # member's effective identity layer.
                principal.statements.extend(
                    Statement(effect=s.effect, actions=s.actions,
                              not_actions=s.not_actions,
                              resources=s.resources,
                              not_resources=s.not_resources,
                              principals=s.principals,
                              not_principals=s.not_principals,
                              condition=s.condition,
                              policy=f"group:{group.name}/{s.policy}",
                              sid=s.sid, layer="identity")
                    for s in group.statements)
    model.aws_principals = (users + roles + groups)[:MAX_PRINCIPALS]

    # Standalone policy documents with no principal: evaluate as a
    # synthetic principal so wildcard math still surfaces.
    if not model.aws_principals:
        for name, doc in sorted(named_policies.items()):
            model.aws_principals.append(AwsPrincipal(
                kind="role", name=name,
                statements=_statements(doc, name, "identity")))

    orgs = aws.get("organizations") if isinstance(
        aws.get("organizations"), dict) else {}
    scps = (_first(orgs, "service_control_policies", "scps") or
            _first(aws, "service_control_policies", "scps",
                   "ServiceControlPolicies"))
    if scps is not None:
        model.scp_present = True
        for entry in _as_list(scps, 128):
            if isinstance(entry, dict):
                label = str(_first(entry, "name", "Name", "arn") or "scp")
                doc = _first(entry, "document", "PolicyDocument",
                             "policy") or entry
                model.scp_statements.extend(
                    _statements(doc, label, "scp"))
            elif isinstance(entry, str):
                model.scp_statements.extend(
                    _statements(entry, "scp", "scp"))

    model.account_pab = _first(
        aws, "account_public_access_block",
        "s3_account_public_access_block", "public_access_block")

    for bucket in _as_list(_first(aws, "s3_buckets", "buckets"), 2000):
        if not isinstance(bucket, dict):
            continue
        name = str(_first(bucket, "name", "bucket", "Bucket",
                          "BucketName") or "")
        if not name:
            continue
        record = AwsBucket(
            name=name,
            pab=_first(bucket, "public_access_block",
                       "PublicAccessBlockConfiguration"))
        acl = bucket.get("acl")
        if isinstance(acl, str):
            norm = acl.strip().lower().replace("-", "").replace("_", "")
            if norm in ("publicread", "publicreadwrite",
                         "authenticatedread"):
                record.acl_grants.append(
                    ("WRITE" if "write" in norm else "READ", True))
        elif isinstance(acl, dict):
            for grant in _as_list(acl.get("Grants"), 128):
                if not isinstance(grant, dict):
                    continue
                grantee = grant.get("Grantee") or {}
                uri = str(grantee.get("URI") or "").lower()
                if "groups/global/allusers" in uri or \
                        "groups/global/authenticatedusers" in uri:
                    record.acl_grants.append(
                        (str(grant.get("Permission") or "READ").upper(),
                         True))
        elif isinstance(acl, list):
            for grant in acl[:128]:
                if isinstance(grant, dict) and str(
                        _first(grant, "grantee", "Grantee", "entity")
                        or "").lower() in ("allusers", "*",
                                           "authenticatedusers"):
                    record.acl_grants.append(
                        (str(_first(grant, "permission", "Permission")
                             or "READ").upper(), True))
        policy = _first(bucket, "policy", "bucket_policy",
                        "PolicyDocument")
        if policy is not None:
            record.policy_statements = _statements(
                policy, f"bucket-policy:{name}", "resource")
            for stmt in record.policy_statements:
                model.resource_statements.append((record.arn, stmt))
                model.resource_statements.append((record.arn + "/*", stmt))
        model.aws_buckets.append(record)

    for key in ("resource_policies", "kms_keys", "lambda_functions",
                "sqs_queues", "sns_topics", "secrets"):
        for entry in _as_list(aws.get(key), 2000):
            if not isinstance(entry, dict):
                continue
            policy = _first(entry, "policy", "resource_policy",
                            "PolicyDocument", "key_policy")
            resource = str(_first(entry, "resource", "arn", "Arn", "id",
                                  "name", "Name", "FunctionName") or "")
            if key == "lambda_functions":
                role_ref = str(_first(entry, "role", "Role", "role_arn")
                               or "")
                if resource and role_ref:
                    model.lambda_roles[resource] = \
                        role_ref.rsplit("/", 1)[-1]
            if policy is not None and resource:
                for stmt in _statements(policy,
                                        f"resource-policy:{resource}",
                                        "resource"):
                    model.resource_statements.append((resource, stmt))


def _parse_azure(model: CiemModel, azure: Dict[str, Any]) -> None:
    model.providers.add("azure")
    rbac = azure.get("rbac") if isinstance(azure.get("rbac"), dict) else {}

    def section(*keys: str) -> Any:
        return _first(rbac, *keys) or _first(azure, *keys)

    for rdef in _as_list(section("role_definitions", "roleDefinitions"),
                         512):
        if not isinstance(rdef, dict):
            continue
        props = rdef.get("properties") if isinstance(
            rdef.get("properties"), dict) else rdef
        name = str(_first(props, "roleName", "name") or
                   _first(rdef, "name", "roleName") or "")
        if not name:
            continue
        actions: List[str] = []
        not_actions: List[str] = []
        data_actions: List[str] = []
        not_data: List[str] = []
        for perm in _as_list(props.get("permissions"), 64):
            if isinstance(perm, dict):
                actions.extend(_str_list(perm.get("actions")))
                not_actions.extend(_str_list(perm.get("notActions")))
                data_actions.extend(_str_list(perm.get("dataActions")))
                not_data.extend(_str_list(perm.get("notDataActions")))
        actions.extend(_str_list(props.get("actions")))
        not_actions.extend(_str_list(props.get("notActions")))
        data_actions.extend(_str_list(props.get("dataActions")))
        not_data.extend(_str_list(props.get("notDataActions")))
        def_id = str(_first(rdef, "id") or "").rsplit("/", 1)[-1]
        if def_id:
            model.azure_role_defs.setdefault(def_id.lower(), {})
        model.azure_role_defs[name.lower()] = {
            "actions": tuple(actions), "not_actions": tuple(not_actions),
            "data_actions": tuple(data_actions),
            "not_data_actions": tuple(not_data),
            "scopes": tuple(_str_list(props.get("assignableScopes"))),
            "name": (name,)}
        if def_id and not model.azure_role_defs.get(def_id.lower()):
            model.azure_role_defs[def_id.lower()] = \
                model.azure_role_defs[name.lower()]
    for assignment in _as_list(
            section("role_assignments", "roleAssignments"), 4000):
        if not isinstance(assignment, dict):
            continue
        props = assignment.get("properties") if isinstance(
            assignment.get("properties"), dict) else assignment
        principal = str(_first(props, "principal", "principal_id",
                               "principalId", "principal_name",
                               "principalName", "assignee") or "")
        role = str(_first(props, "role", "role_name",
                          "roleDefinitionName", "role_definition_name")
                   or "")
        if not role:
            role_id = str(_first(props, "roleDefinitionId",
                                 "role_definition_id") or "")
            role = role_id.rsplit("/", 1)[-1]
        if not principal or not role:
            continue
        state = str(_first(props, "assignment_type", "state", "status")
                    or "").strip().lower()
        model.azure_assignments.append(AzureAssignment(
            principal=principal, role=role,
            scope=str(_first(props, "scope") or "/"),
            principal_type=str(_first(props, "principal_type",
                                      "principalType") or ""),
            condition=_first(props, "condition", "conditionExpression"),
            eligible=state in ("eligible", "pim", "just-in-time",
                               "just_in_time")))
    for deny in _as_list(section("deny_assignments", "denyAssignments"),
                         512):
        if isinstance(deny, dict):
            props = deny.get("properties") if isinstance(
                deny.get("properties"), dict) else deny
            model.azure_deny.append(props)
    for identity in _as_list(_first(azure, "principals", "identities",
                                    "managed_identities"), 2000):
        if isinstance(identity, dict):
            name = str(_first(identity, "name", "principal",
                              "principal_id", "id") or "")
            if name:
                model.azure_groups[name.lower()] = _str_list(
                    _first(identity, "groups", "member_of"), 64)
    for acct in _as_list(_first(azure, "storage_accounts",
                                "storageAccounts"), 2000):
        if isinstance(acct, dict):
            model.azure_storage.append(acct)


def _parse_gcp(model: CiemModel, gcp: Dict[str, Any]) -> None:
    model.providers.add("gcp")
    model.gcp_project = str(_first(gcp, "project_id", "projectId",
                                   "project") or "gcp-project")
    for role in _as_list(_first(gcp, "custom_roles", "customRoles"), 512):
        if not isinstance(role, dict):
            continue
        perms = tuple(p.lower() for p in _str_list(
            _first(role, "includedPermissions", "included_permissions",
                   "permissions"), 512))
        for key in (_first(role, "name"), _first(role, "title")):
            if key:
                model.gcp_custom_roles[str(key).lower()] = perms
                model.gcp_custom_roles[
                    str(key).rsplit("/", 1)[-1].lower()] = perms

    def bindings(policy: Any, resource: str, kind: str) -> None:
        if not isinstance(policy, dict):
            return
        for binding in _as_list(policy.get("bindings"), 2000):
            if not isinstance(binding, dict):
                continue
            role = str(binding.get("role") or "").strip()
            members = tuple(_str_list(binding.get("members"), 512))
            if role and members:
                model.gcp_bindings.append(GcpBinding(
                    role=role, members=members,
                    condition=binding.get("condition"),
                    resource=resource, resource_kind=kind))

    project_resource = f"projects/{model.gcp_project}"
    bindings(gcp.get("iam_policy"), project_resource, "project")
    bindings(_first(gcp, "organization_iam_policy", "org_iam_policy"),
             "organizations/org", "project")
    bindings(_first(gcp, "folder_iam_policy"), "folders/folder",
             "project")
    for sa in _as_list(_first(gcp, "service_accounts",
                              "serviceAccounts"), 2000):
        if not isinstance(sa, dict):
            continue
        email = str(_first(sa, "email", "client_email", "name") or "")
        if not email:
            continue
        model.gcp_service_accounts.append(email)
        bindings(sa.get("iam_policy"), email, "service_account")
    for bucket in _as_list(_first(gcp, "storage_buckets", "buckets"),
                           2000):
        if not isinstance(bucket, dict):
            continue
        model.gcp_buckets.append(bucket)
        name = str(_first(bucket, "name", "bucket") or "")
        if name:
            bindings(bucket.get("iam_policy"), name, "bucket")
    org_policies = gcp.get("org_policies") or gcp.get("orgPolicies")
    if isinstance(org_policies, dict):
        model.gcp_org_policies = org_policies
    for policy in _as_list(_first(gcp, "deny_policies", "denyPolicies"),
                           512):
        if isinstance(policy, dict):
            model.gcp_deny.append(policy)


def build_model(data: Any, source: str = "") -> CiemModel:
    """Parse provided data (dict / JSON string / list of docs)."""
    model = CiemModel(source=source)
    docs: List[Any] = []
    if isinstance(data, str):
        text = data.strip()
        if not text:
            return model
        try:
            docs = [json.loads(text)]
        except (ValueError, RecursionError):
            model.errors.append("input string is not valid JSON")
            return model
    elif isinstance(data, (list, tuple)):
        docs = list(data)[:MAX_FILES]
    elif isinstance(data, dict):
        docs = [data]
    elif data is None:
        return model
    else:
        model.errors.append(
            f"unsupported cloud_ciem input: {type(data).__name__}")
        return model

    for doc in docs:
        if not isinstance(doc, dict):
            if doc is not None:
                model.errors.append(
                    f"ignored non-object document: {type(doc).__name__}")
            continue
        try:
            _ingest_doc(model, doc)
        except (RecursionError, TypeError, ValueError, AttributeError) \
                as exc:  # malformed-input safety net
            model.errors.append(redact_text(f"parse: {exc}", 200))
    model.statement_count = (
        sum(len(p.statements) + len(p.trust_statements)
            for p in model.aws_principals)
        + len(model.scp_statements) + len(model.resource_statements))
    return model


def _ingest_doc(model: CiemModel, doc: Dict[str, Any]) -> None:
    if any(k in doc for k in ("aws", "azure", "gcp")):
        if isinstance(doc.get("aws"), dict):
            _parse_aws(model, doc["aws"])
        elif doc.get("aws") is not None:
            model.errors.append("aws section is not an object")
        if isinstance(doc.get("azure"), dict):
            _parse_azure(model, doc["azure"])
        elif doc.get("azure") is not None:
            model.errors.append("azure section is not an object")
        if isinstance(doc.get("gcp"), dict):
            _parse_gcp(model, doc["gcp"])
        elif doc.get("gcp") is not None:
            model.errors.append("gcp section is not an object")
        return
    if "Statement" in doc or "statement" in doc:
        # Standalone IAM policy document.
        _parse_aws(model, {"iam": {"policies": [
            {"name": "standalone-policy", "document": doc}]}})
        return
    if isinstance(doc.get("bindings"), list):
        _parse_gcp(model, {"iam_policy": doc})
        return
    if isinstance(doc.get("iam"), dict) or "s3_buckets" in doc:
        _parse_aws(model, doc)
        return
    if isinstance(doc.get("rbac"), dict) or \
            "role_assignments" in doc or "storage_accounts" in doc:
        _parse_azure(model, doc)
        return
    if "iam_policy" in doc or "service_accounts" in doc or \
            "storage_buckets" in doc or "project_id" in doc:
        _parse_gcp(model, doc)
        return
    model.errors.append("unrecognised cloud_ciem document shape")


# --------------------------------------------------------------------------
# Effective-permission evaluator
# --------------------------------------------------------------------------

def _principal_matches(pattern: str, principal: Optional[AwsPrincipal],
                       query: str, account: str) -> bool:
    pat = str(pattern or "").strip()
    if pat == "*":
        return True
    q = str(query or "").strip().lower()
    if pat.lower() == q:
        return True
    if principal is not None:
        if pat.lower() in (principal.arn.lower(),
                           principal.name.lower(),
                           f"{principal.kind}:{principal.name}".lower()):
            return True
        # Account-root principal delegates to identity policies of
        # every principal in that account.
        if re.fullmatch(r"arn:aws[a-z-]*:iam::(\d{12}):root",
                        pat.lower()):
            return bool(principal.account) and \
                pat.split(":")[4] == principal.account
        if "*" in pat and principal.arn and \
                fnmatch.fnmatchcase(principal.arn.lower(), pat.lower()):
            return True
    if re.fullmatch(r"arn:aws[a-z-]*:iam::(\d{12}):root", pat.lower()):
        return bool(account) and pat.split(":")[4] == account
    return "*" in pat and fnmatch.fnmatchcase(q, pat.lower())


def _statement_status(stmt: Statement, action: str, resource: str,
                      context: Dict[str, Any]) -> Optional[str]:
    """'full'|'conditional'|None if the statement applies to the query."""
    if not stmt.action_matches(action):
        return None
    if not stmt.resource_matches(resource):
        return None
    status = _condition_status(stmt.condition, context)
    return None if status == "failed" else status


def _layer_scan(statements: Sequence[Statement], action: str,
                resource: str, context: Dict[str, Any],
                citations: List[Dict[str, Any]]
                ) -> Tuple[Optional[str], Optional[str]]:
    """(allow_status, deny_status) for one policy layer."""
    allow: Optional[str] = None
    deny: Optional[str] = None
    for stmt in statements:
        status = _statement_status(stmt, action, resource, context)
        if status is None:
            continue
        citations.append(stmt.citation(status))
        if stmt.effect == "deny":
            deny = "full" if status == "full" else (deny or "conditional")
        else:
            allow = "full" if status == "full" else \
                (allow or "conditional")
    return allow, deny


def _aws_decide(model: CiemModel, query: str, action: str,
                resource: str, context: Dict[str, Any]) -> Decision:
    citations: List[Dict[str, Any]] = []
    reasons: List[str] = []
    notes: List[str] = []
    ctx = dict(context or {})
    ctx.setdefault("aws:SecureTransport", "true")
    anonymous = query.strip().lower() in (
        "anonymous", "public", "*", "unauthenticated", "")
    principal = None if anonymous else model.aws_principal(query)
    account = principal.account if principal else ""
    if not anonymous and principal is None:
        # An ARN from another account is an external principal with no
        # identity policies in the provided data.
        account = _account_of_arn(query)
        if not account:
            return Decision(
                principal=query, action=action, resource=resource,
                allowed=False, effect="implicit_deny", provider="aws",
                reasons=[f"principal {query!r} not in provided data"],
                notes=["absence in a partial export is not proof the "
                       "principal has no access"])
    external = anonymous or bool(
        account and model.aws_account and account != model.aws_account)

    conditional_deny = False

    def scan(statements: Sequence[Statement], layer: str
             ) -> Tuple[Optional[str], Optional[str]]:
        nonlocal conditional_deny
        allow, deny = _layer_scan(statements, action, resource, ctx,
                                  citations)
        if deny == "conditional":
            conditional_deny = True
            reasons.append(f"conditional explicit deny in {layer} layer")
        return allow, deny

    # Explicit deny wins, in every layer.
    # SCPs bind principals in the organisation's accounts; they do
    # not bind anonymous or cross-account callers (resource policy
    # and PAB govern those paths).
    layers: List[Tuple[str, Sequence[Statement]]] = [] if external \
        else [("scp", model.scp_statements)]
    if principal is not None:
        if principal.boundary_statements:
            layers.append(("boundary", principal.boundary_statements))
        if principal.session_statements:
            layers.append(("session", principal.session_statements))
        layers.append(("identity", principal.statements))
    layer_results: Dict[str, Tuple[Optional[str], Optional[str]]] = {}
    for layer, statements in layers:
        allow, deny = scan(statements, layer)
        layer_results[layer] = (allow, deny)
        if deny == "full":
            return Decision(
                principal=query, action=action, resource=resource,
                allowed=False, effect="explicit_deny", provider="aws",
                citations=citations,
                reasons=[f"explicit deny in {layer} layer wins over "
                         "any allow"] + reasons, notes=notes)

    # Resource policies attached to the queried resource.
    resource_allow: Optional[str] = None
    for attached_to, stmt in model.resource_statements:
        if not _resource_match(attached_to, resource) and \
                not resource.startswith(attached_to.rstrip("/") + "/"):
            continue
        if stmt.not_principals:
            principal_ok = not any(
                _principal_matches(p, principal, query, account)
                for p in stmt.not_principals)
        elif stmt.principals:
            principal_ok = any(
                _principal_matches(p, principal, query, account)
                for p in stmt.principals)
        else:
            principal_ok = False
        if not principal_ok:
            continue
        status = _statement_status(stmt, action, resource, ctx)
        if status is None:
            continue
        # Public Access Block neutralises public/cross-account grants.
        if external and stmt.effect == "allow" and \
                stmt.condition_strength != "strong":
            bucket = _bucket_for_resource(model, resource)
            if bucket is not None and bucket.pab_flag(
                    "RestrictPublicBuckets", model.account_pab) is True:
                citations.append({
                    "layer": "public_access_block",
                    "policy": f"s3:{bucket.name}",
                    "sid": "RestrictPublicBuckets", "effect": "deny",
                    "actions": [action], "resources": [resource],
                    "condition_strength": "none", "status": "full"})
                reasons.append(
                    "RestrictPublicBuckets neutralises the public/"
                    "cross-account resource-policy grant (latent, not "
                    "live)")
                continue
        citations.append(stmt.citation(status))
        if stmt.effect == "deny":
            if status == "full":
                return Decision(
                    principal=query, action=action, resource=resource,
                    allowed=False, effect="explicit_deny",
                    provider="aws", citations=citations,
                    reasons=["explicit deny in resource policy wins "
                             "over identity allow"] + reasons,
                    notes=notes)
            conditional_deny = True
            reasons.append("conditional explicit deny in resource policy")
        else:
            resource_allow = "full" if status == "full" else \
                (resource_allow or "conditional")

    # Public ACL grants (anonymous / authenticated-users groups).
    if resource_allow is None:
        bucket = _bucket_for_resource(model, resource)
        if bucket is not None and bucket.acl_grants and \
                action.lower().startswith("s3:"):
            if bucket.pab_flag("IgnorePublicAcls",
                               model.account_pab) is True:
                citations.append({
                    "layer": "public_access_block",
                    "policy": f"s3:{bucket.name}", "sid": "IgnorePublicAcls",
                    "effect": "deny", "actions": [action],
                    "resources": [resource],
                    "condition_strength": "none", "status": "full"})
                reasons.append("IgnorePublicAcls neutralises the "
                               "public ACL grant (latent, not live)")
            elif _acl_allows(bucket, action):
                citations.append({
                    "layer": "resource", "policy": f"s3-acl:{bucket.name}",
                    "sid": "public-acl", "effect": "allow",
                    "actions": [action], "resources": [resource],
                    "condition_strength": "none", "status": "full"})
                resource_allow = "full"

    # Ceilings: SCP, permission boundary, session policy.  Each caps
    # the identity path: no matching allow in the ceiling, no access
    # via identity policies, however broad they are.
    ceiling_conditional = False
    for layer in ("scp", "boundary", "session"):
        if layer not in layer_results:
            continue
        statements = dict(layers)[layer]
        if not statements:
            continue
        allow, _deny = layer_results[layer]
        if layer == "scp" and not any(
                s.effect == "allow" for s in statements):
            continue  # deny-only SCP set: no allow ceiling to apply
        if allow is None:
            for stmt in statements:
                if stmt.effect == "allow":
                    citations.append(stmt.citation("ceiling_no_match"))
            if resource_allow and not external:
                notes.append(f"{layer} ceiling caps the identity path; "
                             "access rests on the resource-policy grant")
                continue
            return Decision(
                principal=query, action=action, resource=resource,
                allowed=False, effect="implicit_deny", provider="aws",
                citations=citations,
                reasons=[f"{layer} ceiling: no allow for {action} in "
                         f"the {layer} layer caps effective access"]
                + reasons, notes=notes)
        if allow == "conditional":
            ceiling_conditional = True
            reasons.append(f"{layer} ceiling allow is conditional")
    if principal is not None and principal.boundary_state == "unknown":
        ceiling_conditional = True
        notes.append("permission boundary present but its document was "
                     "not provided; effective access may be capped "
                     "further")

    identity_allow = layer_results.get("identity", (None, None))[0]
    if external:
        grant = resource_allow
        if principal is not None and account and \
                identity_allow is None:
            grant = None
            reasons.append("cross-account access needs both an identity "
                           "allow and a resource-policy allow")
    else:
        grant = "full" if "full" in (identity_allow, resource_allow) \
            else (identity_allow or resource_allow)
    if grant is None:
        return Decision(
            principal=query, action=action, resource=resource,
            allowed=False, effect="implicit_deny", provider="aws",
            citations=citations,
            reasons=[f"no applicable allow for {action} on {resource}"]
            + reasons, notes=notes)
    if conditional_deny:
        return Decision(
            principal=query, action=action, resource=resource,
            allowed=False, effect="conditional_deny", conditional=True,
            provider="aws", citations=citations,
            reasons=reasons + ["an allow exists but a conditioned "
                               "explicit deny may apply; supply context "
                               "to resolve"], notes=notes)
    conditional = grant == "conditional" or ceiling_conditional
    if conditional:
        reasons.append("grant is gated by a strong/partial condition "
                       "or an unresolved ceiling; supply context to "
                       "resolve")
    else:
        reasons.append("allow with no applicable explicit deny and no "
                       "ceiling cap")
    return Decision(
        principal=query, action=action, resource=resource, allowed=True,
        effect="conditional_allow" if conditional else "allow",
        conditional=conditional, provider="aws", citations=citations,
        reasons=reasons, notes=notes)


def _bucket_for_resource(model: CiemModel,
                         resource: str) -> Optional[AwsBucket]:
    res = str(resource or "")
    for bucket in model.aws_buckets:
        if res == bucket.arn or res.startswith(bucket.arn + "/") or \
                res == bucket.name:
            return bucket
    return None


def _acl_allows(bucket: AwsBucket, action: str) -> bool:
    act = action.lower()
    for permission, _public in bucket.acl_grants:
        if permission == "FULL_CONTROL":
            return True
        if permission == "READ" and act in (
                "s3:getobject", "s3:listbucket", "s3:getbucketacl"):
            return True
        if permission in ("WRITE", "WRITE_ACP") and act in (
                "s3:putobject", "s3:deleteobject", "s3:putbucketacl"):
            return True
    return False


def _azure_role_permissions(model: CiemModel, role: str
                            ) -> Dict[str, Tuple[str, ...]]:
    custom = model.azure_role_defs.get(role.lower())
    if custom is not None:
        return custom
    builtin = _AZURE_BUILTIN_ROLES.get(role.lower())
    if builtin is not None:
        return builtin
    return {"actions": (), "not_actions": (), "data_actions": (),
            "not_data_actions": ()}


def _azure_scope_covers(scope: str, resource: str) -> bool:
    scope = str(scope or "/").strip().rstrip("/") or "/"
    resource = str(resource or "*").strip()
    if resource == "*":
        return True
    if scope == "/":
        return True
    return resource.lower() == scope.lower() or \
        resource.lower().startswith(scope.lower() + "/")


def _is_broad_azure_scope(scope: str) -> bool:
    s = str(scope or "").strip().rstrip("/").lower()
    if not s or s == "/":
        return True
    if "/providers/microsoft.management/managementgroups/" in s:
        return True
    return bool(re.fullmatch(r"/subscriptions/[^/]+", s))


def _azure_decide(model: CiemModel, query: str, action: str,
                  resource: str, context: Dict[str, Any]) -> Decision:
    citations: List[Dict[str, Any]] = []
    reasons: List[str] = []
    notes: List[str] = []
    q = query.strip().lower()
    for prefix in ("azure:", "user:", "principal:"):
        if q.startswith(prefix):
            q = q[len(prefix):]
            break
    anonymous = q in ("anonymous", "public", "*", "")
    if anonymous:
        return _azure_anonymous_decide(model, query, action, resource)
    groups = {g.lower() for g in model.azure_groups.get(q, [])}
    principals = {q} | groups

    def action_allowed(perms: Dict[str, Tuple[str, ...]]) -> bool:
        if _any_pattern(perms.get("actions", ()), action) and \
                not _any_pattern(perms.get("not_actions", ()), action):
            return True
        return _any_pattern(perms.get("data_actions", ()), action) and \
            not _any_pattern(perms.get("not_data_actions", ()), action)

    # Deny assignments win over every role assignment.
    for deny in model.azure_deny:
        deny_principal = str(_first(deny, "principal", "principal_id",
                                    "principalId") or "").lower()
        if deny_principal and deny_principal not in principals:
            continue
        scope = str(_first(deny, "scope") or "/")
        if not _azure_scope_covers(scope, resource):
            continue
        actions = _str_list(deny.get("actions"))
        not_actions = _str_list(deny.get("notActions") or
                                deny.get("not_actions"))
        for perm in _as_list(deny.get("permissions"), 16):
            if isinstance(perm, dict):
                actions.extend(_str_list(perm.get("actions")))
                not_actions.extend(_str_list(perm.get("notActions")))
        if actions and _any_pattern(actions, action) and \
                not _any_pattern(not_actions, action):
            citations.append({
                "layer": "deny_assignment", "policy": "azure-deny",
                "sid": scope, "effect": "deny", "actions": actions[:6],
                "resources": [scope], "condition_strength": "none",
                "status": "full"})
            return Decision(
                principal=query, action=action, resource=resource,
                allowed=False, effect="explicit_deny", provider="azure",
                citations=citations,
                reasons=["Azure deny assignment wins over role "
                         "assignments"], notes=notes)

    grant: Optional[str] = None
    saw_eligible = False
    for assignment in model.azure_assignments:
        if assignment.principal.lower() not in principals:
            continue
        if not _azure_scope_covers(assignment.scope, resource):
            continue
        perms = _azure_role_permissions(model, assignment.role)
        if not action_allowed(perms):
            continue
        if assignment.eligible:
            saw_eligible = True
            continue
        strength = _azure_condition_strength(assignment.condition)
        status = "full"
        if strength == "strong" and \
                context.get("condition_satisfied") is not True:
            status = "conditional"
        citations.append({
            "layer": "role_assignment",
            "policy": f"azure:{assignment.role}", "sid": assignment.scope,
            "effect": "allow", "actions": [action],
            "resources": [assignment.scope],
            "condition_strength": strength, "status": status})
        grant = "full" if status == "full" else (grant or "conditional")
    if grant is None:
        if saw_eligible:
            notes.append("only a PIM-eligible (not standing) assignment "
                         "grants this; activation would change the answer")
        return Decision(
            principal=query, action=action, resource=resource,
            allowed=False, effect="implicit_deny", provider="azure",
            citations=citations,
            reasons=[f"no standing role assignment grants {action} at "
                     f"{resource}"], notes=notes)
    conditional = grant == "conditional"
    return Decision(
        principal=query, action=action, resource=resource, allowed=True,
        effect="conditional_allow" if conditional else "allow",
        conditional=conditional, provider="azure", citations=citations,
        reasons=["role assignment grants the action at a covering scope"
                 + (" under a condition" if conditional else "")],
        notes=notes)


def _azure_anonymous_decide(model: CiemModel, query: str, action: str,
                            resource: str) -> Decision:
    citations: List[Dict[str, Any]] = []
    for acct in model.azure_storage:
        props = acct.get("properties") if isinstance(
            acct.get("properties"), dict) else acct
        name = str(_first(acct, "name") or _first(props, "name") or "")
        if resource not in ("*", name) and name and \
                name.lower() not in resource.lower():
            continue
        allow_public = _bool(_first(
            props, "allowBlobPublicAccess",
            "allow_nested_items_to_be_public"))
        for container in _as_list(acct.get("containers"), 512):
            if not isinstance(container, dict):
                continue
            access = str(container.get("publicAccess") or
                         "None").strip().lower()
            if access not in ("blob", "container"):
                continue
            if allow_public is False:
                citations.append({
                    "layer": "public_access_block",
                    "policy": f"azure-storage:{name}",
                    "sid": "allowBlobPublicAccess=false",
                    "effect": "deny", "actions": [action],
                    "resources": [resource],
                    "condition_strength": "none", "status": "full"})
                return Decision(
                    principal=query, action=action, resource=resource,
                    allowed=False, effect="explicit_deny",
                    provider="azure", citations=citations,
                    reasons=["container public access is latent: the "
                             "storage account blocks public blob access"])
            citations.append({
                "layer": "resource", "policy": f"azure-storage:{name}",
                "sid": str(container.get("name") or "container"),
                "effect": "allow", "actions": [action],
                "resources": [resource], "condition_strength": "none",
                "status": "full"})
            return Decision(
                principal=query, action=action, resource=resource,
                allowed=True, effect="allow", provider="azure",
                citations=citations,
                reasons=[f"container publicAccess={access} permits "
                         "anonymous reads"])
    return Decision(
        principal=query, action=action, resource=resource, allowed=False,
        effect="implicit_deny", provider="azure", citations=citations,
        reasons=["no public container grant in provided data"])


def _gcp_role_permissions(model: CiemModel, role: str) -> Tuple[str, ...]:
    role_low = role.strip().lower()
    if role_low in model.gcp_custom_roles:
        return model.gcp_custom_roles[role_low]
    short = role_low.rsplit("/", 1)[-1]
    if short in model.gcp_custom_roles:
        return model.gcp_custom_roles[short]
    return _GCP_ROLE_PERMISSIONS.get(role_low, ())


def _gcp_member_matches(member: str, query: str) -> bool:
    member_low = member.strip().lower()
    q = query.strip().lower()
    for prefix in ("gcp:",):
        if q.startswith(prefix):
            q = q[len(prefix):]
    if q in ("anonymous", "public", "*", ""):
        return member_low == "allusers"
    if q in ("allauthenticatedusers", "authenticated"):
        return member_low in _GCP_PUBLIC_MEMBERS
    if member_low in _GCP_PUBLIC_MEMBERS:
        return True  # public grants also cover authenticated callers
    if member_low == q:
        return True
    member_id = member_low.split(":", 1)[-1]
    query_id = q.split(":", 1)[-1]
    return member_id == query_id and bool(member_id)


def _gcp_resource_covers(binding: GcpBinding, resource: str) -> bool:
    res = str(resource or "*").strip()
    if res == "*":
        return True
    if binding.resource_kind == "project":
        return True  # project/org/folder bindings inherit downward
    if binding.resource_kind == "bucket":
        return binding.resource.lower() in res.lower()
    if binding.resource_kind == "service_account":
        return binding.resource.lower() in res.lower()
    return binding.resource.lower() in res.lower()


def _gcp_public_blocked(model: CiemModel, binding: GcpBinding
                        ) -> Optional[str]:
    """Reason a public binding is latent, or None if it is live."""
    if binding.resource_kind == "bucket":
        for bucket in model.gcp_buckets:
            if str(_first(bucket, "name", "bucket") or "").lower() != \
                    binding.resource.lower():
                continue
            pap = str(bucket.get("publicAccessPrevention") or
                      "").strip().lower()
            if pap == "enforced":
                return "publicAccessPrevention=enforced"
    for constraint, value in model.gcp_org_policies.items():
        key = str(constraint).lower()
        enforced = None
        if isinstance(value, dict):
            enforced = _bool(value.get("enforced"))
        else:
            enforced = _bool(value)
        if enforced is True and (
                "publicaccessprevention" in key
                or "allowedpolicymemberdomains" in key):
            return f"org policy {constraint} enforced"
    return None


def _gcp_decide(model: CiemModel, query: str, action: str,
                resource: str, context: Dict[str, Any]) -> Decision:
    citations: List[Dict[str, Any]] = []
    reasons: List[str] = []
    notes: List[str] = []
    permission = action.strip().lower()
    # Deny policies win over allow bindings.
    for policy in model.gcp_deny:
        for rule in _as_list(policy.get("rules"), 128):
            if not isinstance(rule, dict):
                continue
            deny_rule = rule.get("denyRule") or rule.get("deny_rule") \
                or rule
            if not isinstance(deny_rule, dict):
                continue
            denied_principals = _str_list(
                _first(deny_rule, "deniedPrincipals",
                       "denied_principals"), 128)
            exceptions = _str_list(
                _first(deny_rule, "exceptionPrincipals",
                       "exception_principals"), 128)
            denied_perms = [p.lower().rsplit("/", 1)[-1]
                            for p in _str_list(
                                _first(deny_rule, "deniedPermissions",
                                       "denied_permissions"), 128)]
            if not any(_pattern_match(p, permission)
                       for p in denied_perms):
                continue

            def _principal_hit(entries: List[str]) -> bool:
                for entry in entries:
                    tail = entry.rsplit("/", 1)[-1].lower()
                    if tail in ("all", "*") or \
                            _gcp_member_matches(tail, query) or \
                            _gcp_member_matches(entry, query):
                        return True
                return False

            if _principal_hit(denied_principals) and \
                    not _principal_hit(exceptions):
                strength = _gcp_condition_strength(
                    _first(deny_rule, "denialCondition",
                           "denial_condition"))
                citations.append({
                    "layer": "deny_policy",
                    "policy": str(policy.get("name") or "gcp-deny"),
                    "sid": "deny-rule", "effect": "deny",
                    "actions": [action], "resources": [resource],
                    "condition_strength": strength,
                    "status": "conditional" if strength == "strong"
                    else "full"})
                if strength == "strong":
                    return Decision(
                        principal=query, action=action, resource=resource,
                        allowed=False, effect="conditional_deny",
                        conditional=True, provider="gcp",
                        citations=citations,
                        reasons=["conditioned GCP deny policy may apply"])
                return Decision(
                    principal=query, action=action, resource=resource,
                    allowed=False, effect="explicit_deny", provider="gcp",
                    citations=citations,
                    reasons=["GCP IAM deny policy wins over allow "
                             "bindings"], notes=notes)

    grant: Optional[str] = None
    for binding in model.gcp_bindings:
        if not _gcp_resource_covers(binding, resource):
            continue
        matched = [m for m in binding.members
                   if _gcp_member_matches(m, query)]
        if not matched:
            continue
        role_query = permission.startswith("roles/")
        perms = _gcp_role_permissions(model, binding.role)
        if role_query:
            if binding.role.lower() != permission:
                continue
        elif not any(_pattern_match(p, permission) for p in perms):
            continue
        public = any(m.strip().lower() in _GCP_PUBLIC_MEMBERS
                     for m in matched)
        if public:
            blocked = _gcp_public_blocked(model, binding)
            if blocked:
                citations.append({
                    "layer": "public_access_prevention",
                    "policy": f"gcp:{binding.resource}",
                    "sid": blocked, "effect": "deny",
                    "actions": [action], "resources": [resource],
                    "condition_strength": "none", "status": "full"})
                reasons.append(f"public binding is latent: {blocked}")
                continue
        strength = _gcp_condition_strength(binding.condition)
        status = "full"
        if strength == "strong" and \
                context.get("condition_satisfied") is not True:
            status = "conditional"
        citations.append({
            "layer": "iam_binding", "policy": f"gcp:{binding.role}",
            "sid": binding.resource, "effect": "allow",
            "actions": [action], "resources": [binding.resource],
            "condition_strength": strength, "status": status})
        grant = "full" if status == "full" else (grant or "conditional")
    if grant is None:
        return Decision(
            principal=query, action=action, resource=resource,
            allowed=False, effect="implicit_deny", provider="gcp",
            citations=citations,
            reasons=[f"no IAM binding grants {action} to {query}"]
            + reasons, notes=notes)
    conditional = grant == "conditional"
    return Decision(
        principal=query, action=action, resource=resource, allowed=True,
        effect="conditional_allow" if conditional else "allow",
        conditional=conditional, provider="gcp", citations=citations,
        reasons=["IAM binding grants the permission"
                 + (" under a strong condition" if conditional else "")]
        + reasons, notes=notes)


def _provider_hint(model: CiemModel, principal: str,
                   action: str) -> str:
    q = principal.strip().lower()
    for prefix in ("aws:", "azure:", "gcp:"):
        if q.startswith(prefix):
            return prefix[:-1]
    act = action.strip()
    if act.lower().startswith("microsoft."):
        return "azure"
    if ":" in act and "/" not in act:
        return "aws"
    if act.lower().startswith("roles/") or re.fullmatch(
            r"[a-z0-9]+\.[a-zA-Z]+(\.[a-zA-Z]+)+", act):
        return "gcp"
    if model.aws_principal(principal) is not None:
        return "aws"
    if any(a.principal.lower() == q for a in model.azure_assignments):
        return "azure"
    if any(_gcp_member_matches(m, principal)
           for b in model.gcp_bindings for m in b.members):
        return "gcp"
    if len(model.providers) == 1:
        return next(iter(model.providers))
    return "aws"


def can_principal(data: Any, principal: str, action: str,
                  resource: str = "*",
                  context: Optional[Dict[str, Any]] = None) -> Decision:
    """Simulated-tier effective-access decision with cited policy math.

    *data* is a provided cloud snapshot (dict/JSON/list) or a
    ``CiemModel``/``CloudCiemAnalysis`` to reuse.  ``context`` supplies
    condition key values (e.g. ``{"aws:PrincipalOrgID": "o-...",
    "aws:MultiFactorAuthPresent": "true"}``) or
    ``{"condition_satisfied": True}`` for Azure/GCP conditions.
    Explicit deny wins; SCP/boundary/session ceilings, Azure deny
    assignments and GCP deny policies are applied; strong conditions
    yield ``conditional_allow`` unless the context satisfies them.
    """
    model = _coerce_model(data)
    return _decide(model, principal, action, resource, context or {})


def _coerce_model(data: Any) -> CiemModel:
    if isinstance(data, CiemModel):
        return data
    model = getattr(data, "_model", None)
    if isinstance(model, CiemModel):
        return model
    return build_model(data)


def _decide(model: CiemModel, principal: str, action: str,
            resource: str, context: Dict[str, Any]) -> Decision:
    provider = _provider_hint(model, principal, action)
    if provider == "azure":
        decision = _azure_decide(model, principal, action, resource,
                                 context)
    elif provider == "gcp":
        decision = _gcp_decide(model, principal, action, resource,
                               context)
    else:
        decision = _aws_decide(model, principal, action, resource,
                               context)
    catalog, _canonical = _CATALOGS[provider]
    if action.strip().lower() not in catalog and \
            not action.strip().lower().startswith("roles/"):
        decision.notes.append(
            f"{action} is outside the bounded known-action catalog; "
            "the answer is pattern math only, not catalog expansion")
    return decision


# --------------------------------------------------------------------------
# Findings + graphs
# --------------------------------------------------------------------------

def _finding(sev: Severity, provider: str, check: str, title: str,
             description: str, *, evidence: str = "",
             confidence: str = "LIKELY", tier: str = "simulated",
             source: str = "", principal: str = "", resource: str = "",
             dedupe: str = "") -> Finding:
    check_id = f"cloud_ciem.{check}"
    metadata: Dict[str, Any] = {
        "tier": tier, "mode_lane": CATEGORY, "check_id": check_id,
        "kind": check_id, "provider": provider, "source": source,
        "principal": principal, "resource": resource,
        "dedupe_key": dedupe or f"{check_id}:{principal}:{resource}",
    }
    remediation = _REMEDIATION["public"] if "public" in check or \
        "external" in check else _REMEDIATION.get(provider,
                                                  _REMEDIATION["aws"])
    return Finding(severity=sev, category=CATEGORY, title=title,
                   description=description,
                   evidence=redact_text(evidence), file_path=source,
                   confidence=confidence, metadata=metadata, tier=tier,
                   remediation=remediation)


def _unconditional(decision: Decision) -> bool:
    return decision.allowed and not decision.conditional


_ADMIN_PROBES = ("iam:AttachRolePolicy", "s3:GetObject",
                 "ec2:RunInstances")


def _aws_effective_admin(model: CiemModel,
                         principal: AwsPrincipal) -> bool:
    return all(_unconditional(_decide(model, principal.label, action,
                                      "*", {}))
               for action in _ADMIN_PROBES)


def _sensitive_patterns(statements: Sequence[Statement]
                        ) -> List[Statement]:
    out = []
    for stmt in statements:
        if stmt.effect != "allow":
            continue
        expanded = {a.lower() for a in _expand_patterns(stmt.actions)}
        if expanded & _AWS_SENSITIVE_ACTIONS or stmt.not_actions:
            out.append(stmt)
    return out


def _aws_findings(model: CiemModel, source: str,
                  findings: List[Finding]) -> Set[str]:
    """Returns node ids of principals that are already effective admin."""
    admin_sources: Set[str] = set()
    group_members: Set[str] = set()
    for principal in model.aws_principals:
        group_members.update(g.lower() for g in principal.groups)

    for principal in model.aws_principals:
        if principal.kind == "group" and \
                principal.name.lower() in group_members:
            continue  # members carry the finding via inheritance
        label = principal.label
        is_admin = _aws_effective_admin(model, principal)
        if is_admin:
            admin_sources.add(principal.node_id)
            findings.append(_finding(
                Severity.CRITICAL, "aws", "aws_effective_admin",
                f"AWS {principal.kind} is effective admin: "
                f"{principal.name}",
                "Policy math (identity + resource policies, SCP, "
                "boundary and session ceilings, explicit-deny-wins) "
                f"allows {', '.join(_ADMIN_PROBES)} on '*' "
                "unconditionally for this principal. Simulated from "
                "provided exports, not executed.",
                evidence=f"principal={label} probes={list(_ADMIN_PROBES)}",
                source=source, principal=label,
                dedupe=f"admin:{principal.node_id}"))
        sensitive = _sensitive_patterns(principal.statements)
        weak = [s for s in sensitive
                if s.condition_strength == "weak"]
        if weak:
            keys = sorted({k for s in weak for _op, k, _v in
                           _condition_entries(s.condition)})
            findings.append(_finding(
                Severity.HIGH, "aws", "aws_ineffective_condition",
                f"AWS condition narrows nothing: {principal.name}",
                f"Sensitive grant(s) in {sorted({s.policy for s in weak})} "
                f"carry condition key(s) {keys} with world-open values, "
                "so the grant is effectively unconditional.",
                evidence=f"principal={label} weak_condition_keys={keys}",
                tier="observed", source=source, principal=label,
                dedupe=f"weak-cond:{principal.node_id}"))
        strong = [s for s in sensitive
                  if s.condition_strength == "strong"]
        if strong and not is_admin:
            keys = sorted({k for s in strong for _op, k, _v in
                           _condition_entries(s.condition)})
            findings.append(_finding(
                Severity.INFO, "aws", "aws_strong_condition_grant",
                f"AWS sensitive grant gated by strong condition: "
                f"{principal.name}",
                f"Sensitive grant(s) are conditional on {keys}; they "
                "are not unconditional access and are noted, not "
                "counted as effective admin. Verify the condition "
                "values are the intended org/source/MFA gate.",
                evidence=f"principal={label} condition_keys={keys}",
                tier="observed", source=source, principal=label,
                dedupe=f"strong-cond:{principal.node_id}"))
        if principal.boundary_state == "ineffective":
            findings.append(_finding(
                Severity.HIGH, "aws", "aws_boundary_ineffective",
                f"AWS permission boundary restricts nothing: "
                f"{principal.name}",
                "The permission boundary is itself an admin/wildcard "
                "policy, so it caps nothing.",
                evidence=f"principal={label} boundary=admin/wildcard",
                tier="observed", source=source, principal=label,
                dedupe=f"boundary:{principal.node_id}"))
        if not is_admin:
            wildcard_stmts = [
                s for s in principal.statements
                if s.effect == "allow" and s.condition_strength != "strong"
                and any("*" in a for a in s.actions)
                and any(_is_broad_resource(r) for r in s.resources)]
            patterns = sorted({a for s in wildcard_stmts
                               for a in s.actions if "*" in a})
            expanded = sorted(
                {a for a in _expand_patterns(patterns)
                 if a.lower() in _AWS_SENSITIVE_ACTIONS})
            if patterns and expanded:
                # Only claim it if the math actually lets a sample
                # sensitive action through (deny/ceiling may cap it).
                sample = expanded[0]
                if _unconditional(_decide(model, label, sample, "*", {})):
                    findings.append(_finding(
                        Severity.HIGH, "aws",
                        "aws_wildcard_action_expansion",
                        f"AWS wildcard actions expand to sensitive "
                        f"permissions: {principal.name}",
                        f"Pattern(s) {patterns} on a broad resource "
                        f"expand against the bounded known-action "
                        f"catalog to {len(expanded)} sensitive "
                        f"action(s), e.g. {expanded[:6]}.",
                        evidence=f"principal={label} patterns={patterns} "
                                 f"expanded_sample={expanded[:6]}",
                        source=source, principal=label,
                        dedupe=f"wildcard:{principal.node_id}"))
            not_action_stmts = [
                s for s in principal.statements
                if s.effect == "allow" and s.not_actions
                and s.condition_strength != "strong"
                and any(_is_broad_resource(r) for r in s.resources)]
            if not_action_stmts and _unconditional(_decide(
                    model, label, "s3:GetObject", "*", {})):
                excluded = sorted({a for s in not_action_stmts
                                   for a in s.not_actions})
                findings.append(_finding(
                    Severity.HIGH, "aws", "aws_not_action_broad",
                    f"AWS Allow with NotAction is near-admin: "
                    f"{principal.name}",
                    f"Allow NotAction={excluded} on a broad resource "
                    "grants every other catalog action (and future "
                    "actions) -- a denylist where an allowlist belongs.",
                    evidence=f"principal={label} NotAction={excluded}",
                    source=source, principal=label,
                    dedupe=f"notaction:{principal.node_id}"))

    # Trust policies.
    for principal in model.aws_principals:
        if principal.kind != "role":
            continue
        for stmt in principal.trust_statements:
            if stmt.effect != "allow" or \
                    not stmt.action_matches("sts:AssumeRole"):
                continue
            strength = stmt.condition_strength
            if "*" in stmt.principals:
                if strength == "strong":
                    findings.append(_finding(
                        Severity.INFO, "aws", "aws_strong_condition_grant",
                        f"AWS wildcard trust gated by strong condition: "
                        f"{principal.name}",
                        "Role trust names Principal '*' but a strong "
                        "condition gates assumption; noted, not counted "
                        "as public assumption.",
                        evidence=f"role={principal.label} Principal=*",
                        tier="observed", source=source,
                        principal=principal.label,
                        dedupe=f"trust-strong:{principal.node_id}"))
                else:
                    findings.append(_finding(
                        Severity.CRITICAL, "aws", "aws_wildcard_trust",
                        f"AWS role trust allows wildcard principal: "
                        f"{principal.name}",
                        "Anyone who can call sts:AssumeRole can assume "
                        "this role; no strong condition narrows it.",
                        evidence=f"role={principal.label} Principal=*",
                        source=source, principal=principal.label,
                        dedupe=f"trust-wild:{principal.node_id}"))
                continue
            external = sorted({
                _account_of_arn(p) or (p if re.fullmatch(r"\d{12}", p)
                                       else "")
                for p in stmt.principals} - {"", model.aws_account})
            if external and strength != "strong":
                findings.append(_finding(
                    Severity.HIGH, "aws", "aws_cross_account_trust",
                    f"AWS role trust allows external account: "
                    f"{principal.name}",
                    f"External account(s) {external} can assume this "
                    "role without a strong condition (sts:ExternalId, "
                    "aws:PrincipalOrgID, source ARN/account) -- "
                    "confused-deputy exposure.",
                    evidence=f"role={principal.label} "
                             f"external_accounts={external}",
                    source=source, principal=principal.label,
                    dedupe=f"trust-ext:{principal.node_id}:{external}"))

    # SCP guardrail absence (only when SCP data was provided).
    if model.scp_present:
        covered: Set[str] = set()
        for stmt in model.scp_statements:
            if stmt.effect != "deny":
                continue
            entries = _condition_entries(stmt.condition)
            if entries and not all(
                    k == "aws:principalisawsservice"
                    for _op, k, _v in entries):
                continue
            for target in _SCP_GUARDRAILS:
                if stmt.action_matches(target):
                    covered.add(target)
        missing = [a for a in _SCP_GUARDRAILS if a not in covered]
        if missing:
            findings.append(_finding(
                Severity.MEDIUM, "aws", "aws_scp_guardrail_gap",
                "AWS SCP set lacks core guardrail denies",
                "In the provided SCPs no unconditional Deny covers: "
                + ", ".join(missing) + ". Another SCP not provided "
                "may cover them; absence is POSSIBLE, not proof.",
                evidence="missing guardrails: " + ", ".join(missing),
                confidence="POSSIBLE", tier="observed", source=source,
                resource="organization", dedupe="scp-gap"))

    _aws_exposure_findings(model, source, findings)
    return admin_sources


def _aws_exposure_findings(model: CiemModel, source: str,
                           findings: List[Finding]) -> None:
    for bucket in model.aws_buckets:
        obj = bucket.arn + "/object"
        get_decision = _decide(model, "anonymous", "s3:GetObject", obj,
                               {})
        put_decision = _decide(model, "anonymous", "s3:PutObject", obj,
                               {})
        public_grant = bool(bucket.acl_grants) or any(
            s.effect == "allow" and s.condition_strength != "strong"
            and ("*" in s.principals or s.not_principals)
            for s in bucket.policy_statements)
        if _unconditional(get_decision) or _unconditional(put_decision):
            write = _unconditional(put_decision)
            findings.append(_finding(
                Severity.CRITICAL if write else Severity.HIGH, "aws",
                "aws_public_exposure",
                f"AWS bucket is effectively public"
                f"{' (writable)' if write else ''}: {bucket.name}",
                "Policy/ACL math with Public Access Block and "
                "explicit-deny interplay lets an anonymous caller "
                f"{'write' if write else 'read'} objects. Simulated "
                "from provided exports, not probed.",
                evidence=f"bucket={bucket.name} anonymous_get="
                         f"{get_decision.effect} anonymous_put="
                         f"{put_decision.effect}",
                source=source, resource=bucket.arn,
                dedupe=f"public:{bucket.name}"))
            model.public_exposures.append({
                "provider": "aws", "resource": bucket.arn,
                "access": "write" if write else "read",
                "via": "bucket policy/ACL"})
        elif public_grant:
            findings.append(_finding(
                Severity.LOW, "aws", "aws_public_exposure_latent",
                f"AWS bucket public grant is latent (blocked): "
                f"{bucket.name}",
                "A public bucket-policy/ACL grant exists but Public "
                "Access Block / explicit deny currently neutralises "
                "it. One PAB change makes it live; delete the grant.",
                evidence=f"bucket={bucket.name} anonymous_get="
                         f"{get_decision.effect}",
                tier="observed", source=source, resource=bucket.arn,
                dedupe=f"public-latent:{bucket.name}"))
            model.latent_exposures.append({
                "provider": "aws", "resource": bucket.arn,
                "via": "bucket policy/ACL blocked by PAB/deny"})
        # External-account grants.
        external_accounts: Set[str] = set()
        for stmt in bucket.policy_statements:
            if stmt.effect != "allow" or \
                    stmt.condition_strength == "strong":
                continue
            for pat in stmt.principals:
                acct = _account_of_arn(pat)
                if acct and model.aws_account and \
                        acct != model.aws_account:
                    external_accounts.add(acct)
        if external_accounts:
            restrict = bucket.pab_flag("RestrictPublicBuckets",
                                       model.account_pab) is True
            if restrict:
                findings.append(_finding(
                    Severity.LOW, "aws", "aws_public_exposure_latent",
                    f"AWS bucket external grant is latent (blocked): "
                    f"{bucket.name}",
                    f"External account(s) {sorted(external_accounts)} "
                    "are granted access but RestrictPublicBuckets "
                    "currently neutralises cross-account access.",
                    evidence=f"bucket={bucket.name} external="
                             f"{sorted(external_accounts)}",
                    tier="observed", source=source,
                    resource=bucket.arn,
                    dedupe=f"external-latent:{bucket.name}"))
                model.latent_exposures.append({
                    "provider": "aws", "resource": bucket.arn,
                    "via": "external grant blocked by PAB"})
            else:
                findings.append(_finding(
                    Severity.HIGH, "aws", "aws_external_exposure",
                    f"AWS bucket grants external account: {bucket.name}",
                    f"External account(s) {sorted(external_accounts)} "
                    "are granted bucket access without a strong "
                    "org/source condition and Public Access Block does "
                    "not restrict it.",
                    evidence=f"bucket={bucket.name} external="
                             f"{sorted(external_accounts)}",
                    source=source, resource=bucket.arn,
                    dedupe=f"external:{bucket.name}"))
                model.public_exposures.append({
                    "provider": "aws", "resource": bucket.arn,
                    "access": "external",
                    "via": f"accounts {sorted(external_accounts)}"})


def _azure_findings(model: CiemModel, source: str,
                    findings: List[Finding]) -> Set[str]:
    privileged_sources: Set[str] = set()
    for assignment in model.azure_assignments:
        if assignment.eligible:
            continue
        role_low = assignment.role.lower()
        if role_low not in ("owner", "user access administrator",
                            "contributor") or \
                not _is_broad_azure_scope(assignment.scope):
            continue
        probe = ("Microsoft.Compute/virtualMachines/runCommand/action"
                 if role_low == "contributor" else
                 "Microsoft.Authorization/roleAssignments/write")
        decision = _decide(model, assignment.principal, probe,
                           assignment.scope, {})
        if not _unconditional(decision):
            continue
        guest = assignment.principal_type.lower() == "guest"
        sev = Severity.CRITICAL if guest or role_low == "owner" else \
            Severity.HIGH if role_low == "user access administrator" \
            else Severity.MEDIUM
        privileged_sources.add(f"azure:principal/{assignment.principal}")
        findings.append(_finding(
            sev, "azure", "azure_privileged_assignment",
            f"Azure {assignment.role} at broad scope: "
            f"{assignment.principal}",
            f"{'Guest principal' if guest else 'Principal'} holds "
            f"'{assignment.role}' at '{assignment.scope}' as a standing "
            "assignment and no deny assignment blocks it; effective "
            "privilege simulated from provided RBAC data.",
            evidence=f"principal={assignment.principal} "
                     f"role={assignment.role} scope={assignment.scope}",
            source=source, principal=assignment.principal,
            resource=assignment.scope,
            dedupe=f"azure-priv:{assignment.principal}:"
                   f"{assignment.role}:{assignment.scope}"))

    for role_low, perms in sorted(model.azure_role_defs.items()):
        name = perms.get("name", (role_low,))[0]
        scopes = perms.get("scopes", ())
        broad = any(_is_broad_azure_scope(s) for s in scopes)
        actions = perms.get("actions", ()) + perms.get("data_actions", ())
        not_actions = perms.get("not_actions", ()) + \
            perms.get("not_data_actions", ())
        if "*" in actions and "*" not in not_actions:
            findings.append(_finding(
                Severity.CRITICAL if broad else Severity.HIGH, "azure",
                "azure_custom_role_wildcard",
                f"Azure custom role grants wildcard actions: {name}",
                f"Custom role '{name}' grants '*' over scope(s) "
                f"{list(scopes)}"
                + (f"; notActions {list(not_actions)} carve out only a "
                   "fraction of that surface." if not_actions else "."),
                evidence=f"role={name} actions={list(actions)[:6]} "
                         f"notActions={list(not_actions)[:6]}",
                tier="observed", source=source, resource=name,
                dedupe=f"azure-custom-wild:{role_low}"))
            continue
        dangerous = sorted({
            target for pattern in actions
            for target in _AZURE_DANGEROUS_ACTIONS
            if _pattern_match(pattern, target)
            and not _any_pattern(not_actions, target)})
        if dangerous:
            findings.append(_finding(
                Severity.HIGH, "azure", "azure_custom_role_dangerous",
                f"Azure custom role includes dangerous permissions: "
                f"{name}",
                f"Role '{name}' effectively includes "
                f"{dangerous} (actions minus notActions), enabling "
                "role-assignment writes, VM runCommand, identity "
                "assignment or secret reads for assignees.",
                evidence=f"role={name} dangerous={dangerous}",
                tier="observed", source=source, resource=name,
                dedupe=f"azure-custom-danger:{role_low}"))

    for acct in model.azure_storage:
        props = acct.get("properties") if isinstance(
            acct.get("properties"), dict) else acct
        name = str(_first(acct, "name") or _first(props, "name") or
                   "storage")
        allow_public = _bool(_first(
            props, "allowBlobPublicAccess",
            "allow_nested_items_to_be_public"))
        for container in _as_list(acct.get("containers"), 512):
            if not isinstance(container, dict):
                continue
            access = str(container.get("publicAccess") or
                         "None").strip().lower()
            if access not in ("blob", "container"):
                continue
            cname = str(container.get("name") or "container")
            if allow_public is False:
                findings.append(_finding(
                    Severity.LOW, "azure", "azure_public_exposure_latent",
                    f"Azure public container is latent (blocked): "
                    f"{name}/{cname}",
                    "Container publicAccess is set but the storage "
                    "account blocks public blob access; one account "
                    "change makes it live.",
                    evidence=f"storage={name} container={cname} "
                             f"publicAccess={access}",
                    tier="observed", source=source,
                    resource=f"{name}/{cname}",
                    dedupe=f"azure-latent:{name}/{cname}"))
                model.latent_exposures.append({
                    "provider": "azure", "resource": f"{name}/{cname}",
                    "via": "container publicAccess blocked by account"})
            else:
                findings.append(_finding(
                    Severity.CRITICAL if access == "container"
                    else Severity.HIGH, "azure", "azure_public_exposure",
                    f"Azure blob container is effectively public: "
                    f"{name}/{cname}",
                    f"Container publicAccess={access} and the account "
                    "does not block public blob access, so anonymous "
                    "callers can read blobs. Simulated from provided "
                    "data, not probed.",
                    evidence=f"storage={name} container={cname} "
                             f"publicAccess={access}",
                    source=source, resource=f"{name}/{cname}",
                    dedupe=f"azure-public:{name}/{cname}"))
                model.public_exposures.append({
                    "provider": "azure", "resource": f"{name}/{cname}",
                    "access": "read", "via": "container publicAccess"})
    return privileged_sources


def _gcp_findings(model: CiemModel, source: str,
                  findings: List[Finding]) -> Set[str]:
    powerful_sources: Set[str] = set()
    for binding in model.gcp_bindings:
        role_low = binding.role.lower()
        strength = _gcp_condition_strength(binding.condition)
        public_members = [m for m in binding.members
                          if m.strip().lower() in _GCP_PUBLIC_MEMBERS]
        private_members = [m for m in binding.members
                           if m.strip().lower()
                           not in _GCP_PUBLIC_MEMBERS]
        if strength == "weak" and (
                role_low in _GCP_PRIMITIVE_ROLES
                or role_low in _GCP_POWERFUL_ROLES
                or role_low in _GCP_IMPERSONATION_ROLES
                or public_members):
            findings.append(_finding(
                Severity.MEDIUM, "gcp", "gcp_ineffective_condition",
                f"GCP IAM condition narrows nothing ({binding.role}): "
                f"{binding.resource}",
                "The binding condition is always true, expired, or "
                "scoped to every project resource, so it does not "
                "mitigate the grant.",
                evidence=f"role={binding.role} "
                         f"resource={binding.resource}",
                tier="observed", source=source,
                resource=binding.resource,
                dedupe=f"gcp-weak:{binding.role}:{binding.resource}"))
        if public_members:
            blocked = _gcp_public_blocked(model, binding)
            if blocked and binding.resource_kind == "bucket":
                findings.append(_finding(
                    Severity.LOW, "gcp", "gcp_public_binding_latent",
                    f"GCP public binding is latent (blocked): "
                    f"{binding.resource}",
                    f"{public_members} hold {binding.role} but "
                    f"{blocked} currently neutralises public access. "
                    "Remove the binding; do not rely on the block.",
                    evidence=f"role={binding.role} "
                             f"members={public_members} blocked={blocked}",
                    tier="observed", source=source,
                    resource=binding.resource,
                    dedupe=f"gcp-public-latent:{binding.role}:"
                           f"{binding.resource}"))
                model.latent_exposures.append({
                    "provider": "gcp", "resource": binding.resource,
                    "via": f"public binding blocked by {blocked}"})
            elif strength != "strong":
                admin_like = role_low in _GCP_PRIMITIVE_ROLES or \
                    role_low.endswith(".admin")
                findings.append(_finding(
                    Severity.CRITICAL if admin_like else Severity.HIGH,
                    "gcp", "gcp_public_binding",
                    f"GCP public IAM binding ({binding.role}): "
                    f"{binding.resource}",
                    f"{public_members} effectively hold {binding.role} "
                    f"on {binding.resource}; no public-access block "
                    "neutralises it. Simulated from provided bindings.",
                    evidence=f"role={binding.role} "
                             f"members={public_members} "
                             f"resource={binding.resource}",
                    source=source, resource=binding.resource,
                    dedupe=f"gcp-public:{binding.role}:"
                           f"{binding.resource}"))
                model.public_exposures.append({
                    "provider": "gcp", "resource": binding.resource,
                    "access": binding.role, "via": "public IAM binding"})
        if role_low in _GCP_PRIMITIVE_ROLES and \
                binding.resource_kind == "project":
            if strength == "strong":
                findings.append(_finding(
                    Severity.INFO, "gcp", "gcp_strong_condition_grant",
                    f"GCP primitive role gated by strong condition "
                    f"({binding.role}): {binding.resource}",
                    "The primitive-role binding is conditional on a "
                    "specific resource/time gate; noted, not counted "
                    "as standing primitive access.",
                    evidence=f"role={binding.role} "
                             f"members={private_members[:4]}",
                    tier="observed", source=source,
                    resource=binding.resource,
                    dedupe=f"gcp-strong:{binding.role}:"
                           f"{binding.resource}"))
                continue
            probe = ("resourcemanager.projects.setIamPolicy"
                     if role_low == "roles/owner"
                     else "iam.serviceAccounts.actAs")
            for member in private_members:
                decision = _decide(model, member, probe,
                                   f"projects/{model.gcp_project}", {})
                if not _unconditional(decision):
                    continue
                powerful_sources.add(_gcp_node_id(member))
                findings.append(_finding(
                    Severity.CRITICAL if role_low == "roles/owner"
                    else Severity.HIGH, "gcp",
                    "gcp_primitive_role_effective",
                    f"GCP primitive role is effective ({binding.role}): "
                    f"{member}",
                    f"'{member}' holds {binding.role} on "
                    f"{binding.resource} with no strong condition and "
                    "no deny policy blocking the probe permission "
                    f"{probe}. Simulated from provided bindings.",
                    evidence=f"role={binding.role} member={member} "
                             f"resource={binding.resource}",
                    source=source, principal=member,
                    resource=binding.resource,
                    dedupe=f"gcp-primitive:{binding.role}:{member}"))
        if role_low in _GCP_IMPERSONATION_ROLES and \
                strength != "strong":
            probe = ("iam.serviceAccounts.actAs"
                     if role_low == "roles/iam.serviceaccountuser"
                     else "iam.serviceAccounts.getAccessToken")
            for member in private_members:
                if binding.resource_kind == "service_account" and \
                        member.lower().endswith(
                            binding.resource.lower()):
                    continue
                resource = (
                    f"projects/{model.gcp_project}/serviceAccounts/"
                    f"{binding.resource}"
                    if binding.resource_kind == "service_account"
                    else f"projects/{model.gcp_project}")
                decision = _decide(model, member, probe, resource, {})
                if not _unconditional(decision):
                    continue
                findings.append(_finding(
                    Severity.HIGH, "gcp",
                    "gcp_service_account_impersonation",
                    f"GCP service-account impersonation grant "
                    f"({binding.role}): {member}",
                    f"'{member}' can impersonate "
                    f"{binding.resource if binding.resource_kind == 'service_account' else 'service accounts in the project'} "
                    f"via {probe}; whoever holds this inherits the "
                    "service account's permissions.",
                    evidence=f"role={binding.role} member={member} "
                             f"resource={binding.resource}",
                    source=source, principal=member,
                    resource=binding.resource,
                    dedupe=f"gcp-impersonate:{binding.role}:{member}:"
                           f"{binding.resource}"))

    for bucket in model.gcp_buckets:
        name = str(_first(bucket, "name", "bucket") or "")
        if not name:
            continue
        ubla = bucket.get("uniformBucketLevelAccess")
        ubla_on = _bool(ubla.get("enabled")) if isinstance(ubla, dict) \
            else _bool(ubla)
        for entry in _as_list(bucket.get("acl"), 128):
            if not isinstance(entry, dict):
                continue
            entity = str(entry.get("entity") or "").strip()
            if entity.lower() not in _GCP_PUBLIC_MEMBERS:
                continue
            if ubla_on is True:
                findings.append(_finding(
                    Severity.LOW, "gcp", "gcp_public_binding_latent",
                    f"GCP public ACL is latent (UBLA on): {name}",
                    "A legacy public ACL entry exists but uniform "
                    "bucket-level access disables ACLs; remove it.",
                    evidence=f"bucket={name} entity={entity}",
                    tier="observed", source=source, resource=name,
                    dedupe=f"gcp-acl-latent:{name}"))
            else:
                findings.append(_finding(
                    Severity.HIGH, "gcp", "gcp_public_binding",
                    f"GCP bucket legacy ACL is public: {name}",
                    f"ACL grants {entity} "
                    f"{str(entry.get('role') or '').upper()} outside "
                    "IAM policy.",
                    evidence=f"bucket={name} entity={entity}",
                    source=source, resource=name,
                    dedupe=f"gcp-acl-public:{name}"))
                model.public_exposures.append({
                    "provider": "gcp", "resource": name,
                    "access": "read", "via": "legacy ACL"})

    seen_custom: Set[str] = set()
    for role_name, perms in sorted(model.gcp_custom_roles.items()):
        if "/" in role_name:
            continue
        if role_name in seen_custom:
            continue
        seen_custom.add(role_name)
        if "*" in perms:
            findings.append(_finding(
                Severity.CRITICAL, "gcp", "gcp_custom_role_dangerous",
                f"GCP custom role grants wildcard permission: "
                f"{role_name}",
                f"Custom role '{role_name}' includes '*'.",
                evidence=f"role={role_name} includedPermissions=['*']",
                tier="observed", source=source, resource=role_name,
                dedupe=f"gcp-custom:{role_name}"))
            continue
        dangerous = sorted(set(perms) & _GCP_DANGEROUS_PERMISSIONS)
        if dangerous:
            findings.append(_finding(
                Severity.HIGH, "gcp", "gcp_custom_role_dangerous",
                f"GCP custom role includes escalation permissions: "
                f"{role_name}",
                f"Custom role '{role_name}' includes {dangerous}, "
                "enabling service-account impersonation or IAM policy "
                "rewrites for assignees.",
                evidence=f"role={role_name} dangerous={dangerous}",
                tier="observed", source=source, resource=role_name,
                dedupe=f"gcp-custom:{role_name}"))
    return powerful_sources


def _gcp_node_id(member: str) -> str:
    member_low = member.strip().lower()
    if member_low.startswith("serviceaccount:"):
        return f"gcp:service-account/{member.split(':', 1)[1]}"
    return f"gcp:member/{member}"


def _build_graph(model: CiemModel, direct_sources: Set[str]
                 ) -> Tuple[Graph, List[str], List[str]]:
    """Privesc + public-exposure graph.  Returns (graph, targets, sources)."""
    graph = Graph(max_nodes=10000, max_edges=50000)
    targets: List[str] = []
    sources: List[str] = []

    def can(principal: str, action: str, resource: str = "*") -> bool:
        return _unconditional(_decide(model, principal, action,
                                      resource, {}))

    # ---- AWS -------------------------------------------------------------
    if "aws" in model.providers:
        graph.add_node("aws:admin", type="target", label="AWS admin")
        targets.append("aws:admin")
        roles = [p for p in model.aws_principals if p.kind == "role"]
        role_by_name = {p.name.lower(): p for p in roles}
        for principal in model.aws_principals:
            graph.add_node(principal.node_id, type=f"aws_{principal.kind}",
                           label=principal.label)
            if principal.kind in ("user", "role"):
                sources.append(principal.node_id)
            for group_name in principal.groups:
                graph.add_edge(principal.node_id,
                               f"aws:group/{group_name}", "member_of",
                               citation="group membership in export")
            if principal.node_id in direct_sources:
                graph.add_edge(principal.node_id, "aws:admin",
                               "effective_admin",
                               citation="policy-math admin probes")
                continue
            if principal.kind == "group":
                if _aws_effective_admin(model, principal):
                    graph.add_edge(principal.node_id, "aws:admin",
                                   "effective_admin",
                                   citation="policy-math admin probes")
                continue
            label = principal.label
            own_arn = principal.arn or "*"
            # Self-escalation via IAM policy writes.
            policy_write = (
                ("iam:AttachUserPolicy", "iam:PutUserPolicy")
                if principal.kind == "user" else
                ("iam:AttachRolePolicy", "iam:PutRolePolicy"))
            for action in policy_write:
                if can(label, action, own_arn) or can(label, action, "*"):
                    graph.add_edge(principal.node_id, "aws:admin",
                                   "iam_policy_write",
                                   citation=f"{action} on self/broad")
                    break
            if can(label, "iam:CreatePolicyVersion", "*"):
                graph.add_edge(principal.node_id, "aws:admin",
                               "iam_create_policy_version",
                               citation="iam:CreatePolicyVersion on '*'")
            if can(label, "iam:AddUserToGroup", "*"):
                graph.add_edge(principal.node_id, "aws:admin",
                               "iam_add_user_to_group",
                               citation="iam:AddUserToGroup on '*'")
            for action in ("iam:CreateAccessKey",
                           "iam:CreateLoginProfile",
                           "iam:UpdateLoginProfile"):
                if can(label, action, "*"):
                    graph.add_edge(principal.node_id, "aws:admin",
                                   "iam_credential_write",
                                   citation=f"{action} on '*'")
                    break
            if can(label, "iam:UpdateAssumeRolePolicy", "*"):
                graph.add_edge(principal.node_id, "aws:admin",
                               "iam_update_assume_role_policy",
                               citation="iam:UpdateAssumeRolePolicy "
                                        "on '*'")
            else:
                for role in roles:
                    if role.arn and can(label,
                                        "iam:UpdateAssumeRolePolicy",
                                        role.arn):
                        graph.add_edge(principal.node_id, role.node_id,
                                       "iam_update_assume_role_policy",
                                       citation=f"trust rewrite on "
                                                f"{role.name}")
            # Lambda code update -> function's execution role.
            if can(label, "lambda:UpdateFunctionCode", "*"):
                for fn_name, role_name in sorted(
                        model.lambda_roles.items()):
                    role = role_by_name.get(role_name.lower())
                    if role is not None:
                        graph.add_edge(
                            principal.node_id, role.node_id,
                            "lambda_update_function_code",
                            citation=f"lambda:UpdateFunctionCode via "
                                     f"{fn_name}")
            # PassRole + a consumer service that runs code as the role.
            consumers = sorted(
                _AWS_CANONICAL[a] for a in _AWS_PASSROLE_CONSUMERS
                if can(label, _AWS_CANONICAL[a], "*"))
            if consumers:
                passable = [r for r in roles
                            if r.arn and can(label, "iam:PassRole", r.arn)]
                for role in passable[:50]:
                    graph.add_edge(
                        principal.node_id, role.node_id,
                        "passrole+" + consumers[0].lower(),
                        citation=f"iam:PassRole on {role.name} + "
                                 f"{consumers[0]}")
                if not passable and can(label, "iam:PassRole", "*"):
                    graph.add_node("aws:role/*", type="aws_role",
                                   label="any role (unscoped PassRole)")
                    graph.add_edge(
                        principal.node_id, "aws:role/*",
                        "passrole+" + consumers[0].lower(),
                        citation="unscoped iam:PassRole + "
                                 + consumers[0])
                    graph.add_edge("aws:role/*", "aws:admin",
                                   "assumed_privilege",
                                   citation="passing an admin role is "
                                            "possible when unscoped")
            # AssumeRole edges from trust policies.
            can_assume_somewhere = any(
                stmt.effect == "allow"
                and stmt.action_matches("sts:AssumeRole")
                for stmt in principal.statements)
            assume_candidates = [
                role for role in roles
                if can_assume_somewhere or any(
                    {principal.label.lower(), principal.name.lower(),
                     principal.arn.lower()} &
                    {p.lower() for p in stmt.principals}
                    for stmt in role.trust_statements)]
            for role in assume_candidates:
                if role.node_id == principal.node_id:
                    continue
                for stmt in role.trust_statements:
                    if stmt.effect != "allow" or \
                            not stmt.action_matches("sts:AssumeRole") or \
                            stmt.condition_strength == "strong":
                        continue
                    specific = any(
                        _principal_matches(p, principal, label,
                                           principal.account)
                        and not re.fullmatch(
                            r"arn:aws[a-z-]*:iam::\d{12}:root",
                            p.lower()) and p != "*"
                        for p in stmt.principals)
                    delegated = any(
                        p == "*" or re.fullmatch(
                            r"arn:aws[a-z-]*:iam::\d{12}:root",
                            p.lower())
                        for p in stmt.principals)
                    if specific or (delegated and role.arn and
                                    can(label, "sts:AssumeRole",
                                        role.arn)):
                        graph.add_edge(
                            principal.node_id, role.node_id,
                            "sts:assumerole",
                            citation=f"trust policy of {role.name} "
                                     f"({stmt.policy}/{stmt.sid})")
                        break
        # Public / external exposure edges.
        graph.add_node("public:anonymous", type="public",
                       label="anonymous internet")
        sources.append("public:anonymous")
        for exposure in model.public_exposures:
            if exposure["provider"] == "aws":
                node = f"aws:resource/{exposure['resource']}"
                graph.add_node(node, type="aws_resource",
                               label=exposure["resource"])
                graph.add_edge("public:anonymous", node,
                               "public_exposure",
                               citation=exposure["via"])
        for role in roles:
            for stmt in role.trust_statements:
                if stmt.effect == "allow" and "*" in stmt.principals \
                        and stmt.condition_strength != "strong" and \
                        stmt.action_matches("sts:AssumeRole"):
                    graph.add_edge("public:anonymous", role.node_id,
                                   "sts:assumerole",
                                   citation=f"wildcard trust on "
                                            f"{role.name}")

    # ---- Azure -------------------------------------------------------------
    if "azure" in model.providers:
        graph.add_node("azure:owner", type="target",
                       label="Azure Owner-equivalent")
        targets.append("azure:owner")
        principals = sorted({a.principal
                             for a in model.azure_assignments
                             if not a.eligible})
        identity_principals = sorted({
            a.principal for a in model.azure_assignments
            if "managed" in a.principal_type.lower()
            or "service" in a.principal_type.lower()})
        for principal in principals:
            node = f"azure:principal/{principal}"
            graph.add_node(node, type="azure_principal", label=principal)
            sources.append(node)
            scopes = sorted({a.scope for a in model.azure_assignments
                             if a.principal == principal
                             and not a.eligible})
            if node in direct_sources:
                graph.add_edge(node, "azure:owner", "effective_privileged",
                               citation="standing privileged assignment")
                continue
            for scope in scopes:
                if can(principal,
                       "Microsoft.Authorization/roleAssignments/write",
                       scope):
                    graph.add_edge(
                        node, "azure:owner", "role_assignment_write",
                        citation=f"roleAssignments/write at {scope} "
                                 "can grant self Owner")
                    break
            for scope in scopes:
                if can(principal,
                       "Microsoft.ManagedIdentity/userAssignedIdentities"
                       "/assign/action", scope):
                    for identity in identity_principals[:20]:
                        if identity != principal:
                            graph.add_edge(
                                node, f"azure:principal/{identity}",
                                "managed_identity_assign",
                                citation=f"identity assign at {scope}")
                    break
        for exposure in model.public_exposures:
            if exposure["provider"] == "azure":
                node = f"azure:resource/{exposure['resource']}"
                graph.add_node(node, type="azure_resource",
                               label=exposure["resource"])
                if "public:anonymous" not in graph.nodes:
                    graph.add_node("public:anonymous", type="public",
                                   label="anonymous internet")
                    sources.append("public:anonymous")
                graph.add_edge("public:anonymous", node,
                               "public_exposure",
                               citation=exposure["via"])

    # ---- GCP -------------------------------------------------------------
    if "gcp" in model.providers:
        graph.add_node("gcp:project-admin", type="target",
                       label="GCP project admin")
        targets.append("gcp:project-admin")
        members: Set[str] = set()
        for binding in model.gcp_bindings:
            for member in binding.members:
                if member.strip().lower() not in _GCP_PUBLIC_MEMBERS:
                    members.add(member)
        for email in model.gcp_service_accounts:
            members.add(f"serviceAccount:{email}")
        project_resource = f"projects/{model.gcp_project}"
        impersonation_checks = [0]
        for member in sorted(members)[:1000]:
            node = _gcp_node_id(member)
            graph.add_node(node, type="gcp_principal", label=member)
            sources.append(node)
            if node in direct_sources:
                graph.add_edge(node, "gcp:project-admin",
                               "effective_privileged",
                               citation="primitive/powerful binding")
                continue
            if can(member, "resourcemanager.projects.setIamPolicy",
                   project_resource):
                graph.add_edge(node, "gcp:project-admin",
                               "set_iam_policy",
                               citation="setIamPolicy can grant self "
                                        "roles/owner")
            for email in model.gcp_service_accounts[:200]:
                if impersonation_checks[0] >= 5000:
                    break
                impersonation_checks[0] += 1
                sa_node = f"gcp:service-account/{email}"
                if sa_node == node:
                    continue
                resource = (f"projects/{model.gcp_project}"
                            f"/serviceAccounts/{email}")
                if can(member, "iam.serviceAccounts.getAccessToken",
                       resource):
                    graph.add_edge(node, sa_node,
                                   "service_account_token_creator",
                                   citation=f"getAccessToken on {email}")
                elif can(member, "iam.serviceAccounts.actAs", resource):
                    graph.add_edge(node, sa_node,
                                   "service_account_act_as",
                                   citation=f"actAs on {email}")
        for exposure in model.public_exposures:
            if exposure["provider"] == "gcp":
                node = f"gcp:resource/{exposure['resource']}"
                graph.add_node(node, type="gcp_resource",
                               label=exposure["resource"])
                if "public:anonymous" not in graph.nodes:
                    graph.add_node("public:anonymous", type="public",
                                   label="anonymous internet")
                    sources.append("public:anonymous")
                graph.add_edge("public:anonymous", node,
                               "public_exposure",
                               citation=exposure["via"])

    # Dedupe sources/targets deterministically.
    sources = sorted(set(sources))
    targets = sorted(set(t for t in targets if t in graph.nodes))
    return graph, targets, sources


def _path_findings(model: CiemModel, source: str,
                   findings: List[Finding],
                   direct_sources: Set[str]) -> None:
    graph = model.graph
    if graph is None:
        return
    targets = [t for t in ("aws:admin", "azure:owner",
                           "gcp:project-admin") if t in graph.nodes]
    sources = [n for n in sorted(graph.nodes)
               if n not in targets and n not in direct_sources
               and not n.startswith(("aws:resource/", "azure:resource/",
                                     "gcp:resource/", "aws:group/",
                                     "aws:role/*"))]
    paths = graph.paths_to_targets(targets, sources=sources,
                                   max_depth=6,
                                   max_paths=MAX_GRAPH_PATHS)
    model.privesc_paths = [p.to_dict() for p in paths]
    model.choke_points = graph.choke_points(
        targets, sources=sources) if targets else []
    for path in paths:
        edge_kinds = [e.kind for e in path.edges]
        src = path.source
        if src.startswith("azure:"):
            provider, check = "azure", "azure_privesc_path"
        elif src.startswith("gcp:"):
            provider, check = "gcp", "gcp_privesc_path"
        elif any(k.startswith("passrole") for k in edge_kinds):
            provider, check = "aws", "aws_passrole_escalation"
        else:
            provider, check = "aws", "aws_privesc_path"
        citations = "; ".join(
            f"{e.kind} ({e.citation})" for e in path.edges if e.citation)
        findings.append(_finding(
            Severity.CRITICAL if src == "public:anonymous"
            else Severity.HIGH, provider, check,
            f"Privilege-escalation path to {path.target}: {src}",
            f"Shortest simulated path ({path.length} hop(s)): "
            f"{path.to_text()}. Edges: {citations}. Each hop is "
            "policy math over provided exports, not an executed "
            "escalation.",
            evidence=path.to_text(), source=source, principal=src,
            resource=path.target,
            dedupe=f"path:{src}:{path.target}"))


# --------------------------------------------------------------------------
# Analysis orchestration
# --------------------------------------------------------------------------

@dataclass
class CloudCiemAnalysis:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    _model: Optional[CiemModel] = field(default=None, repr=False)

    def can_principal(self, principal: str, action: str,
                      resource: str = "*",
                      context: Optional[Dict[str, Any]] = None
                      ) -> Decision:
        """Simulated-tier decision reusing the parsed model."""
        model = self._model or build_model({})
        return _decide(model, principal, action, resource,
                       context or {})

    def effective_actions(self, principal: str, resource: str = "*",
                          include_conditional: bool = False
                          ) -> List[str]:
        """Catalog actions effectively allowed for *principal*.

        Bounded to the known-action catalog of the principal's
        provider; conditional grants are excluded unless requested.
        """
        model = self._model or build_model({})
        provider = _provider_hint(model, principal,
                                  "s3:GetObject")
        _catalog, canonical = _CATALOGS[provider]
        out = []
        for action in sorted(canonical.values()):
            decision = _decide(model, principal, action, resource, {})
            if decision.allowed and (include_conditional
                                     or not decision.conditional):
                out.append(action)
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": str(getattr(f.confidence, "value",
                                           f.confidence)),
                 "tier": f.tier, "metadata": f.metadata,
                 "remediation": f.remediation}
                for f in self.findings],
        }

    def to_scan_result(self, scanner_name: str = "cloud_ciem"
                       ) -> ScanResult:
        return ScanResult(
            scanner_name=scanner_name,
            description="Cloud CIEM effective-permission and "
                        "privilege-escalation graph analysis of "
                        "provided AWS/Azure/GCP identity exports "
                        "(offline; simulated/observed tiers)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors)})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _finalize(model: CiemModel, findings: List[Finding],
              sources: List[str], files: int) -> CloudCiemAnalysis:
    seen: Set[str] = set()
    unique: List[Finding] = []
    for finding in findings:
        key = str(finding.metadata.get("dedupe_key") or
                  finding.title)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("check_id")),
                               f.title))
    unique = unique[:MAX_FINDINGS]
    graph_summary = model.graph.summary() if model.graph else {
        "nodes": 0, "edges": 0, "truncated": False}
    summary: Dict[str, Any] = {
        "files": files,
        "sources": list(sources),
        "providers": sorted(model.providers),
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_check_id": dict(Counter(
            str(f.metadata.get("check_id")) for f in unique)),
        "by_provider": dict(Counter(
            str(f.metadata.get("provider")) for f in unique)),
        "by_tier": dict(Counter(f.tier for f in unique)),
        "principals": {
            "aws": len(model.aws_principals),
            "azure_assignments": len(model.azure_assignments),
            "gcp_bindings": len(model.gcp_bindings),
        },
        "statements": model.statement_count,
        "catalog_sizes": {name: len(catalog) for name, (catalog, _c)
                          in sorted(_CATALOGS.items())},
        "graph": graph_summary,
        "privesc_paths": model.privesc_paths,
        "public_exposures": model.public_exposures,
        "latent_exposures": model.latent_exposures,
        "choke_points": model.choke_points,
        "checks_catalog": list(CHECK_IDS),
        "checks_total": len(CHECK_IDS),
    }
    return CloudCiemAnalysis(findings=unique, summary=summary,
                             errors=list(model.errors), sources=sources,
                             _model=model)


def _analyze_model(model: CiemModel, source: str,
                   sources: List[str], files: int) -> CloudCiemAnalysis:
    findings: List[Finding] = []
    direct: Set[str] = set()
    if "aws" in model.providers:
        direct |= _aws_findings(model, source, findings)
    if "azure" in model.providers:
        direct |= _azure_findings(model, source, findings)
    if "gcp" in model.providers:
        direct |= _gcp_findings(model, source, findings)
    model.direct_admin_sources = direct
    graph, _targets, _sources = _build_graph(model, direct)
    model.graph = graph
    _path_findings(model, source, findings, direct)
    return _finalize(model, findings, sources, files)


def analyze_cloud_ciem(data: Any, source: str = "") -> CloudCiemAnalysis:
    """Analyse one provided cloud identity export.

    Accepted: ``{"aws": ..., "azure": ..., "gcp": ...}`` snapshot dict
    (the ``app.cloud`` shape), a bare provider section, a standalone
    IAM policy document, a GCP ``{"bindings": [...]}`` document, a
    JSON string of any of those, or a list of such documents (merged
    into one estate so cross-document paths resolve).
    """
    src = source or "provided"
    model = build_model(data, source=src)
    return _analyze_model(model, src, [src],
                          files=1 if model.providers else 0)


_PRUNE_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__",
               ".tox", "vendor", "target", "dist", "build"}
_RECOGNISED_EXTS = (".json", ".yaml", ".yml")


def analyze_cloud_ciem_paths(paths: Sequence[str]) -> CloudCiemAnalysis:
    """Analyse provided files/directories (bounded walk).

    Directories are walked for JSON/YAML identity exports; an
    explicitly named file is always attempted.  Documents are merged
    into one estate.  Unreadable/missing/oversized paths are recorded
    in ``errors``.
    """
    files: List[str] = []
    errors: List[str] = []
    dirs_seen = 0
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs_seen += 1
                if dirs_seen > MAX_WALK_DIRS:
                    dirs[:] = []
                    break
                dirs[:] = sorted(
                    d for d in dirs if d not in _PRUNE_DIRS
                    and not d.startswith(".")
                    and not os.path.islink(os.path.join(root, d)))
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    full = os.path.join(root, name)
                    if name.lower().endswith(_RECOGNISED_EXTS) and \
                            not os.path.islink(full):
                        files.append(full)
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append(path)
        else:
            errors.append(f"{path}: not found")

    docs: List[Any] = []
    sources: List[str] = []
    for path in files[:MAX_FILES]:
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                errors.append(f"{path}: skipped, exceeds size cap")
                continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append(f"{path}: {exc.strerror or exc}")
            continue
        try:
            if path.lower().endswith((".yaml", ".yml")):
                doc = load_yaml(text)
            else:
                doc = json.loads(text)
        except (ValueError, RecursionError, YamlParseError) as exc:
            errors.append(redact_text(f"{path}: parse: {exc}", 300))
            continue
        docs.append(doc)
        sources.append(path)
    model = build_model(docs, source=";".join(sources))
    model.errors = errors + model.errors
    return _analyze_model(model, sources[0] if sources else "provided",
                          sources, files=len(sources))


class CloudCiemScanner:
    """Scanner wrapper (same shape as the cicd_pipeline lane).

    Reads ``settings.cloud_ciem_paths`` (provided identity export
    files/dirs); ``settings.cloud_ciem_data`` may carry an in-memory
    snapshot instead.  No paths/data -> disabled empty result.
    """

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "cloud_ciem"

    @property
    def description(self) -> str:
        return ("Cloud CIEM effective-permission and privesc-graph "
                "analysis of provided AWS/Azure/GCP identity exports "
                "(offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "cloud_ciem_paths", [])
                     or [])
        data = getattr(self._settings, "cloud_ciem_data", None)
        if paths:
            analysis = analyze_cloud_ciem_paths(paths)
        elif data is not None:
            analysis = analyze_cloud_ciem(data, source="settings")
        else:
            result = ScanResult(scanner_name="cloud_ciem",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
