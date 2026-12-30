"""Wave 2 cloud_ciem lane tests: planted, clean, traps, evaluator API.

Local fixtures only.  Synthetic secret values are assembled by
concatenation and must never appear in evidence / serialised output.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from app.models import Severity

ACCT = "111122223333"
EXT_ACCT = "999988887777"
SECRET = "ciem" + "-synthetic-secret-" + "value-1234567890"


def check_ids(result):
    return {f.metadata.get("check_id") for f in result.findings}


def non_info(result):
    return [f for f in result.findings if f.severity != Severity.INFO]


def findings_for(result, check_id):
    return [f for f in result.findings
            if f.metadata.get("check_id") == check_id]


def stmt(effect, action, resource="*", **kw):
    out = {"Effect": effect, "Action": action, "Resource": resource}
    out.update(kw)
    return out


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def aws(users=None, roles=None, groups=None, buckets=None, scps=None,
        **extra):
    section = {"account_id": ACCT,
               "iam": {"users": users or [], "roles": roles or [],
                       "groups": groups or []},
               "s3_buckets": buckets or []}
    if scps is not None:
        section["service_control_policies"] = scps
    section.update(extra)
    return {"aws": section}


def user(name, *statements, **kw):
    out = {"user_name": name,
           "arn": f"arn:aws:iam::{ACCT}:user/{name}",
           "inline_policies": [{"name": f"{name}-inline",
                                "document": doc(*statements)}]}
    out.update(kw)
    return out


def role(name, statements=(), trust=None, **kw):
    out = {"name": name, "arn": f"arn:aws:iam::{ACCT}:role/{name}",
           "inline_policies": [{"name": f"{name}-inline",
                                "document": doc(*statements)}]}
    if trust is not None:
        out["trust_policy"] = trust
    out.update(kw)
    return out


def trust(principal, **kw):
    return doc(stmt("Allow", "sts:AssumeRole", "*",
                    Principal=principal, **kw))


PAB_ALL = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
           "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
PAB_OFF = {k: False for k in PAB_ALL}

ADMIN_ROLE = role("admin-role", [stmt("Allow", "*", "*")],
                  trust=trust({"AWS": f"arn:aws:iam::{ACCT}:root"}))


# ------------------------------------------------------------- planted: AWS

def test_aws_effective_admin_planted():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    data = aws(users=[user("alice", stmt("Allow", "*", "*"))])
    result = analyze_cloud_ciem(data, source="planted.json")
    assert "cloud_ciem.aws_effective_admin" in check_ids(result)
    f = findings_for(result, "cloud_ciem.aws_effective_admin")[0]
    assert f.severity == Severity.CRITICAL
    assert f.tier == "simulated" and f.confidence != "VERIFIED"
    assert f.metadata["mode_lane"] == "cloud_ciem"
    decision = can_principal(data, "alice", "iam:AttachRolePolicy", "*")
    assert decision.allowed and decision.effect == "allow"
    assert decision.tier == "simulated"
    assert any(c["layer"] == "identity" for c in decision.citations)


def test_aws_wildcard_expansion_and_not_action():
    from app.cloud_ciem import analyze_cloud_ciem, expand_action_pattern
    data = aws(users=[
        user("bob", stmt("Allow", "iam:*", "*")),
        user("carol", stmt("Allow", "*", "*",
                           NotAction=["iam:*", "organizations:*"])),
    ])
    # carol: rewrite as a genuine NotAction statement (no Action key)
    data["aws"]["iam"]["users"][1]["inline_policies"][0]["document"] = doc(
        {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"],
         "Resource": "*"})
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.aws_wildcard_action_expansion" in check_ids(result)
    assert "cloud_ciem.aws_not_action_broad" in check_ids(result)
    expanded = expand_action_pattern("iam:Attach*Policy")
    assert "iam:AttachRolePolicy" in expanded
    assert "iam:AttachUserPolicy" in expanded
    assert not any(a.startswith("s3:") for a in expanded)
    assert "s3:GetObject" in expand_action_pattern("s3:Get*")
    assert expand_action_pattern("nosuchservice:*") == []


def test_aws_passrole_lambda_to_admin_role():
    from app.cloud_ciem import analyze_cloud_ciem
    dev = user("dev",
               stmt("Allow", "iam:PassRole",
                    f"arn:aws:iam::{ACCT}:role/admin-role"),
               stmt("Allow", ["lambda:CreateFunction",
                              "lambda:InvokeFunction"], "*"))
    result = analyze_cloud_ciem(aws(users=[dev], roles=[ADMIN_ROLE]))
    assert "cloud_ciem.aws_passrole_escalation" in check_ids(result)
    f = findings_for(result, "cloud_ciem.aws_passrole_escalation")[0]
    assert f.tier == "simulated"
    assert "dev" in f.title or "dev" in f.evidence
    assert any("passrole" in p["path"].lower()
               for p in result.summary["privesc_paths"])


def test_aws_passrole_ec2_consumer():
    from app.cloud_ciem import analyze_cloud_ciem
    dev = user("ops", stmt("Allow", ["iam:PassRole", "ec2:RunInstances"],
                           "*"))
    result = analyze_cloud_ciem(aws(users=[dev], roles=[ADMIN_ROLE]))
    assert "cloud_ciem.aws_passrole_escalation" in check_ids(result)


def test_aws_assume_role_chain_two_hops():
    from app.cloud_ciem import analyze_cloud_ciem
    role_a = role(
        "role-a",
        [stmt("Allow", "sts:AssumeRole",
              f"arn:aws:iam::{ACCT}:role/admin-role")],
        trust=trust({"AWS": f"arn:aws:iam::{ACCT}:user/alice"}))
    admin = role("admin-role", [stmt("Allow", "*", "*")],
                 trust=trust({"AWS": f"arn:aws:iam::{ACCT}:role/role-a"}))
    alice = user("alice", stmt("Allow", "s3:GetObject",
                               "arn:aws:s3:::app/*"))
    result = analyze_cloud_ciem(aws(users=[alice],
                                    roles=[role_a, admin]))
    assert "cloud_ciem.aws_privesc_path" in check_ids(result)
    paths = [p for p in result.summary["privesc_paths"]
             if "alice" in p["source"]]
    assert paths and paths[0]["length"] >= 2


def test_aws_policy_attach_and_create_version_privesc():
    from app.cloud_ciem import analyze_cloud_ciem
    data = aws(users=[
        user("mallory", stmt("Allow", "iam:AttachUserPolicy", "*")),
        user("eve", stmt("Allow", "iam:CreatePolicyVersion", "*")),
    ])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.aws_privesc_path" in check_ids(result)
    sources = {p["source"] for p in result.summary["privesc_paths"]}
    assert any("mallory" in s for s in sources)
    assert any("eve" in s for s in sources)


def test_aws_wildcard_and_cross_account_trust():
    from app.cloud_ciem import analyze_cloud_ciem
    wild = role("wild", [stmt("Allow", "s3:GetObject", "*")],
                trust=trust("*"))
    ext = role("ext", [stmt("Allow", "s3:GetObject", "*")],
               trust=trust({"AWS": f"arn:aws:iam::{EXT_ACCT}:root"}))
    result = analyze_cloud_ciem(aws(roles=[wild, ext]))
    assert "cloud_ciem.aws_wildcard_trust" in check_ids(result)
    assert "cloud_ciem.aws_cross_account_trust" in check_ids(result)


def test_aws_public_bucket_policy_and_acl():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    bucket = {"name": "open-bucket", "public_access_block": PAB_OFF,
              "policy": doc(stmt("Allow", "s3:GetObject",
                                 "arn:aws:s3:::open-bucket/*",
                                 Principal="*"))}
    acl_bucket = {"name": "acl-bucket", "public_access_block": PAB_OFF,
                  "acl": "public-read-write"}
    data = aws(buckets=[bucket, acl_bucket])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.aws_public_exposure" in check_ids(result)
    assert len(findings_for(result, "cloud_ciem.aws_public_exposure")) >= 2
    decision = can_principal(data, "anonymous", "s3:GetObject",
                             "arn:aws:s3:::open-bucket/secret.txt")
    assert decision.allowed
    assert any(c["layer"] == "resource" for c in decision.citations)


def test_aws_external_bucket_principal():
    from app.cloud_ciem import analyze_cloud_ciem
    bucket = {"name": "shared", "public_access_block": PAB_OFF,
              "policy": doc(stmt(
                  "Allow", "s3:PutObject", "arn:aws:s3:::shared/*",
                  Principal={"AWS": f"arn:aws:iam::{EXT_ACCT}:root"}))}
    result = analyze_cloud_ciem(aws(buckets=[bucket]))
    assert "cloud_ciem.aws_external_exposure" in check_ids(result)


def test_aws_scp_guardrail_gap_absence_possible():
    from app.cloud_ciem import analyze_cloud_ciem
    scps = [{"name": "weak-scp",
             "document": doc(stmt("Allow", "*", "*"))}]
    result = analyze_cloud_ciem(aws(scps=scps))
    gaps = findings_for(result, "cloud_ciem.aws_scp_guardrail_gap")
    assert gaps and gaps[0].confidence == "POSSIBLE"


# ----------------------------------------------------------- planted: Azure

def azure(assignments=None, definitions=None, storage=None, **extra):
    section = {"rbac": {"role_assignments": assignments or [],
                        "role_definitions": definitions or []},
               "storage_accounts": storage or []}
    section.update(extra)
    return {"azure": section}


SUB = "/subscriptions/00000000-0000-0000-0000-000000000001"
RG = SUB + "/resourceGroups/app-rg"


def test_azure_owner_at_subscription():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    data = azure(assignments=[{"principal": "alice@example.com",
                               "role": "Owner", "scope": SUB}])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.azure_privileged_assignment" in check_ids(result)
    decision = can_principal(
        data, "alice@example.com",
        "Microsoft.Authorization/roleAssignments/write", SUB)
    assert decision.allowed and decision.tier == "simulated"


def test_azure_custom_role_wildcard_and_assignment_write_privesc():
    from app.cloud_ciem import analyze_cloud_ciem, expand_action_pattern
    definitions = [
        {"name": "AlmostOwner", "properties": {
            "assignableScopes": [SUB],
            "permissions": [{"actions": ["*"],
                             "notActions": [
                                 "Microsoft.Authorization/*/write"]}]}},
        {"name": "RoleWriter", "properties": {
            "assignableScopes": [SUB],
            "permissions": [{"actions": [
                "Microsoft.Authorization/roleAssignments/write"]}]}},
    ]
    data = azure(
        assignments=[{"principal": "bob", "role": "RoleWriter",
                      "scope": SUB}],
        definitions=definitions)
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.azure_custom_role_wildcard" in check_ids(result)
    assert "cloud_ciem.azure_privesc_path" in check_ids(result)
    expanded = expand_action_pattern(
        "Microsoft.Authorization/*/write", provider="azure")
    assert "Microsoft.Authorization/roleAssignments/write" in expanded


def test_azure_public_blob_exposure():
    from app.cloud_ciem import analyze_cloud_ciem
    data = azure(storage=[{
        "name": "openstore", "allowBlobPublicAccess": True,
        "containers": [{"name": "files", "publicAccess": "Blob"}]}])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.azure_public_exposure" in check_ids(result)


# ------------------------------------------------------------- planted: GCP

def gcp(bindings=None, buckets=None, service_accounts=None,
        custom_roles=None, **extra):
    section = {"project_id": "demo-project",
               "iam_policy": {"bindings": bindings or []},
               "storage_buckets": buckets or [],
               "service_accounts": service_accounts or [],
               "custom_roles": custom_roles or []}
    section.update(extra)
    return {"gcp": section}


POWER_SA = "power@demo-project.iam.gserviceaccount.com"


def test_gcp_primitive_and_public_bindings():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    data = gcp(bindings=[
        {"role": "roles/owner", "members": ["user:alice@example.com"]},
        {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
    ])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.gcp_primitive_role_effective" in check_ids(result)
    assert "cloud_ciem.gcp_public_binding" in check_ids(result)
    decision = can_principal(data, "alice@example.com",
                             "iam.serviceAccounts.getAccessToken",
                             "projects/demo-project")
    assert decision.allowed


def test_gcp_impersonation_chain_to_powerful_sa():
    from app.cloud_ciem import analyze_cloud_ciem
    data = gcp(
        bindings=[{"role": "roles/editor",
                   "members": [f"serviceAccount:{POWER_SA}"]}],
        service_accounts=[{
            "email": POWER_SA,
            "iam_policy": {"bindings": [{
                "role": "roles/iam.serviceAccountTokenCreator",
                "members": ["user:mallory@example.com"]}]}}])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.gcp_service_account_impersonation" in check_ids(result)
    assert "cloud_ciem.gcp_privesc_path" in check_ids(result)
    assert any("mallory" in p["source"]
               for p in result.summary["privesc_paths"])


def test_gcp_actas_chain_and_custom_role():
    from app.cloud_ciem import analyze_cloud_ciem, expand_action_pattern
    data = gcp(
        bindings=[{"role": "roles/owner",
                   "members": [f"serviceAccount:{POWER_SA}"]}],
        service_accounts=[{
            "email": POWER_SA,
            "iam_policy": {"bindings": [{
                "role": "roles/iam.serviceAccountUser",
                "members": ["user:eve@example.com"]}]}}],
        custom_roles=[{"name": "projects/demo-project/roles/deployer",
                       "title": "deployer",
                       "includedPermissions": [
                           "iam.serviceAccounts.actAs",
                           "resourcemanager.projects.setIamPolicy"]}])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.gcp_privesc_path" in check_ids(result)
    assert "cloud_ciem.gcp_custom_role_dangerous" in check_ids(result)
    assert "iam.serviceAccounts.getAccessToken" in expand_action_pattern(
        "iam.serviceAccounts.*", provider="gcp")


# ------------------------------------------------------------------- traps

def test_trap_explicit_deny_overrides_admin_allow():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    data = aws(users=[user("alice", stmt("Allow", "*", "*"),
                           stmt("Deny", "iam:*", "*"))])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.aws_effective_admin" not in check_ids(result)
    denied = can_principal(data, "alice", "iam:AttachRolePolicy", "*")
    assert not denied.allowed and denied.effect == "explicit_deny"
    allowed = can_principal(data, "alice", "s3:GetObject",
                            "arn:aws:s3:::app/x")
    assert allowed.allowed


def test_trap_resource_policy_deny_overrides_identity():
    from app.cloud_ciem import can_principal
    bucket = {"name": "vault", "public_access_block": PAB_ALL,
              "policy": doc(stmt("Deny", "s3:GetObject",
                                 "arn:aws:s3:::vault/*", Principal="*"))}
    data = aws(users=[user("alice", stmt("Allow", "s3:*", "*"))],
               buckets=[bucket])
    decision = can_principal(data, "alice", "s3:GetObject",
                             "arn:aws:s3:::vault/secret.txt")
    assert not decision.allowed and decision.effect == "explicit_deny"
    assert any(c["layer"] == "resource" for c in decision.citations)


def test_trap_scp_deny_and_scp_ceiling_cap_admin():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    scps = [{"name": "guard", "document": doc(
        stmt("Allow", "s3:*", "*"),
        stmt("Deny", "cloudtrail:StopLogging", "*"))}]
    data = aws(users=[user("alice", stmt("Allow", "*", "*"))], scps=scps)
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.aws_effective_admin" not in check_ids(result)
    assert not can_principal(data, "alice", "iam:AttachRolePolicy",
                             "*").allowed
    assert can_principal(data, "alice", "s3:GetObject",
                         "arn:aws:s3:::app/x").allowed
    trail = can_principal(data, "alice", "cloudtrail:StopLogging", "*")
    assert not trail.allowed and trail.effect == "explicit_deny"
    assert any(c["layer"] == "scp" for c in trail.citations)


def test_trap_boundary_caps_admin():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    alice = user("alice", stmt("Allow", "*", "*"),
                 permission_boundary={
                     "name": "read-only-boundary",
                     "document": doc(stmt("Allow", "s3:Get*", "*"))})
    data = aws(users=[alice])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.aws_effective_admin" not in check_ids(result)
    capped = can_principal(data, "alice", "iam:AttachRolePolicy", "*")
    assert not capped.allowed
    assert any(c["layer"] == "boundary" for c in capped.citations)
    assert can_principal(data, "alice", "s3:GetObject",
                         "arn:aws:s3:::app/x").allowed


def test_trap_session_policy_caps():
    from app.cloud_ciem import can_principal
    alice = user("alice", stmt("Allow", "*", "*"),
                 session_policy=doc(stmt("Allow", "s3:GetObject", "*")))
    data = aws(users=[alice])
    assert not can_principal(data, "alice", "ec2:RunInstances",
                             "*").allowed
    assert can_principal(data, "alice", "s3:GetObject",
                         "arn:aws:s3:::app/x").allowed


def test_trap_pab_blocks_public_policy_and_acl():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    bucket = {"name": "latent", "public_access_block": PAB_ALL,
              "acl": "public-read",
              "policy": doc(stmt("Allow", "s3:GetObject",
                                 "arn:aws:s3:::latent/*", Principal="*"))}
    data = aws(buckets=[bucket])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.aws_public_exposure" not in check_ids(result)
    latent = findings_for(result, "cloud_ciem.aws_public_exposure_latent")
    assert latent and all(f.severity == Severity.LOW for f in latent)
    decision = can_principal(data, "anonymous", "s3:GetObject",
                             "arn:aws:s3:::latent/x")
    assert not decision.allowed
    assert any("public_access_block" in (c.get("layer") or "")
               or "pab" in str(c).lower() for c in decision.citations)


def test_trap_strong_condition_admin_noted_not_unconditional():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    cond = {"StringEquals": {"aws:PrincipalOrgID": "o-exampleorg1"},
            "Bool": {"aws:MultiFactorAuthPresent": "true"}}
    data = aws(users=[user("alice", stmt("Allow", "*", "*",
                                         Condition=cond))])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.aws_effective_admin" not in check_ids(result)
    noted = findings_for(result, "cloud_ciem.aws_strong_condition_grant")
    assert noted and noted[0].severity == Severity.INFO
    unknown = can_principal(data, "alice", "iam:AttachRolePolicy", "*")
    assert unknown.conditional and unknown.effect == "conditional_allow"
    satisfied = can_principal(
        data, "alice", "iam:AttachRolePolicy", "*",
        context={"aws:PrincipalOrgID": "o-exampleorg1",
                 "aws:MultiFactorAuthPresent": "true"})
    assert satisfied.allowed and not satisfied.conditional
    failed = can_principal(
        data, "alice", "iam:AttachRolePolicy", "*",
        context={"aws:PrincipalOrgID": "o-otherorg99",
                 "aws:MultiFactorAuthPresent": "true"})
    assert not failed.allowed


def test_trap_weak_condition_does_not_suppress():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    cond = {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}
    data = aws(users=[user("alice", stmt("Allow", "*", "*",
                                         Condition=cond))])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.aws_effective_admin" in check_ids(result)
    assert "cloud_ciem.aws_ineffective_condition" in check_ids(result)
    decision = can_principal(data, "alice", "iam:AttachRolePolicy", "*")
    assert decision.allowed and not decision.conditional


def test_trap_azure_deny_assignment_blocks_owner():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    data = azure(assignments=[{"principal": "alice", "role": "Owner",
                               "scope": SUB}])
    data["azure"]["rbac"]["deny_assignments"] = [{
        "principal": "alice", "scope": SUB,
        "actions": ["Microsoft.Authorization/*"]}]
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.azure_privileged_assignment" not in check_ids(result)
    decision = can_principal(
        data, "alice", "Microsoft.Authorization/roleAssignments/write",
        SUB)
    assert not decision.allowed and decision.effect == "explicit_deny"


def test_trap_azure_pim_eligible_not_standing():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    data = azure(assignments=[{"principal": "alice", "role": "Owner",
                               "scope": SUB,
                               "assignment_type": "eligible"}])
    result = analyze_cloud_ciem(data)
    assert non_info(result) == []
    assert not can_principal(
        data, "alice", "Microsoft.Authorization/roleAssignments/write",
        SUB).allowed


def test_trap_azure_not_actions_carve_out():
    from app.cloud_ciem import can_principal
    definitions = [{"name": "AlmostOwner", "properties": {
        "assignableScopes": [SUB],
        "permissions": [{"actions": ["*"], "notActions": [
            "Microsoft.Authorization/*/write"]}]}}]
    data = azure(assignments=[{"principal": "bob", "role": "AlmostOwner",
                               "scope": SUB}],
                 definitions=definitions)
    assert not can_principal(
        data, "bob", "Microsoft.Authorization/roleAssignments/write",
        SUB).allowed
    assert can_principal(
        data, "bob", "Microsoft.Compute/virtualMachines/delete",
        RG).allowed


def test_trap_gcp_strong_condition_and_weak_condition():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    strong = gcp(bindings=[{
        "role": "roles/owner", "members": ["user:alice@example.com"],
        "condition": {"expression":
                      "resource.name == 'projects/demo-project'"
                      " && request.time < timestamp('2999-01-01T00:00:00Z')"}}])
    result = analyze_cloud_ciem(strong)
    assert "cloud_ciem.gcp_primitive_role_effective" not in check_ids(result)
    decision = can_principal(strong, "alice@example.com",
                             "resourcemanager.projects.setIamPolicy",
                             "projects/demo-project")
    assert decision.conditional

    weak = gcp(bindings=[{
        "role": "roles/owner", "members": ["user:alice@example.com"],
        "condition": {"expression": "true"}}])
    result = analyze_cloud_ciem(weak)
    assert "cloud_ciem.gcp_primitive_role_effective" in check_ids(result)
    assert "cloud_ciem.gcp_ineffective_condition" in check_ids(result)


def test_trap_gcp_public_access_prevention_latent():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    data = gcp(buckets=[{
        "name": "latent-bucket", "publicAccessPrevention": "enforced",
        "iam_policy": {"bindings": [{
            "role": "roles/storage.objectViewer",
            "members": ["allUsers"]}]}}])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.gcp_public_binding" not in check_ids(result)
    assert "cloud_ciem.gcp_public_binding_latent" in check_ids(result)
    assert not can_principal(data, "anonymous",
                             "storage.objects.get",
                             "projects/_/buckets/latent-bucket").allowed


def test_trap_gcp_deny_policy_blocks_impersonation():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    data = gcp(
        bindings=[{"role": "roles/editor",
                   "members": [f"serviceAccount:{POWER_SA}"]}],
        service_accounts=[{
            "email": POWER_SA,
            "iam_policy": {"bindings": [{
                "role": "roles/iam.serviceAccountTokenCreator",
                "members": ["user:mallory@example.com"]}]}}],
        deny_policies=[{"name": "deny-impersonation", "rules": [{
            "deny_rule": {
                "denied_principals": ["principal://iam.googleapis.com/"
                                      "user/mallory@example.com"],
                "denied_permissions": [
                    "iam.googleapis.com/iam.serviceAccounts.getAccessToken"],
                "exception_principals": []}}]}])
    result = analyze_cloud_ciem(data)
    assert "cloud_ciem.gcp_privesc_path" not in check_ids(result)
    decision = can_principal(
        data, "mallory@example.com", "iam.serviceAccounts.getAccessToken",
        f"projects/demo-project/serviceAccounts/{POWER_SA}")
    assert not decision.allowed and decision.effect == "explicit_deny"


def test_trap_scoped_passrole_without_consumer_is_clean():
    from app.cloud_ciem import analyze_cloud_ciem
    dev = user("dev", stmt(
        "Allow", "iam:PassRole", f"arn:aws:iam::{ACCT}:role/app-role",
        Condition={"StringEquals": {
            "iam:PassedToService": "lambda.amazonaws.com"}}))
    app_role = role("app-role", [stmt("Allow", "s3:GetObject",
                                      "arn:aws:s3:::app/*")],
                    trust=trust({"Service": "lambda.amazonaws.com"}))
    result = analyze_cloud_ciem(aws(users=[dev], roles=[app_role]))
    assert non_info(result) == []


# -------------------------------------------------------------- clean control

def clean_control():
    scp = {"name": "guardrails", "document": doc(
        stmt("Allow", "*", "*"),
        stmt("Deny", ["organizations:LeaveOrganization",
                      "cloudtrail:StopLogging", "cloudtrail:DeleteTrail",
                      "guardduty:DeleteDetector"], "*"))}
    data = aws(
        users=[user("alice", stmt("Allow", "s3:GetObject",
                                  "arn:aws:s3:::app-data/*"))],
        roles=[role("app-role",
                    [stmt("Allow", "s3:GetObject",
                          "arn:aws:s3:::app-data/*")],
                    trust=trust(
                        {"AWS": f"arn:aws:iam::{EXT_ACCT}:root"},
                        Condition={"StringEquals": {
                            "sts:ExternalId": SECRET}}))],
        buckets=[{"name": "app-data", "public_access_block": PAB_ALL,
                  "acl": "private",
                  "policy": doc(stmt(
                      "Deny", "s3:*", "arn:aws:s3:::app-data/*",
                      Principal="*",
                      Condition={"Bool": {
                          "aws:SecureTransport": "false"}}))}],
        scps=[scp])
    data.update(azure(
        assignments=[{"principal": "alice@example.com", "role": "Reader",
                      "scope": RG}],
        definitions=[{"name": "AppReader", "properties": {
            "assignableScopes": [RG],
            "permissions": [{"actions": [
                "Microsoft.Storage/storageAccounts/read"]}]}}],
        storage=[{"name": "appstore", "allowBlobPublicAccess": False,
                  "containers": [{"name": "files",
                                  "publicAccess": "None"}]}]))
    data.update(gcp(
        bindings=[{"role": "roles/viewer",
                   "members": ["user:alice@example.com"]}],
        buckets=[{"name": "app-bucket",
                  "publicAccessPrevention": "enforced",
                  "uniformBucketLevelAccess": {"enabled": True},
                  "iam_policy": {"bindings": [{
                      "role": "roles/storage.objectViewer",
                      "members": ["user:alice@example.com"]}]}}]))
    return data


def test_clean_control_zero_non_info():
    from app.cloud_ciem import analyze_cloud_ciem
    result = analyze_cloud_ciem(clean_control(), source="clean.json")
    assert non_info(result) == [], [
        (f.metadata.get("check_id"), f.title) for f in result.findings]
    assert result.errors == []


# ------------------------------------------------------- evaluator / contract

def test_can_principal_unknown_principal_and_action_catalog_note():
    from app.cloud_ciem import can_principal
    data = aws(users=[user("alice", stmt("Allow", "*", "*"))])
    unknown = can_principal(data, "nobody", "s3:GetObject", "*")
    assert not unknown.allowed and unknown.effect == "implicit_deny"
    novel = can_principal(data, "alice", "newservice:DoThing", "*")
    assert novel.allowed  # wildcard pattern math, not catalog membership
    assert any("catalog" in n for n in novel.notes)


def test_analysis_can_principal_reuses_model_and_effective_actions():
    from app.cloud_ciem import analyze_cloud_ciem
    data = aws(users=[user("alice", stmt("Allow", "s3:Get*", "*"))])
    result = analyze_cloud_ciem(data)
    assert result.can_principal("alice", "s3:GetObject",
                                "arn:aws:s3:::app/x").allowed
    actions = result.effective_actions("alice")
    assert "s3:GetObject" in actions
    assert "iam:AttachRolePolicy" not in actions


def test_group_inheritance():
    from app.cloud_ciem import can_principal
    group = {"name": "readers",
             "inline_policies": [{"name": "g", "document": doc(
                 stmt("Allow", "s3:GetObject", "arn:aws:s3:::app/*"))}]}
    alice = user("alice", stmt("Allow", "sts:GetCallerIdentity", "*"),
                 groups=["readers"])
    data = aws(users=[alice], groups=[group])
    assert can_principal(data, "alice", "s3:GetObject",
                         "arn:aws:s3:::app/x").allowed


def test_standalone_policy_and_json_string_inputs():
    from app.cloud_ciem import analyze_cloud_ciem
    policy = doc(stmt("Allow", "*", "*"))
    by_dict = analyze_cloud_ciem(policy, source="policy.json")
    assert "cloud_ciem.aws_effective_admin" in check_ids(by_dict) or \
        "cloud_ciem.aws_wildcard_action_expansion" in check_ids(by_dict)
    by_json = analyze_cloud_ciem(json.dumps(
        aws(users=[user("alice", stmt("Allow", "*", "*"))])))
    assert "cloud_ciem.aws_effective_admin" in check_ids(by_json)


def test_malformed_input_safe():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    for junk in (None, 42, "not json at all", {"aws": "junk"},
                 {"aws": {"iam": {"users": [{"user_name": 7,
                                             "inline_policies": "x"}]}}},
                 {"gcp": {"iam_policy": {"bindings": [None, 3, {}]}}},
                 {"azure": {"rbac": {"role_assignments": "nope"}}},
                 [{"aws": None}, None, "x"]):
        result = analyze_cloud_ciem(junk)
        assert result is not None
        assert all(f.confidence != "VERIFIED" for f in result.findings)
    decision = can_principal({"aws": "junk"}, "alice", "s3:GetObject", "*")
    assert not decision.allowed


def test_secret_redacted_everywhere():
    from app.cloud_ciem import analyze_cloud_ciem
    result = analyze_cloud_ciem(clean_control())
    blob = json.dumps(result.to_dict())
    assert SECRET not in blob
    data = aws(users=[user("alice", stmt(
        "Allow", "*", "*",
        Condition={"StringEquals": {"sts:ExternalId": SECRET}}))])
    blob = json.dumps(analyze_cloud_ciem(data).to_dict())
    assert SECRET not in blob


def test_deterministic_and_check_id_contract():
    from app.cloud_ciem import CHECK_IDS, analyze_cloud_ciem
    data = clean_control()
    data["aws"]["iam"]["users"].append(
        user("mallory", stmt("Allow", "*", "*")))
    first = analyze_cloud_ciem(data, source="x.json")
    second = analyze_cloud_ciem(data, source="x.json")
    assert first.to_dict() == second.to_dict()
    assert CHECK_IDS and len(set(CHECK_IDS)) == len(CHECK_IDS)
    for f in first.findings:
        assert f.metadata["check_id"] in CHECK_IDS
        assert f.metadata["tier"] == f.tier
        assert f.tier in ("observed", "simulated")
        assert f.confidence != "VERIFIED"
        assert f.remediation
    summary = first.summary
    assert summary["checks_total"] == len(CHECK_IDS)
    assert summary["graph"]["nodes"] >= 1
    assert "privesc_paths" in summary and "choke_points" in summary
    scan = first.to_scan_result()
    assert scan.scanner_name == "cloud_ciem"
    assert scan.findings == first.findings


def test_paths_and_scanner(tmp_path: Path):
    from app.cloud_ciem import (CloudCiemScanner,
                                analyze_cloud_ciem_paths)
    planted = tmp_path / "cloud-iam.json"
    planted.write_text(json.dumps(
        aws(users=[user("alice", stmt("Allow", "*", "*"))])),
        encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignore me", encoding="utf-8")
    result = analyze_cloud_ciem_paths([str(tmp_path),
                                       str(tmp_path / "missing.json")])
    assert "cloud_ciem.aws_effective_admin" in check_ids(result)
    assert any("missing" in e for e in result.errors)

    scanner = CloudCiemScanner(settings=SimpleNamespace(
        cloud_ciem_paths=[str(planted)]))
    scan = scanner.scan()
    assert scan.scanner_name == "cloud_ciem"
    assert scan.metadata["enabled"] is True
    assert scan.findings

    idle = CloudCiemScanner(settings=SimpleNamespace())
    idle_scan = idle.scan()
    assert idle_scan.findings == []
    assert idle_scan.metadata["enabled"] is False


def test_trap_mfa_absent_deny_is_conditional_not_absolute():
    from app.cloud_ciem import can_principal
    cond = {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
    data = aws(users=[user("alice", stmt("Allow", "*", "*"),
                           stmt("Deny", "*", "*", Condition=cond))])
    unknown = can_principal(data, "alice", "s3:GetObject",
                            "arn:aws:s3:::app/x")
    assert unknown.effect == "conditional_deny" and unknown.conditional
    with_mfa = can_principal(
        data, "alice", "s3:GetObject", "arn:aws:s3:::app/x",
        context={"aws:MultiFactorAuthPresent": "true"})
    assert with_mfa.allowed and not with_mfa.conditional
    without_mfa = can_principal(
        data, "alice", "s3:GetObject", "arn:aws:s3:::app/x",
        context={"aws:MultiFactorAuthPresent": "false"})
    assert not without_mfa.allowed
    assert without_mfa.effect == "explicit_deny"


def test_scp_does_not_block_anonymous_public_bucket():
    from app.cloud_ciem import analyze_cloud_ciem, can_principal
    scps = [{"name": "guard", "document": doc(
        stmt("Allow", "*", "*"), stmt("Deny", "s3:GetObject", "*"))}]
    bucket = {"name": "open", "public_access_block": PAB_OFF,
              "policy": doc(stmt("Allow", "s3:GetObject",
                                 "arn:aws:s3:::open/*", Principal="*"))}
    data = aws(buckets=[bucket], scps=scps)
    # SCPs bind account principals, not anonymous callers.
    assert can_principal(data, "anonymous", "s3:GetObject",
                         "arn:aws:s3:::open/x").allowed
    assert "cloud_ciem.aws_public_exposure" in check_ids(
        analyze_cloud_ciem(data))


def test_generic_resource_policy_prefix_match():
    from app.cloud_ciem import can_principal
    data = aws(
        users=[user("alice", stmt("Allow", "s3:GetObject",
                                  "arn:aws:s3:::vault/*"))],
        resource_policies=[{
            "resource": "arn:aws:s3:::vault",
            "policy": doc(stmt("Deny", "s3:GetObject",
                               "arn:aws:s3:::vault/*", Principal="*"))}])
    decision = can_principal(data, "alice", "s3:GetObject",
                             "arn:aws:s3:::vault/secret.txt")
    assert not decision.allowed and decision.effect == "explicit_deny"
