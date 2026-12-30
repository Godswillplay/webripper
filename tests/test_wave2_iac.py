"""Wave 2 iac lane tests: parser library + thin lane.

Planted GT, clean FP0, traps, malformed/fuzz-ish inputs.  Local
fixtures only.  Synthetic secret values are assembled by concatenation
and must never appear in evidence or normalized attributes.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

from app.iac import (
    CHECK_IDS,
    IacScanner,
    analyze_iac,
    analyze_iac_paths,
    parse_iac,
    parse_iac_paths,
)
from app.models import Severity

SHA = "11bd71901bbe5b1630ceea73" + "a1b2c3d4e5f60718"
assert len(SHA) == 40
SECRET = "synthetic" + "-" + "iac" + "-" + "secret" + "-" + "value-12345"


def check_ids(result):
    return {f.metadata.get("check_id") for f in result.findings}


def non_info(result):
    return [f for f in result.findings if f.severity != Severity.INFO]


# ------------------------------------------------------------------ fixtures
CLEAN_TF = f"""
terraform {{
  required_providers {{
    aws = {{ source = "hashicorp/aws", version = "~> 5.0" }}
  }}
  backend "s3" {{
    bucket       = "tf-state-prod"
    key          = "app/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }}
}}

provider "aws" {{
  region = "us-east-1"
}}

variable "db_password" {{
  type      = string
  sensitive = true
}}

variable "allowed_cidr" {{
  type    = string
  default = "10.0.0.0/16"
}}

module "vpc" {{
  source = "git::https://example.invalid/vpc.git?ref={SHA}"
}}

module "rds" {{
  source  = "terraform-aws-modules/rds/aws"
  version = "6.1.0"
}}

module "local_thing" {{
  source = "./modules/thing"
}}

resource "aws_db_instance" "main" {{
  engine   = "postgres"
  password = var.db_password
  lifecycle {{
    prevent_destroy = true
  }}
}}

resource "aws_s3_bucket" "logs" {{
  bucket = "app-logs"
  lifecycle {{
    prevent_destroy = true
  }}
}}

output "db_endpoint" {{
  value = aws_db_instance.main.endpoint
}}
"""

CLEAN_CFN = """
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  DbPassword:
    Type: String
    NoEcho: true
Resources:
  LogsBucket:
    Type: AWS::S3::Bucket
    DeletionPolicy: Retain
    Properties:
      BucketName: app-logs
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
  AppQueue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: !Sub "${AWS::StackName}-queue"
Outputs:
  BucketArn:
    Value: !GetAtt LogsBucket.Arn
"""

CLEAN_ANSIBLE = """
- name: configure app
  hosts: appservers
  vars:
    db_password: !vault |
      $ANSIBLE_VAULT;1.1;AES256
      6162636465666768696a6b6c6d6e6f707172737475767778797a
    app_user: deploy
  tasks:
    - name: run migration
      ansible.builtin.shell: ./migrate.sh --user {{ app_user }}
      environment:
        PGPASSWORD: "{{ db_password }}"
      no_log: true
    - name: restart service
      ansible.builtin.service:
        name: app
        state: restarted
"""

CLEAN_PLAN = json.dumps({
    "format_version": "1.2",
    "planned_values": {"root_module": {"resources": [
        {"address": "aws_s3_bucket.logs", "type": "aws_s3_bucket",
         "name": "logs", "values": {"bucket": "app-logs"}},
    ]}},
    "resource_changes": [
        {"address": "aws_s3_bucket.logs", "type": "aws_s3_bucket",
         "name": "logs",
         "change": {"actions": ["no-op"], "before": {}, "after": {}}},
    ],
})

CLEAN_STATE = json.dumps({
    "version": 4,
    "terraform_version": "1.9.0",
    "resources": [
        {"type": "aws_s3_bucket", "name": "logs",
         "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
         "instances": [{"attributes": {
             "id": "app-logs", "arn": "arn:aws:s3:::app-logs"}}]},
    ],
    "outputs": {},
})


# ------------------------------------------------------------- parser library
def test_parse_hcl_normalized_resources():
    result = parse_iac(CLEAN_TF, source="main.tf")
    assert result.format == "terraform_hcl"
    assert result.errors == []
    by_name = {r["name"]: r for r in result.resources}
    assert set(by_name) == {"main", "logs"}
    db = by_name["main"]
    assert db["type"] == "aws_db_instance"
    assert db["provider"] == "aws"
    assert db["source"] == "main.tf"
    assert db["line"] > 1
    assert db["asset_id"] == "aws:aws_db_instance:main"
    # expression kept, not resolved; no literal secret present
    assert db["attributes"]["password"] == "var.db_password"
    assert db["attributes"]["lifecycle"]["prevent_destroy"] is True


def test_parse_hcl_secret_attribute_redacted():
    tf = f'resource "aws_db_instance" "x" {{\n  password = "{SECRET}"\n}}\n'
    result = parse_iac(tf, source="main.tf")
    attrs = result.resources[0]["attributes"]
    assert SECRET not in json.dumps(attrs)
    assert "redacted" in str(attrs["password"])


def test_parse_hcl_heredoc_and_interpolation_braces():
    tf = '''
resource "aws_launch_template" "app" {
  user_data = <<-EOT
    #!/bin/bash
    echo "${not_a_block} { unbalanced"
  EOT
  tags = { Name = "app-${var.env}" }
}
resource "aws_sqs_queue" "q" {
  name = "q"
}
'''
    result = parse_iac(tf, source="main.tf")
    assert {r["name"] for r in result.resources} == {"app", "q"}


def test_parse_terraform_json_config():
    doc = {"resource": {"aws_s3_bucket": {"logs": {"bucket": "b"}}},
           "variable": {"env": {"default": "prod"}}}
    result = parse_iac(json.dumps(doc), source="main.tf.json")
    assert result.format == "terraform_json"
    assert result.resources[0]["asset_id"] == "aws:aws_s3_bucket:logs"
    assert result.variables[0]["name"] == "env"


def test_parse_plan_and_state_json():
    plan = parse_iac(CLEAN_PLAN, source="plan.json")
    assert plan.format == "terraform_plan"
    assert plan.resources[0]["type"] == "aws_s3_bucket"
    state = parse_iac(CLEAN_STATE, source="terraform.tfstate")
    assert state.format == "terraform_state"
    assert state.resources[0]["attributes"]["id"] == "app-logs"


def test_parse_cloudformation_yaml_intrinsic_tags():
    result = parse_iac(CLEAN_CFN, source="template.yaml")
    assert result.format == "cloudformation"
    types = {r["type"] for r in result.resources}
    assert types == {"AWS::S3::Bucket", "AWS::SQS::Queue"}
    bucket = next(r for r in result.resources if r["name"] == "LogsBucket")
    assert bucket["provider"] == "aws"
    assert bucket["line"] > 1


def test_parse_cloudformation_json():
    doc = {"AWSTemplateFormatVersion": "2010-09-09",
           "Resources": {"Q": {"Type": "AWS::SQS::Queue",
                               "Properties": {"QueueName": "q"}}}}
    result = parse_iac(doc, source="template.json")
    assert result.format == "cloudformation"
    assert result.resources[0]["name"] == "Q"


def test_parse_arm_json():
    doc = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "parameters": {"adminPassword": {"type": "securestring"}},
        "resources": [{
            "type": "Microsoft.Storage/storageAccounts",
            "apiVersion": "2023-01-01", "name": "appstore",
            "properties": {"supportsHttpsTrafficOnly": True}}],
    }
    result = parse_iac(json.dumps(doc), source="azuredeploy.json")
    assert result.format == "arm"
    res = result.resources[0]
    assert res["provider"] == "azurerm"
    assert res["name"] == "appstore"
    assert res["asset_id"].startswith("azurerm:Microsoft.Storage/")


def test_parse_pulumi_stack_export():
    doc = {"version": 3, "deployment": {"resources": [
        {"urn": "urn:pulumi:prod::app::aws:s3/bucket:Bucket::logs",
         "type": "aws:s3/bucket:Bucket", "custom": True,
         "inputs": {"bucket": "app-logs"},
         "outputs": {"id": "app-logs"}},
        {"urn": "urn:pulumi:prod::app::pulumi:pulumi:Stack::app-prod",
         "type": "pulumi:pulumi:Stack", "custom": False},
    ]}}
    result = parse_iac(json.dumps(doc), source="stack.json")
    assert result.format == "pulumi_stack"
    assert len(result.resources) == 1
    res = result.resources[0]
    assert res["provider"] == "aws"
    assert res["name"] == "logs"


def test_parse_ansible_playbook_and_vars():
    result = parse_iac(CLEAN_ANSIBLE, source="site.yml")
    assert result.format == "ansible_playbook"
    assert len(result.tasks) == 2
    vars_result = parse_iac("app_user: deploy\napp_port: 8080\n",
                            source="group_vars/all.yml")
    assert vars_result.format == "ansible_vars"


def test_parse_iac_paths_walk_and_missing(tmp_path):
    (tmp_path / "main.tf").write_text(CLEAN_TF)
    (tmp_path / "template.yaml").write_text(CLEAN_CFN)
    (tmp_path / "notes.txt").write_text("not iac")
    sub = tmp_path / "mod"
    sub.mkdir()
    (sub / "vars.tf").write_text('variable "x" { default = "y" }\n')
    results = parse_iac_paths([str(tmp_path), str(tmp_path / "nope.tf")])
    formats = {r.format for r in results}
    assert "terraform_hcl" in formats and "cloudformation" in formats
    assert any(r.errors for r in results)  # missing path recorded


# ------------------------------------------------------------------ planted
PLANTED = {
    "iac.state_secrets_present": (json.dumps({
        "version": 4, "resources": [
            {"type": "aws_db_instance", "name": "main",
             "instances": [{"attributes": {
                 "id": "db-1", "password": SECRET}}]}]}),
        "terraform.tfstate"),
    "iac.backend_encryption_absent": ("""
terraform {
  backend "s3" {
    bucket         = "tf-state"
    key            = "app/terraform.tfstate"
    dynamodb_table = "tf-locks"
  }
}
""", "backend.tf"),
    "iac.backend_locking_absent": ("""
terraform {
  backend "s3" {
    bucket  = "tf-state"
    key     = "app/terraform.tfstate"
    encrypt = true
  }
}
""", "backend.tf"),
    "iac.module_source_unpinned": ("""
module "vpc" {
  source = "git::https://example.invalid/vpc.git?ref=main"
}
""", "main.tf"),
    "iac.insecure_variable_default": (f"""
variable "db_password" {{
  type    = string
  default = "{SECRET}"
}}
""", "variables.tf"),
    "iac.prevent_destroy_absent": ("""
resource "aws_db_instance" "main" {
  engine = "postgres"
}
""", "main.tf"),
    "iac.plan_drift_evidence": (json.dumps({
        "format_version": "1.2",
        "resource_drift": [
            {"address": "aws_s3_bucket.logs", "type": "aws_s3_bucket",
             "name": "logs",
             "change": {"actions": ["update"],
                        "before": {"tags": {}}, "after": {"tags": {"x": "y"}}}}],
        "resource_changes": []}), "plan.json"),
    "iac.plan_destructive_change": (json.dumps({
        "format_version": "1.2",
        "resource_changes": [
            {"address": "aws_db_instance.main", "type": "aws_db_instance",
             "name": "main",
             "change": {"actions": ["delete", "create"],
                        "before": {}, "after": {}}}]}), "plan.json"),
    "iac.ansible_plaintext_secret": (f"""
- name: configure
  hosts: all
  vars:
    db_password: {SECRET}
  tasks:
    - name: noop
      ansible.builtin.debug:
        msg: hi
""", "site.yml"),
    "iac.ansible_shell_with_credentials": ("""
- name: configure
  hosts: all
  tasks:
    - name: dump db
      ansible.builtin.shell: mysqldump -u root -p{{ db_password }} app > /tmp/dump.sql
""", "site.yml"),
    "iac.provider_credentials_hardcoded": (f"""
provider "aws" {{
  region     = "us-east-1"
  access_key = "AKIA{SECRET[:16].upper().replace('-', 'X')}"
  secret_key = "{SECRET}"
}}
""", "providers.tf"),
    "iac.provider_version_unpinned": ("""
terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}
""", "versions.tf"),
    "iac.sensitive_output_not_marked": ("""
output "db_password" {
  value = aws_db_instance.main.password
}
""", "outputs.tf"),
    "iac.parameter_secret_not_protected": ("""
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  DbPassword:
    Type: String
Resources:
  Q:
    Type: AWS::SQS::Queue
""", "template.yaml"),
    "iac.pulumi_plaintext_config_secret": (f"""
config:
  app:dbPassword: {SECRET}
  app:region: us-east-1
""", "Pulumi.prod.yaml"),
    "iac.hardcoded_resource_secret": (f"""
resource "aws_db_instance" "main" {{
  engine   = "postgres"
  password = "{SECRET}"
  lifecycle {{ prevent_destroy = true }}
}}
""", "main.tf"),
}


def test_planted_ansible_vars_file_and_tfvars():
    vars_file = analyze_iac(f"db_password: {SECRET}\napp_user: deploy\n",
                            source="group_vars/all.yml")
    assert "iac.ansible_plaintext_secret" in check_ids(vars_file)
    tfvars = analyze_iac(f'db_password = "{SECRET}"\nregion = "us-east-1"\n',
                         source="prod.tfvars")
    assert "iac.hardcoded_resource_secret" in check_ids(tfvars)
    local_backend = analyze_iac("""
terraform {
  backend "local" {
    path = "state/terraform.tfstate"
  }
}
""", source="backend.tf")
    assert "iac.backend_encryption_absent" in check_ids(local_backend)
    assert "iac.backend_locking_absent" in check_ids(local_backend)


def test_planted_checks_fire():
    for check_id, (data, source) in PLANTED.items():
        result = analyze_iac(data, source=source)
        assert check_id in check_ids(result), (
            f"{check_id} not in {sorted(check_ids(result))} "
            f"errors={result.errors}")


def test_planted_module_variants():
    no_ref = analyze_iac(
        'module "a" { source = "git::https://example.invalid/a.git" }',
        source="main.tf")
    assert "iac.module_source_unpinned" in check_ids(no_ref)
    registry = analyze_iac(
        'module "b" { source = "terraform-aws-modules/vpc/aws" }',
        source="main.tf")
    assert "iac.module_source_unpinned" in check_ids(registry)
    loose = analyze_iac(
        'module "c" { source = "terraform-aws-modules/vpc/aws"\n'
        '  version = ">= 3.0" }', source="main.tf")
    assert "iac.module_source_unpinned" in check_ids(loose)


def test_planted_insecure_defaults_variants():
    cidr = analyze_iac(
        'variable "ssh_cidr" { default = "0.0.0.0/0" }',
        source="variables.tf")
    assert "iac.insecure_variable_default" in check_ids(cidr)
    cfn = analyze_iac("""
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  AdminCidr:
    Type: String
    Default: "0.0.0.0/0"
Resources:
  Q:
    Type: AWS::SQS::Queue
""", source="template.yaml")
    assert "iac.insecure_variable_default" in check_ids(cfn)


def test_findings_shape_and_redaction():
    for data, source in PLANTED.values():
        result = analyze_iac(data, source=source)
        for f in result.findings:
            assert f.category == "iac"
            assert f.metadata["check_id"] in CHECK_IDS
            assert f.metadata["asset_id"]
            assert f.tier == "observed"
            assert f.confidence != "VERIFIED"
            assert SECRET not in f.evidence
            assert SECRET not in f.title
            assert SECRET not in f.description


def test_absence_findings_are_possible():
    for check_id in ("iac.backend_encryption_absent",
                     "iac.backend_locking_absent",
                     "iac.prevent_destroy_absent"):
        data, source = PLANTED[check_id]
        result = analyze_iac(data, source=source)
        finding = next(f for f in result.findings
                       if f.metadata["check_id"] == check_id)
        assert finding.confidence == "POSSIBLE"
    prevent = analyze_iac(*[PLANTED["iac.prevent_destroy_absent"][0]],
                          source="main.tf")
    finding = next(f for f in prevent.findings
                   if f.metadata["check_id"] == "iac.prevent_destroy_absent")
    assert finding.severity == Severity.INFO


# ---------------------------------------------------------------- clean / FP0
def test_clean_fixtures_no_findings():
    for data, source in [(CLEAN_TF, "main.tf"), (CLEAN_CFN, "template.yaml"),
                         (CLEAN_ANSIBLE, "site.yml"),
                         (CLEAN_PLAN, "plan.json"),
                         (CLEAN_STATE, "terraform.tfstate")]:
        result = analyze_iac(data, source=source)
        assert result.findings == [], (
            f"{source}: {[(f.metadata['check_id'], f.title) for f in result.findings]}")


def test_traps():
    # git tag ref is pinned enough for this lane (documented limit)
    tag = analyze_iac(
        'module "a" { source = "git::https://example.invalid/a.git?ref=v1.2.3" }',
        source="main.tf")
    assert non_info(tag) == []
    # GCS backend encrypts/locks natively: no absence findings
    gcs = analyze_iac("""
terraform {
  backend "gcs" {
    bucket = "tf-state"
    prefix = "app"
  }
}
""", source="backend.tf")
    assert gcs.findings == []
    # non-data resource without prevent_destroy: silent
    queue = analyze_iac('resource "aws_sqs_queue" "q" { name = "q" }',
                        source="main.tf")
    assert queue.findings == []
    # shell task without credentials
    shell = analyze_iac("""
- hosts: all
  tasks:
    - name: list
      ansible.builtin.shell: ls -la /srv/app
""", source="site.yml")
    assert shell.findings == []
    # pulumi secure config value is encrypted, not plaintext
    pulumi = analyze_iac("""
config:
  app:dbPassword:
    secure: v1:abc123encryptedblob
""", source="Pulumi.prod.yaml")
    assert pulumi.findings == []
    # variable referencing a secret manager, no default
    var = analyze_iac('variable "api_token" { type = string\n'
                      '  sensitive = true }', source="variables.tf")
    assert var.findings == []


# ------------------------------------------------------------- paths / scanner
def test_state_file_exposure_only_when_discovered(tmp_path):
    state = tmp_path / "terraform.tfstate"
    state.write_text(CLEAN_STATE)
    discovered = analyze_iac_paths([str(tmp_path)])
    assert "iac.state_file_exposure" in check_ids(discovered)
    explicit = analyze_iac_paths([str(state)])
    assert "iac.state_file_exposure" not in check_ids(explicit)


def test_analyze_paths_dedupes_and_merges(tmp_path):
    (tmp_path / "main.tf").write_text(PLANTED["iac.module_source_unpinned"][0])
    result = analyze_iac_paths([str(tmp_path), str(tmp_path)])
    unpinned = [f for f in result.findings
                if f.metadata["check_id"] == "iac.module_source_unpinned"]
    assert len(unpinned) == 1
    assert result.summary["by_check_id"]["iac.module_source_unpinned"] == 1
    assert result.summary["checks_total"] == len(CHECK_IDS)


def test_scanner_settings_gate(tmp_path):
    (tmp_path / "main.tf").write_text(PLANTED["iac.module_source_unpinned"][0])
    off = IacScanner(settings=SimpleNamespace(iac_paths=[])).scan()
    assert off.findings == []
    assert off.metadata["enabled"] is False
    on = IacScanner(settings=SimpleNamespace(
        iac_paths=[str(tmp_path)])).scan()
    assert on.metadata["enabled"] is True
    assert "iac.module_source_unpinned" in {
        f.metadata["check_id"] for f in on.findings}
    missing_settings = IacScanner(settings=SimpleNamespace()).scan()
    assert missing_settings.findings == []


# ------------------------------------------------------------------ malformed
def test_malformed_inputs_never_crash():
    cases = [
        ("{not json", "plan.json"),
        ("[1, 2", "x.json"),
        ("key: [unclosed\n  bad indent: :", "template.yaml"),
        ('resource "aws_s3_bucket" "x" { bucket = ', "main.tf"),
        ('resource "aws_s3_bucket" "x" {{{{{{', "main.tf"),
        ("", "main.tf"),
        ("   \n\n", "site.yml"),
        ("\x00\x01\x02 binary \xff", "main.tf"),
        ("a" * 100_000, "main.tf"),
        ("- just\n- a\n- list\n", "site.yml"),
        ("42", "x.json"),
        ("null", "x.json"),
    ]
    for data, source in cases:
        result = analyze_iac(data, source=source)
        assert result is not None
        parsed = parse_iac(data, source=source)
        assert isinstance(parsed.resources, list)


def test_unsafe_yaml_tag_rejected_not_executed():
    payload = "x: !!python/object/apply:os.system ['echo pwned']\n"
    result = parse_iac(payload, source="evil.yml")
    assert result.errors
    assert result.resources == []


def test_deeply_nested_and_wrong_types():
    nested = current = {}
    for _ in range(200):
        current["a"] = {}
        current = current["a"]
    assert parse_iac(nested, source="x.json").resources == []
    for bad in (None, 42, 3.14, object()):
        result = parse_iac(bad, source="x.tf")
        assert result.resources == []
        assert result.errors
    assert analyze_iac(None, source="x.tf").findings == []


def test_shell_literal_credential_redacted_from_evidence():
    for cmd in (f"mysqldump -u root -p{SECRET} app",
                f"curl -u admin:{SECRET} https://example.invalid/",
                f"deploy --password {SECRET}",
                f"curl -H 'Authorization: Bearer {SECRET}' https://x.invalid"):
        result = analyze_iac(
            "- hosts: all\n  tasks:\n    - name: x\n"
            f"      ansible.builtin.shell: {cmd}\n", source="site.yml")
        assert "iac.ansible_shell_with_credentials" in check_ids(result)
        for f in result.findings:
            assert SECRET not in f.evidence


def test_cfn_nested_intrinsic_tags_and_sub_block():
    result = parse_iac("""
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env:
    Type: String
    Default: prod
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  Q:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: !Join ["-", [!Ref Env, queue]]
      VisibilityTimeout: !If [IsProd, 300, 30]
  Fn:
    Type: AWS::Lambda::Function
    Properties:
      Code:
        ZipFile: !Sub |
          import os
          print("${AWS::Region}")
""", source="template.yaml")
    assert result.format == "cloudformation", result.errors
    assert {r["name"] for r in result.resources} == {"Q", "Fn"}


def test_check_catalog_shape():
    assert len(CHECK_IDS) == len(set(CHECK_IDS))
    assert all(c.startswith("iac.") for c in CHECK_IDS)
    assert "iac.state_file_exposure" in CHECK_IDS
