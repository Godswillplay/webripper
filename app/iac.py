"""IaC parser library + thin ``iac`` lane over provided definitions.

Shared parser library (plan section 4.5): Terraform HCL subset and
plan/state JSON, CloudFormation YAML/JSON, ARM (compiled Bicep) JSON,
Pulumi stack-export JSON and stack config YAML, and Ansible
playbooks/vars are normalised into one resource model so the cloud /
container lanes can consume the same resources instead of re-parsing.
The thin lane on top covers what does not belong to a single cloud:
state exposure and secrets in state, backend encryption/locking,
module/provider pinning, insecure variable defaults, hardcoded
provider/resource credentials, ``prevent_destroy`` absence (INFO),
plan drift/destructive changes, and Ansible vault/shell-credential
hygiene.  Resource-posture checks (public bucket, open SG, ...) stay
with the cloud/container lanes; the dedup key for merging is the
resource identity exposed as ``asset_id`` in finding metadata and on
each normalized resource (``provider:type:name``).

Everything is offline analysis of provided data: nothing is fetched,
no plan/apply/playbook is run, no backend or registry is contacted.

Parsing is bounded and safe: YAML goes through the zero-dependency
subset parser in ``app.templates.yaml_loader`` (never an unsafe
loader; CloudFormation short-form intrinsic tags and Ansible
``!vault`` are rewritten to plain data first), HCL is parsed by a
small brace-matching subset parser (expressions are kept as strings,
never evaluated), and malformed input degrades to recorded errors
instead of crashing.

Tiering: config facts are ``observed``.  Absence findings (backend
encryption/locking absent, ``prevent_destroy`` absent, state file
discovered in a tree) are ``POSSIBLE``: a partial export or an
intentional local layout can explain an absence.  Nothing here is
ever VERIFIED from provided definitions alone.  Secret values are
redacted from normalized attributes and evidence; the parser records
only which key paths held literal secrets (``secret_literal_keys``).
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlsplit

from .cicd_pipeline import redact_text
from .models import Finding, ScanResult, Severity
from .templates.yaml_loader import YamlParseError, load_yaml

MAX_FILE_BYTES = 2_000_000
MAX_LINES = 100_000
MAX_FINDINGS = 1000
MAX_FILES = 200
MAX_WALK_DIRS = 5000
MAX_RESOURCES = 5000
MAX_DEPTH = 32
EVIDENCE_CHARS = 400

CATEGORY = "iac"

CHECK_IDS = (
    "iac.state_file_exposure",
    "iac.state_secrets_present",
    "iac.backend_encryption_absent",
    "iac.backend_locking_absent",
    "iac.module_source_unpinned",
    "iac.provider_version_unpinned",
    "iac.provider_credentials_hardcoded",
    "iac.hardcoded_resource_secret",
    "iac.insecure_variable_default",
    "iac.parameter_secret_not_protected",
    "iac.prevent_destroy_absent",
    "iac.plan_drift_evidence",
    "iac.plan_destructive_change",
    "iac.sensitive_output_not_marked",
    "iac.ansible_plaintext_secret",
    "iac.ansible_shell_with_credentials",
    "iac.pulumi_plaintext_config_secret",
)

_REMEDIATION = {
    "terraform": "Keep state in an encrypted, locked remote backend "
                 "(never commit .tfstate), pin modules/providers, pass "
                 "secrets via sensitive variables or a secret manager, "
                 "and review plan drift/destructive changes before apply.",
    "cloudformation": "Mark secret parameters NoEcho (or use SSM "
                      "SecureString), give data resources "
                      "DeletionPolicy: Retain/Snapshot, and never put "
                      "secret defaults or literal credentials in templates.",
    "arm": "Use securestring parameters / Key Vault references for "
           "secrets; never default or hardcode credentials in templates.",
    "pulumi": "Store stack config secrets with `pulumi config set "
              "--secret` (encrypted), and treat stack exports as "
              "secret-bearing files.",
    "ansible": "Encrypt secrets with Ansible Vault (or an external "
               "secret lookup), pass credentials via environment/"
               "no_log tasks instead of shell command lines.",
    "generic": "Pin IaC dependencies, keep secrets out of definitions "
               "and state, and use encrypted, locked state storage.",
}

_SECRET_KEY_RE = re.compile(
    r"(?i)password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|client[_-]?secret|auth[_-]?key|"
    r"shared[_-]?key|connection[_-]?string|sas[_-]?token")
# Values that are references/expressions, not literal secrets.
_REFERENCE_RE = re.compile(
    r"(?i)^(?:var\.|local\.|data\.|module\.|each\.|count\.|path\.|"
    r"terraform\.|self\.|\$\{|{{|\[parameters\(|\[variables\(|"
    r"\[reference\(|\[listKeys\(|lookup\(|vault:|secretref|"
    r"aws_secretsmanager|azurerm_key_vault|google_secret_manager|"
    r"!vault|\$ANSIBLE_VAULT|secure:|arn:aws:secretsmanager)")
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:|-|null|none|redacted|\[redacted\]|\*+|x+|<[^>]*>|"
    r"example|placeholder|your[-_ ].*|todo|n/?a)$")
_BRANCH_REFS = {"main", "master", "develop", "development", "trunk",
                "head", "default", "latest", "stable", "release"}
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_SHORT_SHA_RE = re.compile(r"^[0-9a-f]{7,39}$")
_TAG_REF_RE = re.compile(r"^v?\d+(?:\.\d+){1,3}(?:[-+].*)?$")

# Data-bearing resource types where accidental destroy is costly.
_TF_DATA_TYPES = {
    "aws_db_instance", "aws_rds_cluster", "aws_rds_cluster_instance",
    "aws_s3_bucket", "aws_dynamodb_table", "aws_elasticache_cluster",
    "aws_elasticache_replication_group", "aws_redshift_cluster",
    "aws_efs_file_system", "aws_ebs_volume", "aws_neptune_cluster",
    "aws_docdb_cluster", "aws_opensearch_domain",
    "aws_elasticsearch_domain", "aws_backup_vault", "aws_kinesis_stream",
    "azurerm_sql_database", "azurerm_mssql_database",
    "azurerm_storage_account", "azurerm_cosmosdb_account",
    "azurerm_postgresql_server", "azurerm_mysql_server",
    "azurerm_mariadb_server", "google_sql_database_instance",
    "google_storage_bucket", "google_bigquery_dataset",
    "google_spanner_instance", "google_redis_instance",
}
_CFN_DATA_TYPES = {
    "AWS::RDS::DBInstance", "AWS::RDS::DBCluster", "AWS::S3::Bucket",
    "AWS::DynamoDB::Table", "AWS::ElastiCache::CacheCluster",
    "AWS::ElastiCache::ReplicationGroup", "AWS::Redshift::Cluster",
    "AWS::EFS::FileSystem", "AWS::DocDB::DBCluster",
    "AWS::Neptune::DBCluster", "AWS::OpenSearchService::Domain",
    "AWS::Elasticsearch::Domain", "AWS::Backup::BackupVault",
    "AWS::Kinesis::Stream",
}


def _is_secret_key(key: Any) -> bool:
    return bool(_SECRET_KEY_RE.search(str(key)))


def _is_literal_secret(key: Any, value: Any) -> bool:
    """True when ``value`` under a secret-named key is a literal secret."""
    if not _is_secret_key(key) or not isinstance(value, str):
        return False
    text = value.strip()
    if _PLACEHOLDER_RE.match(text) or _REFERENCE_RE.match(text):
        return False
    if "$ANSIBLE_VAULT" in text:
        return False
    return len(text) >= 4


def _secret_literal_keys(attrs: Any, prefix: str = "",
                         _depth: int = 0) -> List[str]:
    """Key paths under ``attrs`` holding literal secret values."""
    out: List[str] = []
    if _depth > MAX_DEPTH or len(out) > 100:
        return out
    if isinstance(attrs, dict):
        for key, val in list(attrs.items())[:1000]:
            path = f"{prefix}.{key}" if prefix else str(key)
            if _is_literal_secret(key, val):
                out.append(path)
            elif isinstance(val, (dict, list)):
                out.extend(_secret_literal_keys(val, path, _depth + 1))
    elif isinstance(attrs, list):
        for idx, val in enumerate(attrs[:200]):
            out.extend(_secret_literal_keys(
                val, f"{prefix}[{idx}]", _depth + 1))
    return out[:100]


def _redact_attrs(attrs: Any, _depth: int = 0) -> Any:
    """Bounded copy with literal secret values replaced by [redacted]."""
    if _depth > MAX_DEPTH:
        return "[truncated]"
    if isinstance(attrs, dict):
        out: Dict[str, Any] = {}
        for key, val in list(attrs.items())[:1000]:
            if _is_literal_secret(key, val):
                out[str(key)] = "[redacted]"
            else:
                out[str(key)] = _redact_attrs(val, _depth + 1)
        return out
    if isinstance(attrs, (list, tuple)):
        return [_redact_attrs(v, _depth + 1) for v in list(attrs)[:200]]
    if isinstance(attrs, str):
        return attrs[:1024]
    if isinstance(attrs, (bool, int, float)) or attrs is None:
        return attrs
    return str(attrs)[:256]


def _provider_for(rtype: str, fmt: str) -> str:
    if fmt == "cloudformation" or "::" in rtype:
        return rtype.split("::")[0].lower() or "aws"
    if rtype.startswith("Microsoft."):
        return "azurerm"
    if ":" in rtype:  # Pulumi aws:s3/bucket:Bucket
        seg = rtype.split(":")[0].lower()
        return {"azure-native": "azurerm", "gcp": "google"}.get(seg, seg)
    if "_" in rtype:  # Terraform aws_s3_bucket
        return rtype.split("_")[0].lower()
    return "unknown"


def _resource(rtype: str, name: str, fmt: str, source: str, line: int,
              attrs: Any, kind: str = "resource") -> Dict[str, Any]:
    provider = _provider_for(rtype, fmt)
    return {
        "type": rtype,
        "name": name,
        "provider": provider,
        "attributes": _redact_attrs(attrs if isinstance(attrs, dict)
                                    else {}),
        "source": source,
        "line": line,
        "kind": kind,
        "asset_id": f"{provider}:{rtype}:{name}",
        "secret_literal_keys": _secret_literal_keys(attrs),
    }


def _find_line(text: str, needle: str) -> int:
    if not text or not needle:
        return 0
    idx = text.find(needle)
    if idx < 0:
        return 0
    return text.count("\n", 0, idx) + 1


# --------------------------------------------------------------------------
# Parse result
# --------------------------------------------------------------------------

@dataclass
class IacParseResult:
    """Normalized parse of one provided IaC document.

    ``resources`` entries are dicts ``{type, name, provider,
    attributes (redacted), source, line, kind, asset_id,
    secret_literal_keys}``.  ``variables``/``modules``/``providers``/
    ``backends``/``outputs``/``parameters``/``tasks`` carry the
    format-specific declarations the thin lane checks; ``extra``
    holds plan drift/changes and similar format detail.
    """

    resources: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    format: str = "unknown"
    source: str = ""
    variables: List[Dict[str, Any]] = field(default_factory=list)
    modules: List[Dict[str, Any]] = field(default_factory=list)
    providers: List[Dict[str, Any]] = field(default_factory=list)
    backends: List[Dict[str, Any]] = field(default_factory=list)
    outputs: List[Dict[str, Any]] = field(default_factory=list)
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    tasks: List[Dict[str, Any]] = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "format": self.format, "source": self.source,
            "errors": list(self.errors), "resources": self.resources,
            "variables": self.variables, "modules": self.modules,
            "providers": self.providers, "backends": self.backends,
            "outputs": self.outputs, "parameters": self.parameters,
            "tasks": self.tasks, "extra": self.extra,
        }


# --------------------------------------------------------------------------
# Terraform HCL subset parser (expressions kept as strings, never evaluated)
# --------------------------------------------------------------------------

_HEREDOC_RE = re.compile(r"<<(-)?\s*([A-Za-z_][A-Za-z0-9_]*)")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


def _skip_hcl_string(text: str, i: int) -> int:
    """Index just past the quoted string starting at ``i`` (a quote).

    Handles ``${...}`` interpolation nesting, where inner quotes start
    nested strings, so brace matching is not fooled by them.
    """
    n = len(text)
    i += 1
    interp = 0
    while i < n:
        ch = text[i]
        if ch == "\\" and interp == 0:
            i += 2
            continue
        if interp == 0 and ch == '"':
            return i + 1
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            interp += 1
            i += 2
            continue
        if interp > 0:
            if ch == '"':
                i = _skip_hcl_string(text, i)
                continue
            if ch == "{":
                interp += 1
            elif ch == "}":
                interp -= 1
        i += 1
    return n


def _skip_heredoc(text: str, i: int) -> Optional[Tuple[str, int]]:
    """If a heredoc starts at ``i``, return (content, index past it)."""
    m = _HEREDOC_RE.match(text, i)
    if not m:
        return None
    marker = m.group(2)
    nl = text.find("\n", m.end())
    if nl < 0:
        return "", len(text)
    pos = nl + 1
    lines: List[str] = []
    while pos <= len(text):
        end = text.find("\n", pos)
        if end < 0:
            end = len(text)
        line = text[pos:end]
        if line.strip() == marker:
            return "\n".join(lines), min(end + 1, len(text))
        lines.append(line)
        if end >= len(text):
            break
        pos = end + 1
    return "\n".join(lines), len(text)


def _skip_comment(text: str, i: int) -> Optional[int]:
    if text.startswith("/*", i):
        end = text.find("*/", i + 2)
        return len(text) if end < 0 else end + 2
    if text.startswith("//", i) or text[i] == "#":
        end = text.find("\n", i)
        return len(text) if end < 0 else end
    return None


def _find_block_end(text: str, open_idx: int) -> int:
    """Index of the ``}`` matching the ``{`` at ``open_idx`` (-1 if none)."""
    depth = 0
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            i = _skip_hcl_string(text, i)
            continue
        if ch == "<":
            heredoc = _skip_heredoc(text, i)
            if heredoc is not None:
                i = heredoc[1]
                continue
        skipped = _skip_comment(text, i) if ch in "#/" else None
        if skipped is not None:
            i = skipped
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _scan_hcl_value(text: str, i: int) -> Tuple[str, int]:
    """Scan one attribute value; stop at depth-0 newline/comma."""
    start = i
    depth = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            i = _skip_hcl_string(text, i)
            continue
        if ch == "<" and depth == 0:
            heredoc = _skip_heredoc(text, i)
            if heredoc is not None and not text[start:i].strip():
                return text[start:heredoc[1]], heredoc[1]
        skipped = _skip_comment(text, i) if ch in "#/" else None
        if skipped is not None:
            i = skipped
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and ch in "\n,":
            break
        i += 1
    return text[start:i], i


def _split_top_level(text: str, sep: str = ",") -> List[str]:
    parts: List[str] = []
    depth = 0
    start = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            i = _skip_hcl_string(text, i)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == sep and depth == 0:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def _hcl_value(raw: str, _depth: int = 0) -> Any:
    """Convert an HCL value token to plain data; expressions stay strings."""
    text = raw.strip().rstrip(",").strip()
    if _depth > MAX_DEPTH or not text:
        return text[:512]
    if text.startswith("<<"):
        heredoc = _skip_heredoc(text, 0)
        if heredoc is not None:
            return heredoc[0][:4096]
    if len(text) >= 2 and text[0] == '"' and \
            _skip_hcl_string(text, 0) >= len(text):
        inner = text[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    if text == "true":
        return True
    if text == "false":
        return False
    if text == "null":
        return None
    if re.fullmatch(r"-?\d+", text):
        try:
            return int(text)
        except ValueError:
            return text
    if re.fullmatch(r"-?\d+\.\d+(?:[eE][+-]?\d+)?", text):
        try:
            return float(text)
        except ValueError:
            return text
    if text.startswith("[") and text.endswith("]"):
        return [_hcl_value(p, _depth + 1)
                for p in _split_top_level(text[1:-1])][:200]
    if text.startswith("{") and text.endswith("}"):
        attrs, _blocks = _parse_hcl_body(text[1:-1], _depth + 1)
        return attrs
    # Expression (var.x, function call, ternary, ...): keep as string.
    return " ".join(text.split())[:512]


def _parse_hcl_body(text: str, _depth: int = 0,
                    base_line: int = 1) -> Tuple[Dict[str, Any],
                                                  List[Dict[str, Any]]]:
    """Parse block-body items into (attributes, nested blocks).

    Nested blocks are ``{name, labels, attributes, blocks, line}``.
    ``base_line`` is the 1-based line of ``text[0]`` in the source.
    """
    attrs: Dict[str, Any] = {}
    blocks: List[Dict[str, Any]] = []
    if _depth > MAX_DEPTH:
        return attrs, blocks
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r\n,;":
            i += 1
            continue
        skipped = _skip_comment(text, i) if ch in "#/" else None
        if skipped is not None:
            i = skipped
            continue
        start = i
        if ch == '"':
            end = _skip_hcl_string(text, i)
            name = text[i + 1:max(i + 1, end - 1)]
            i = end
        else:
            m = _IDENT_RE.match(text, i)
            if not m:
                i += 1
                continue
            name = m.group(0)
            i = m.end()
        # lookahead past whitespace (not newlines for attribute check
        # is fine: HCL allows `name =\n value` rarely; accept it)
        j = i
        while j < n and text[j] in " \t":
            j += 1
        if j < n and text[j] == "=" and not text.startswith("==", j) \
                and not text.startswith("=>", j):
            raw, i = _scan_hcl_value(text, j + 1)
            if len(attrs) < 1000:
                attrs[name] = _hcl_value(raw, _depth)
            continue
        # block: labels then {
        labels: List[str] = []
        k = i
        opened = -1
        while k < n:
            while k < n and text[k] in " \t\r\n":
                k += 1
            if k >= n:
                break
            if text[k] == "{":
                opened = k
                break
            if text[k] == '"':
                end = _skip_hcl_string(text, k)
                labels.append(text[k + 1:max(k + 1, end - 1)])
                k = end
                continue
            m = _IDENT_RE.match(text, k)
            if m:
                labels.append(m.group(0))
                k = m.end()
                continue
            break
        if opened < 0:
            # stray token: skip to end of line
            nl = text.find("\n", start)
            i = n if nl < 0 else nl + 1
            continue
        end = _find_block_end(text, opened)
        if end < 0:
            end = n
        inner = text[opened + 1:end]
        inner_base = base_line + text.count("\n", 0, opened + 1)
        sub_attrs, sub_blocks = _parse_hcl_body(inner, _depth + 1,
                                                inner_base)
        if len(blocks) < 2000:
            blocks.append({
                "name": name, "labels": labels,
                "attributes": sub_attrs, "blocks": sub_blocks,
                "line": base_line + text.count("\n", 0, start),
            })
        i = end + 1 if end < n else n
    return attrs, blocks


def _block_attrs_with_nested(block: Dict[str, Any]) -> Dict[str, Any]:
    """Block attributes plus nested blocks folded in by name."""
    attrs = dict(block.get("attributes") or {})
    for sub in block.get("blocks") or []:
        value = _block_attrs_with_nested(sub)
        key = sub["name"]
        if key in attrs:
            existing = attrs[key]
            if isinstance(existing, list):
                existing.append(value)
            else:
                attrs[key] = [existing, value]
        else:
            attrs[key] = value
    return attrs


def _variable_entry(name: str, attrs: Dict[str, Any],
                    line: int) -> Dict[str, Any]:
    has_default = "default" in attrs
    default = attrs.get("default")
    return {
        "name": name, "line": line,
        "has_default": has_default,
        "default": "[redacted]" if _is_literal_secret(name, default)
                   else _redact_attrs(default),
        "default_secret_literal": _is_literal_secret(name, default),
        "sensitive": attrs.get("sensitive") is True,
        "type": str(attrs.get("type", ""))[:128],
    }


def _parse_hcl(text: str, source: str, fmt: str) -> IacParseResult:
    result = IacParseResult(format=fmt, source=source)
    _attrs, blocks = _parse_hcl_body(text)
    if fmt == "terraform_tfvars":
        result.variables = [
            _variable_entry(name, {"default": value}, _find_line(text, name))
            for name, value in list(_attrs.items())[:1000]]
        return result
    if text.strip() and not blocks and "resource" in text:
        result.errors.append(f"{source}: no HCL blocks parsed "
                             "(malformed or unsupported subset)")
    for block in blocks[:MAX_RESOURCES]:
        name, labels = block["name"], block["labels"]
        attrs = _block_attrs_with_nested(block)
        line = block["line"]
        if name in ("resource", "data") and len(labels) >= 2:
            result.resources.append(_resource(
                labels[0], labels[1], fmt, source, line, attrs,
                kind="data" if name == "data" else "resource"))
        elif name == "module" and labels:
            result.modules.append({
                "name": labels[0], "line": line,
                "source": attrs.get("source"),
                "version": attrs.get("version"),
                "attributes": _redact_attrs(attrs),
                "secret_literal_keys": _secret_literal_keys(attrs),
            })
        elif name == "variable" and labels:
            result.variables.append(_variable_entry(labels[0], attrs, line))
        elif name == "output" and labels:
            value = attrs.get("value")
            result.outputs.append({
                "name": labels[0], "line": line,
                "value": value if isinstance(value, str) else "",
                "sensitive": attrs.get("sensitive") is True,
                "secret_literal": _is_literal_secret(labels[0], value),
            })
        elif name == "provider" and labels:
            result.providers.append({
                "name": labels[0], "line": line,
                "attributes": _redact_attrs(attrs),
                "credential_keys": _secret_literal_keys(attrs),
            })
        elif name == "terraform":
            for sub in block.get("blocks") or []:
                if sub["name"] == "backend" and sub["labels"]:
                    sub_attrs = _block_attrs_with_nested(sub)
                    result.backends.append({
                        "type": sub["labels"][0], "line": sub["line"],
                        "attributes": _redact_attrs(sub_attrs),
                        "credential_keys":
                            _secret_literal_keys(sub_attrs),
                    })
            required = attrs.get("required_providers")
            if isinstance(required, dict):
                for pname, spec in list(required.items())[:200]:
                    if isinstance(spec, dict):
                        result.extra.setdefault(
                            "required_providers", []).append({
                                "name": pname, "line": line,
                                "source": spec.get("source"),
                                "version": spec.get("version")})
                    elif isinstance(spec, str):
                        result.extra.setdefault(
                            "required_providers", []).append({
                                "name": pname, "line": line,
                                "source": None, "version": spec})
        elif name == "locals":
            result.extra.setdefault("locals", []).append({
                "line": line, "attributes": _redact_attrs(attrs),
                "secret_literal_keys": _secret_literal_keys(attrs)})
    return result


# --------------------------------------------------------------------------
# JSON formats: Terraform JSON config / plan / state, CFN, ARM, Pulumi
# --------------------------------------------------------------------------

def _tf_json_resources(doc: Dict[str, Any], source: str,
                       result: IacParseResult) -> None:
    for kind in ("resource", "data"):
        section = doc.get(kind)
        if not isinstance(section, dict):
            continue
        for rtype, named in list(section.items())[:1000]:
            if not isinstance(named, dict):
                continue
            for rname, attrs in list(named.items())[:1000]:
                if len(result.resources) >= MAX_RESOURCES:
                    return
                result.resources.append(_resource(
                    str(rtype), str(rname), result.format, source, 0,
                    attrs if isinstance(attrs, dict) else {},
                    kind="data" if kind == "data" else "resource"))


def _parse_terraform_json(doc: Dict[str, Any], source: str) -> IacParseResult:
    result = IacParseResult(format="terraform_json", source=source)
    _tf_json_resources(doc, source, result)
    variables = doc.get("variable")
    if isinstance(variables, dict):
        for vname, attrs in list(variables.items())[:1000]:
            result.variables.append(_variable_entry(
                str(vname), attrs if isinstance(attrs, dict) else {}, 0))
    modules = doc.get("module")
    if isinstance(modules, dict):
        for mname, attrs in list(modules.items())[:1000]:
            attrs = attrs if isinstance(attrs, dict) else {}
            result.modules.append({
                "name": str(mname), "line": 0,
                "source": attrs.get("source"),
                "version": attrs.get("version"),
                "attributes": _redact_attrs(attrs),
                "secret_literal_keys": _secret_literal_keys(attrs)})
    providers = doc.get("provider")
    if isinstance(providers, dict):
        for pname, attrs in list(providers.items())[:200]:
            for entry in (attrs if isinstance(attrs, list) else [attrs]):
                entry = entry if isinstance(entry, dict) else {}
                result.providers.append({
                    "name": str(pname), "line": 0,
                    "attributes": _redact_attrs(entry),
                    "credential_keys": _secret_literal_keys(entry)})
    terraform = doc.get("terraform")
    if isinstance(terraform, dict):
        backend = terraform.get("backend")
        if isinstance(backend, dict):
            for btype, attrs in list(backend.items())[:50]:
                attrs = attrs if isinstance(attrs, dict) else {}
                result.backends.append({
                    "type": str(btype), "line": 0,
                    "attributes": _redact_attrs(attrs),
                    "credential_keys": _secret_literal_keys(attrs)})
        required = terraform.get("required_providers")
        if isinstance(required, dict):
            for pname, spec in list(required.items())[:200]:
                spec = spec if isinstance(spec, dict) else {}
                result.extra.setdefault("required_providers", []).append({
                    "name": str(pname), "line": 0,
                    "source": spec.get("source"),
                    "version": spec.get("version")})
    outputs = doc.get("output")
    if isinstance(outputs, dict):
        for oname, attrs in list(outputs.items())[:1000]:
            attrs = attrs if isinstance(attrs, dict) else {}
            value = attrs.get("value")
            result.outputs.append({
                "name": str(oname), "line": 0,
                "value": value if isinstance(value, str) else "",
                "sensitive": attrs.get("sensitive") is True,
                "secret_literal": _is_literal_secret(oname, value)})
    return result


def _plan_module_resources(module: Any, source: str,
                           result: IacParseResult, _depth: int = 0) -> None:
    if not isinstance(module, dict) or _depth > MAX_DEPTH:
        return
    for res in list(module.get("resources") or [])[:MAX_RESOURCES]:
        if not isinstance(res, dict) or len(result.resources) >= MAX_RESOURCES:
            continue
        result.resources.append(_resource(
            str(res.get("type", "")), str(res.get("name", "")),
            result.format, source, 0,
            res.get("values") if isinstance(res.get("values"), dict)
            else {},
            kind="data" if res.get("mode") == "data" else "resource"))
    for child in list(module.get("child_modules") or [])[:1000]:
        _plan_module_resources(child, source, result, _depth + 1)


def _change_summary(entries: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(entries, list):
        return out
    for entry in entries[:MAX_RESOURCES]:
        if not isinstance(entry, dict):
            continue
        change = entry.get("change") or {}
        actions = change.get("actions") if isinstance(change, dict) else []
        out.append({
            "address": str(entry.get("address", ""))[:256],
            "type": str(entry.get("type", "")),
            "name": str(entry.get("name", "")),
            "actions": [str(a) for a in actions][:8]
                       if isinstance(actions, list) else [],
            "after_secret_keys": _secret_literal_keys(
                change.get("after") if isinstance(change, dict) else None),
        })
    return out


def _parse_plan(doc: Dict[str, Any], source: str) -> IacParseResult:
    result = IacParseResult(format="terraform_plan", source=source)
    planned = doc.get("planned_values")
    if isinstance(planned, dict):
        _plan_module_resources(planned.get("root_module"), source, result)
        outputs = planned.get("outputs")
        if isinstance(outputs, dict):
            for oname, attrs in list(outputs.items())[:1000]:
                attrs = attrs if isinstance(attrs, dict) else {}
                result.outputs.append({
                    "name": str(oname), "line": 0, "value": "",
                    "sensitive": attrs.get("sensitive") is True,
                    "secret_literal": _is_literal_secret(
                        oname, attrs.get("value"))})
    result.extra["resource_changes"] = _change_summary(
        doc.get("resource_changes"))
    result.extra["resource_drift"] = _change_summary(
        doc.get("resource_drift"))
    variables = doc.get("variables")
    if isinstance(variables, dict):
        for vname, attrs in list(variables.items())[:1000]:
            attrs = attrs if isinstance(attrs, dict) else {}
            result.variables.append(_variable_entry(
                str(vname), {"default": attrs.get("value")}, 0))
    if not result.resources and result.extra["resource_changes"]:
        for change in result.extra["resource_changes"]:
            if change["type"] and len(result.resources) < MAX_RESOURCES:
                result.resources.append(_resource(
                    change["type"], change["name"], result.format,
                    source, 0, {}))
    return result


def _parse_state(doc: Dict[str, Any], source: str) -> IacParseResult:
    result = IacParseResult(format="terraform_state", source=source)
    for res in list(doc.get("resources") or [])[:MAX_RESOURCES]:
        if not isinstance(res, dict):
            continue
        instances = res.get("instances")
        if not isinstance(instances, list) or not instances:
            instances = [{}]
        for inst in instances[:100]:
            if len(result.resources) >= MAX_RESOURCES:
                break
            attrs = inst.get("attributes") if isinstance(inst, dict) \
                else {}
            result.resources.append(_resource(
                str(res.get("type", "")), str(res.get("name", "")),
                result.format, source, 0,
                attrs if isinstance(attrs, dict) else {},
                kind="data" if res.get("mode") == "data" else "resource"))
    outputs = doc.get("outputs")
    if isinstance(outputs, dict):
        for oname, attrs in list(outputs.items())[:1000]:
            attrs = attrs if isinstance(attrs, dict) else {}
            result.outputs.append({
                "name": str(oname), "line": 0, "value": "",
                "sensitive": attrs.get("sensitive") is True,
                "secret_literal": _is_literal_secret(
                    oname, attrs.get("value"))})
    return result


def _parameter_entry(name: str, spec: Dict[str, Any], fmt: str,
                     line: int) -> Dict[str, Any]:
    default = spec.get("Default", spec.get("defaultValue"))
    has_default = "Default" in spec or "defaultValue" in spec
    return {
        "name": name, "line": line, "format": fmt,
        "type": str(spec.get("Type", spec.get("type", "")))[:128],
        "has_default": has_default,
        "default": "[redacted]" if _is_literal_secret(name, default)
                   else _redact_attrs(default),
        "default_secret_literal": _is_literal_secret(name, default),
        "no_echo": spec.get("NoEcho") is True
                   or str(spec.get("type", "")).lower() == "securestring",
    }


def _parse_cloudformation(doc: Dict[str, Any], source: str,
                          text: str = "") -> IacParseResult:
    result = IacParseResult(format="cloudformation", source=source)
    params = doc.get("Parameters")
    if isinstance(params, dict):
        for pname, spec in list(params.items())[:1000]:
            if isinstance(spec, dict):
                result.parameters.append(_parameter_entry(
                    str(pname), spec, "cloudformation",
                    _find_line(text, str(pname))))
    resources = doc.get("Resources")
    if isinstance(resources, dict):
        for rname, spec in list(resources.items())[:MAX_RESOURCES]:
            if not isinstance(spec, dict):
                continue
            props = spec.get("Properties")
            attrs = dict(props) if isinstance(props, dict) else {}
            for key in ("DeletionPolicy", "UpdateReplacePolicy"):
                if key in spec:
                    attrs[key] = spec[key]
            result.resources.append(_resource(
                str(spec.get("Type", "")), str(rname), result.format,
                source, _find_line(text, str(rname)), attrs))
    return result


def _parse_arm(doc: Dict[str, Any], source: str,
               text: str = "") -> IacParseResult:
    result = IacParseResult(format="arm", source=source)
    params = doc.get("parameters")
    if isinstance(params, dict):
        for pname, spec in list(params.items())[:1000]:
            if isinstance(spec, dict):
                result.parameters.append(_parameter_entry(
                    str(pname), spec, "arm", _find_line(text, str(pname))))

    def walk(resources: Any, _depth: int = 0) -> None:
        if not isinstance(resources, list) or _depth > MAX_DEPTH:
            return
        for res in resources[:MAX_RESOURCES]:
            if not isinstance(res, dict) \
                    or len(result.resources) >= MAX_RESOURCES:
                continue
            props = res.get("properties")
            attrs = dict(props) if isinstance(props, dict) else {}
            result.resources.append(_resource(
                str(res.get("type", "")), str(res.get("name", "")),
                result.format, source,
                _find_line(text, str(res.get("name", ""))), attrs))
            walk(res.get("resources"), _depth + 1)

    walk(doc.get("resources"))
    return result


def _parse_pulumi_stack(doc: Dict[str, Any], source: str) -> IacParseResult:
    result = IacParseResult(format="pulumi_stack", source=source)
    deployment = doc.get("deployment") or {}
    resources = deployment.get("resources") \
        if isinstance(deployment, dict) else None
    for res in list(resources or [])[:MAX_RESOURCES]:
        if not isinstance(res, dict):
            continue
        rtype = str(res.get("type", ""))
        if rtype == "pulumi:pulumi:Stack" or not res.get("custom", True):
            continue
        urn = str(res.get("urn", ""))
        name = urn.rsplit("::", 1)[-1] if "::" in urn else urn
        attrs: Dict[str, Any] = {}
        for section in ("inputs", "outputs"):
            values = res.get(section)
            if isinstance(values, dict):
                attrs.update(values)
        result.resources.append(_resource(
            rtype, name, result.format, source, 0, attrs))
    return result


def _classify_json(doc: Any, source: str, text: str = ""
                   ) -> Optional[IacParseResult]:
    if not isinstance(doc, dict):
        return None
    base = os.path.basename(source).lower()
    deployment = doc.get("deployment")
    if isinstance(deployment, dict) and \
            isinstance(deployment.get("resources"), list):
        return _parse_pulumi_stack(doc, source)
    if any(k in doc for k in ("planned_values", "resource_changes",
                              "resource_drift")) or (
            "format_version" in doc and "terraform_version" in doc):
        return _parse_plan(doc, source)
    resources = doc.get("resources")
    if isinstance(resources, list) and (
            "terraform_version" in doc or "serial" in doc
            or "lineage" in doc or base.endswith((".tfstate",
                                                  ".tfstate.backup"))):
        return _parse_state(doc, source)
    if isinstance(doc.get("Resources"), dict) or \
            "AWSTemplateFormatVersion" in doc:
        return _parse_cloudformation(doc, source, text)
    schema = str(doc.get("$schema", ""))
    if "deploymentTemplate" in schema or (
            isinstance(resources, list) and resources and all(
                isinstance(r, dict) and "/" in str(r.get("type", ""))
                and "apiVersion" in r for r in resources[:5])):
        return _parse_arm(doc, source, text)
    if any(isinstance(doc.get(k), dict)
           for k in ("resource", "variable", "module", "provider",
                     "terraform", "output", "data")):
        return _parse_terraform_json(doc, source)
    if base.endswith(".tfvars.json"):
        result = IacParseResult(format="terraform_tfvars", source=source)
        result.variables = [
            _variable_entry(str(k), {"default": v}, 0)
            for k, v in list(doc.items())[:1000]]
        return result
    return None


# --------------------------------------------------------------------------
# YAML formats: CloudFormation, Ansible, Pulumi config
# --------------------------------------------------------------------------

_CFN_TAGS = {
    "Ref": "Ref", "Condition": "Condition", "Sub": "Fn::Sub",
    "GetAtt": "Fn::GetAtt", "ImportValue": "Fn::ImportValue",
    "Join": "Fn::Join", "Select": "Fn::Select", "Split": "Fn::Split",
    "FindInMap": "Fn::FindInMap", "Base64": "Fn::Base64",
    "Cidr": "Fn::Cidr", "GetAZs": "Fn::GetAZs", "If": "Fn::If",
    "Equals": "Fn::Equals", "And": "Fn::And", "Or": "Fn::Or",
    "Not": "Fn::Not", "Transform": "Fn::Transform",
}
_CFN_TAG_LINE_RE = re.compile(
    r"^(\s*(?:-\s+)?(?:[^:\n]+:\s+)?)!([A-Za-z]+)(\s+)(.+?)\s*$")
_CFN_TAG_BLOCK_RE = re.compile(
    r"^(\s*)(-\s+|[^:\n]+:\s+)!([A-Za-z]+)\s*([|>][-+]?)\s*$")


_CFN_INNER_TAG_RE = re.compile(
    r"([\[,])\s*!([A-Za-z]+)\s+([^\s,\]]+)")


def _cfn_inner_tags(line: str) -> str:
    """Rewrite intrinsic tags nested in flow sequences: [!Ref Env]."""
    def _sub(m: "re.Match[str]") -> str:
        tag = _CFN_TAGS.get(m.group(2))
        if tag is None:
            return m.group(0)
        return f'{m.group(1)} {{"{tag}": {json.dumps(m.group(3))}}}'
    return _CFN_INNER_TAG_RE.sub(_sub, line)


def _preprocess_yaml(text: str) -> str:
    """Rewrite CFN short-form tags / Ansible !vault to plain YAML data.

    The subset loader rejects unknown tags by design; these known,
    data-only tags are translated (``!Ref X`` -> ``{"Ref": "X"}``,
    ``!vault |`` -> a plain block scalar whose content still carries
    the ``$ANSIBLE_VAULT`` marker) so parsing stays safe.  A tagged
    block scalar (``ZipFile: !Sub |``) gains one mapping level, so
    its content lines are re-indented by two spaces to stay inside
    the block.
    """
    out: List[str] = []
    block_key_indent: Optional[int] = None
    for line in text.splitlines()[:MAX_LINES]:
        if block_key_indent is not None:
            indent = len(line) - len(line.lstrip(" "))
            if not line.strip() or indent > block_key_indent:
                out.append("  " + line if line.strip() else line)
                continue
            block_key_indent = None
        if "!vault" in line:
            line = re.sub(r"!vault\s*(?=[|>])", "", line)
            line = re.sub(r"!vault\s+", "", line)
            out.append(line)
            continue
        if "!unsafe" in line:
            out.append(line.replace("!unsafe ", ""))
            continue
        m = _CFN_TAG_BLOCK_RE.match(line)
        if m and m.group(3) in _CFN_TAGS:
            indent, prefix, tag, style = m.groups()
            key = _CFN_TAGS[tag]
            if prefix.strip() == "-":
                out.append(f"{indent}- {key}: {style}")
            else:
                out.append(f"{indent}{prefix.rstrip()}")
                out.append(f"{indent}  {key}: {style}")
            block_key_indent = len(indent)
            continue
        line = _cfn_inner_tags(line)
        m = _CFN_TAG_LINE_RE.match(line)
        if m and m.group(2) in _CFN_TAGS and "!" in line:
            prefix, tag, _sp, value = m.groups()
            if value[:1] not in "[{\"'0123456789" and \
                    value.lower() not in ("true", "false", "null"):
                value = json.dumps(value)
            out.append(f'{prefix}{{"{_CFN_TAGS[tag]}": {value}}}')
            continue
        # Unquoted Jinja at value start confuses flow-mapping parsing.
        m = re.match(r"^(\s*(?:-\s+)?[^:\n]+:\s+)(\{\{.*\}\})\s*$", line)
        if m and '"' not in m.group(2):
            out.append(f'{m.group(1)}"{m.group(2)}"')
            continue
        out.append(line)
    return "\n".join(out)


_ANSIBLE_RESERVED = {
    "name", "when", "register", "vars", "tags", "notify", "become",
    "become_user", "become_method", "ignore_errors", "changed_when",
    "failed_when", "loop", "with_items", "with_dict", "with_list",
    "environment", "args", "delegate_to", "run_once", "check_mode",
    "diff", "until", "retries", "delay", "block", "rescue", "always",
    "no_log", "connection", "remote_user", "gather_facts", "hosts",
    "roles", "tasks", "pre_tasks", "post_tasks", "handlers",
    "vars_files", "vars_prompt", "serial", "strategy", "any_errors_fatal",
    "force_handlers", "max_fail_percentage", "order", "collections",
    "module_defaults", "listen", "throttle", "timeout", "poll", "async",
}


def _ansible_tasks(task_list: Any, text: str,
                   out: List[Dict[str, Any]], _depth: int = 0) -> None:
    if not isinstance(task_list, list) or _depth > MAX_DEPTH:
        return
    for task in task_list[:1000]:
        if not isinstance(task, dict) or len(out) >= MAX_RESOURCES:
            continue
        for section in ("block", "rescue", "always"):
            if isinstance(task.get(section), list):
                _ansible_tasks(task[section], text, out, _depth + 1)
        module = ""
        args: Any = None
        for key, val in task.items():
            if str(key) not in _ANSIBLE_RESERVED:
                module, args = str(key), val
                break
        out.append({
            "name": str(task.get("name", ""))[:256],
            "module": module,
            "args": _redact_attrs(args),
            "args_secret_literal_keys": _secret_literal_keys(
                args if isinstance(args, dict) else {}),
            "vars_secret_literal_keys": _secret_literal_keys(
                task.get("vars") if isinstance(task.get("vars"), dict)
                else {}),
            "environment_secret_literal_keys": _secret_literal_keys(
                task.get("environment")
                if isinstance(task.get("environment"), dict) else {}),
            "no_log": task.get("no_log") is True,
            "line": _find_line(text, str(task.get("name", "")))
                    if task.get("name") else 0,
            # only the credential-pattern verdict and a redacted
            # command survive parsing; raw secrets never leave here
            "_shell_credentials": _shell_has_credentials(
                _ansible_command(module, args)),
            "_command_redacted": _redact_evidence(
                _ansible_command(module, args)),
        })


def _ansible_command(module: str, args: Any) -> str:
    short = module.rsplit(".", 1)[-1]
    if short not in ("shell", "command", "raw", "script"):
        return ""
    if isinstance(args, str):
        return args[:4096]
    if isinstance(args, dict):
        for key in ("cmd", "_raw_params", "free_form"):
            if isinstance(args.get(key), str):
                return args[key][:4096]
    return ""


def _parse_ansible(doc: Any, source: str, text: str) -> IacParseResult:
    result = IacParseResult(format="ansible_playbook", source=source)
    plays: List[Dict[str, Any]] = []
    if isinstance(doc, list):
        plays = [p for p in doc[:200] if isinstance(p, dict)]
    elif isinstance(doc, dict):
        plays = [doc]
    is_playbook = any(
        any(k in play for k in ("hosts", "tasks", "pre_tasks",
                                "post_tasks", "handlers", "roles"))
        for play in plays)
    if not is_playbook:
        # A bare task list (roles/<role>/tasks/main.yml shape).
        _ansible_tasks(doc if isinstance(doc, list) else [], text,
                       result.tasks)
        if result.tasks and any(t["module"] for t in result.tasks):
            result.extra["kind"] = "tasks"
            return result
        result.format = "ansible_vars"
        result.tasks = []
        if isinstance(doc, dict):
            result.extra["vars_secret_literal_keys"] = \
                _secret_literal_keys(doc)
            result.extra["vars_keys"] = [str(k) for k in
                                         list(doc)[:200]]
        return result
    result.extra["kind"] = "playbook"
    play_vars_keys: List[str] = []
    for play in plays:
        if isinstance(play.get("vars"), dict):
            play_vars_keys.extend(_secret_literal_keys(play["vars"]))
        for key in ("ansible_become_password", "become_password"):
            if _is_literal_secret(key, play.get(key)):
                play_vars_keys.append(key)
        for section in ("pre_tasks", "tasks", "post_tasks", "handlers"):
            _ansible_tasks(play.get(section), text, result.tasks)
    result.extra["vars_secret_literal_keys"] = play_vars_keys[:100]
    return result


def _parse_pulumi_config(doc: Dict[str, Any], source: str,
                         text: str) -> IacParseResult:
    result = IacParseResult(format="pulumi_config", source=source)
    config = doc.get("config")
    entries: List[Dict[str, Any]] = []
    if isinstance(config, dict):
        for key, value in list(config.items())[:1000]:
            short = str(key).rsplit(":", 1)[-1]
            encrypted = isinstance(value, dict) and "secure" in value
            entries.append({
                "key": str(key), "line": _find_line(text, str(key)),
                "encrypted": encrypted,
                "secret_literal": (not encrypted
                                   and _is_literal_secret(short, value)),
            })
    result.extra["config_entries"] = entries
    return result


def _classify_yaml(doc: Any, source: str, text: str
                   ) -> Optional[IacParseResult]:
    base = os.path.basename(source).lower()
    path = source.replace("\\", "/").lower()
    if isinstance(doc, dict) and (
            isinstance(doc.get("Resources"), dict)
            or "AWSTemplateFormatVersion" in doc):
        return _parse_cloudformation(doc, source, text)
    if isinstance(doc, dict) and isinstance(doc.get("config"), dict) \
            and (base.startswith("pulumi.") or any(
                ":" in str(k) for k in list(doc["config"])[:20])):
        return _parse_pulumi_config(doc, source, text)
    ansible_hint = (
        base in ("site.yml", "site.yaml", "playbook.yml", "playbook.yaml",
                 "main.yml", "main.yaml")
        or any(seg in path for seg in (
            "group_vars", "host_vars", "/roles/", "playbooks/", "ansible"))
        or base.startswith(("playbook", "site")))
    if isinstance(doc, list) and doc and all(
            isinstance(item, dict) for item in doc[:20]):
        if ansible_hint or any(
                any(k in item for k in ("hosts", "tasks", "roles"))
                for item in doc[:20] if isinstance(item, dict)):
            return _parse_ansible(doc, source, text)
    if isinstance(doc, dict) and (
            ansible_hint or any(k in doc for k in ("hosts", "tasks"))):
        return _parse_ansible(doc, source, text)
    return None


# --------------------------------------------------------------------------
# Public parser entry points
# --------------------------------------------------------------------------

def parse_iac(data: Any, source: str = "") -> IacParseResult:
    """Parse one provided IaC document into the normalized model.

    Accepted: raw text (HCL, YAML, JSON), bytes, or an already-parsed
    dict/list export.  Format is detected from content plus the
    ``source`` name hint.  Malformed input yields ``format`` possibly
    ``"unknown"`` with recorded ``errors``; this never raises on bad
    input and never evaluates expressions or unsafe YAML tags.
    """
    src = source or "provided"
    base = os.path.basename(src).lower()
    try:
        if isinstance(data, (dict, list)):
            result = _classify_json(data, src)
            if result is None:
                result = _classify_yaml(data, src, "")
            if result is None:
                result = IacParseResult(format="unknown", source=src)
            return result
        if isinstance(data, (bytes, bytearray)):
            data = bytes(data[:MAX_FILE_BYTES]).decode(
                "utf-8", errors="ignore")
        if not isinstance(data, str):
            return IacParseResult(
                format="unknown", source=src,
                errors=[f"{src}: unsupported iac input: "
                        f"{type(data).__name__}"])
        text = data[:MAX_FILE_BYTES]
        if not text.strip():
            return IacParseResult(format="unknown", source=src)
        if base.endswith(".tfvars"):
            return _parse_hcl(text, src, "terraform_tfvars")
        if base.endswith(".tf"):
            return _parse_hcl(text, src, "terraform_hcl")
        stripped = text.strip()
        if stripped[:1] in ("{", "["):
            try:
                doc = json.loads(stripped)
            except (ValueError, RecursionError) as exc:
                if base.endswith(".json") or base.endswith(".tfstate"):
                    return IacParseResult(
                        format="unknown", source=src,
                        errors=[redact_text(
                            f"{src}: JSON parse: {exc}", 300)])
                doc = None
            if doc is not None:
                result = _classify_json(doc, src, text)
                if result is not None:
                    return result
                return IacParseResult(format="unknown", source=src)
        # HCL without a .tf hint: block keywords at line start.
        if re.search(r"(?m)^\s*(?:resource|module|variable|provider|"
                     r"terraform|output|data)\s+\"", text):
            return _parse_hcl(text, src, "terraform_hcl")
        try:
            doc = load_yaml(_preprocess_yaml(text))
        except (YamlParseError, RecursionError) as exc:
            return IacParseResult(
                format="unknown", source=src,
                errors=[redact_text(f"{src}: YAML parse: {exc}", 300)])
        if doc is None:
            return IacParseResult(format="unknown", source=src)
        result = _classify_yaml(doc, src, text)
        if result is None:
            result = _classify_json(doc, src, text)
        if result is None:
            result = IacParseResult(format="unknown", source=src)
        return result
    except Exception as exc:  # parser must degrade, never crash a scan
        return IacParseResult(
            format="unknown", source=src,
            errors=[redact_text(f"{src}: iac parse: {exc}", 300)])


_RECOGNISED_SUFFIXES = (".tf", ".tf.json", ".tfvars", ".tfvars.json",
                        ".tfstate", ".tfstate.backup")
_PRUNE_DIRS = {".git", ".terraform", "node_modules", "venv", ".venv",
               "__pycache__", ".tox", "vendor", "target", "dist", "build"}


def _recognised(path: str) -> bool:
    name = os.path.basename(path).lower()
    parts = [p.lower() for p in path.replace("\\", "/").split("/")]
    if name.endswith(_RECOGNISED_SUFFIXES):
        return True
    if name.startswith("pulumi.") and name.endswith((".yaml", ".yml")):
        return True
    if name.endswith((".yaml", ".yml")):
        if any(seg in parts for seg in ("group_vars", "host_vars",
                                        "roles", "playbooks", "ansible")):
            return True
        return name.startswith(("template", "cloudformation", "site",
                                "playbook")) or "cloudformation" in name
    if name.endswith(".json"):
        return name.startswith((
            "template", "azuredeploy", "cloudformation", "tfplan",
            "pulumi", "arm_", "arm-")) or name in (
            "plan.json", "stack.json", "arm.json",
            "deploymenttemplate.json")
    return False


def _collect_paths(paths: Sequence[str]
                   ) -> Tuple[List[Tuple[str, bool]], List[str]]:
    """(file, discovered_in_tree) pairs plus errors; bounded walk."""
    files: List[Tuple[str, bool]] = []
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
                    d for d in dirs
                    if d not in _PRUNE_DIRS and not d.startswith(".")
                    and not os.path.islink(os.path.join(root, d)))
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    full = os.path.join(root, name)
                    if _recognised(full) and not os.path.islink(full):
                        files.append((full, True))
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append((path, False))
        else:
            errors.append(f"{path}: not found")
    return files, errors


def parse_iac_paths(paths: Sequence[str]) -> List[IacParseResult]:
    """Parse provided files/directories (bounded walk).

    Directories are walked for recognised IaC files only; an
    explicitly named file is always parsed.  Unreadable/missing paths
    come back as results with ``errors`` recorded.
    """
    files, errors = _collect_paths(paths)
    results: List[IacParseResult] = [
        IacParseResult(format="unknown", source="",
                       errors=[error]) for error in errors]
    for path, _discovered in files:
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                results.append(IacParseResult(
                    format="unknown", source=path,
                    errors=[f"{path}: skipped, exceeds size cap"]))
                continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            results.append(IacParseResult(
                format="unknown", source=path,
                errors=[f"{path}: {exc.strerror or exc}"]))
            continue
        results.append(parse_iac(text, source=path))
    return results


# --------------------------------------------------------------------------
# Thin lane checks
# --------------------------------------------------------------------------

_FORMAT_FAMILY = {
    "terraform_hcl": "terraform", "terraform_json": "terraform",
    "terraform_plan": "terraform", "terraform_state": "terraform",
    "terraform_tfvars": "terraform", "cloudformation": "cloudformation",
    "arm": "arm", "pulumi_stack": "pulumi", "pulumi_config": "pulumi",
    "ansible_playbook": "ansible", "ansible_vars": "ansible",
}


_COMMAND_CRED_RES = (
    (re.compile(r"(\bmysql\w*\b[^|;&]*\s-p)[^\s'\"]+"), r"\1[redacted]"),
    (re.compile(r"(?i)(\bcurl\b[^|;&]*(?:-u|--user)\s+[^:\s'\"]+:)"
                r"[^\s'\"]+"), r"\1[redacted]"),
    (re.compile(r"(?i)((?:--password|--token|--api-key)[= ]\s*)"
                r"[^\s'\"]+"), r"\1[redacted]"),
    (re.compile(r"(?i)(authorization:\s*bearer\s+)[^\s'\"]+"),
     r"\1[redacted]"),
)


def _redact_evidence(value: Any) -> str:
    """redact_text plus shell-command credential shapes it misses."""
    text = str(value or "")
    for pattern, repl in _COMMAND_CRED_RES:
        text = pattern.sub(repl, text)
    return redact_text(text)


def _finding(sev: Severity, family: str, check: str, title: str,
             description: str, *, evidence: str = "",
             confidence: str = "LIKELY", source: str = "",
             line_no: int = 0, asset_id: str = "",
             fmt: str = "") -> Finding:
    check_id = f"iac.{check}"
    metadata: Dict[str, Any] = {
        "tier": "observed", "mode_lane": CATEGORY, "check_id": check_id,
        "kind": check_id, "platform": family, "format": fmt,
        "source": source, "line": line_no, "asset_id": asset_id,
        "dedup_key": asset_id,
    }
    return Finding(severity=sev, category=CATEGORY, title=title,
                   description=description,
                   evidence=_redact_evidence(evidence),
                   file_path=source, line_number=line_no,
                   confidence=confidence, metadata=metadata,
                   tier="observed",
                   remediation=_REMEDIATION.get(family,
                                                _REMEDIATION["generic"]))


def _version_is_pinned(version: Any) -> bool:
    """Exact, pessimistic (~>), or upper-bounded constraint counts."""
    if not isinstance(version, str) or not version.strip():
        return False
    text = version.strip()
    if "~>" in text or "<" in text or text.startswith("="):
        return True
    if re.search(r"[><]", text):  # only a lower bound: floats upward
        return False
    return bool(re.search(r"\d", text))


def _module_unpinned(module: Dict[str, Any]) -> Optional[Tuple[Severity, str]]:
    source = module.get("source")
    if not isinstance(source, str) or not source.strip():
        return None
    src = source.strip()
    if src.startswith(("./", "../", "/")) or re.match(r"^[A-Za-z]:\\", src):
        return None  # local path module
    low = src.lower()
    is_git = ("git::" in low or ".git" in low or "github.com/" in low
              or "bitbucket.org/" in low or low.startswith("git@"))
    if is_git:
        ref = ""
        if "?" in src:
            query = parse_qs(urlsplit(src).query)
            ref = (query.get("ref") or [""])[0]
        if not ref:
            return Severity.HIGH, "git module source has no ref pin"
        if _SHA_RE.match(ref) or _SHORT_SHA_RE.match(ref) \
                or _TAG_REF_RE.match(ref):
            return None
        return Severity.HIGH, f"git module source pinned to floating ref '{ref}'"
    if low.startswith(("http://", "https://", "s3::", "gcs::", "hg::")):
        return Severity.MEDIUM, "archive/remote module source has no " \
                                "integrity pin"
    segments = [s for s in src.split("/") if s]
    if len(segments) in (3, 4) and all(
            re.fullmatch(r"[\w.-]+", s) for s in segments):
        if not _version_is_pinned(module.get("version")):
            return Severity.MEDIUM, "registry module has no pinned version"
        return None
    return None


_INSECURE_DEFAULTS = (
    (re.compile(r"(?i)public"), True, "defaults to public"),
    (re.compile(r"(?i)encrypt"), False, "defaults encryption off"),
    (re.compile(r"(?i)(?:verify|validate)[_-]?(?:ssl|tls|cert)"),
     False, "defaults TLS verification off"),
    (re.compile(r"(?i)insecure|allow[_-]?http(?!s)"), True,
     "defaults to insecure transport"),
)


def _insecure_default(name: str, default: Any,
                      secret_literal: bool) -> Optional[Tuple[Severity, str]]:
    if secret_literal:
        return Severity.HIGH, "secret-named variable has a literal default"
    if isinstance(default, str) and default.strip() in ("0.0.0.0/0", "::/0"):
        return Severity.MEDIUM, "variable defaults to a world-open CIDR"
    for pattern, bad_value, why in _INSECURE_DEFAULTS:
        if pattern.search(name) and default is bad_value:
            return Severity.MEDIUM, f"variable {why}"
    return None


_SHELL_CRED_RES = (
    re.compile(r"\{\{[^}]*?(?:password|passwd|secret|token|api[_-]?key|"
               r"credential)[^}]*?\}\}", re.I),
    re.compile(r"(?i)\b(?:PGPASSWORD|MYSQL_PWD|"
               r"[A-Z_]*(?:PASSWORD|TOKEN|SECRET|API_KEY))\s*=\s*"
               r"(?!\$|\{\{)[^\s'\"]+"),
    re.compile(r"(?i)(?:--password|--token|--api-key)[= ]\s*"
               r"(?!\$)[^\s'\"]+"),
    re.compile(r"\bmysql\w*\b[^|;&]*\s-p[^\s'\"]+"),
    re.compile(r"(?i)\bcurl\b[^|;&]*(?:-u|--user)\s+[^:\s'\"]+:[^\s'\"]+"),
    re.compile(r"(?i)authorization:\s*bearer\s+(?!\$|\{\{)[^\s'\"]+"),
)


def _shell_has_credentials(command: str) -> bool:
    return bool(command) and any(p.search(command)
                                 for p in _SHELL_CRED_RES)


def _analyze_parsed(parsed: IacParseResult,
                    discovered: bool = False) -> List[Finding]:
    findings: List[Finding] = []
    fmt = parsed.format
    family = _FORMAT_FAMILY.get(fmt, "generic")
    source = parsed.source

    def add(sev, check, title, desc, **kw):
        findings.append(_finding(sev, family, check, title, desc,
                                 source=source, fmt=fmt, **kw))

    # --- state exposure / secrets in state-like data -------------------
    if fmt == "terraform_state" and discovered:
        add(Severity.MEDIUM, "state_file_exposure",
            "Terraform state file present in provided tree",
            "A .tfstate file sits in the scanned tree; state contains "
            "resource attributes (often secrets) and should live only "
            "in an encrypted, locked remote backend, never in a repo. "
            "Absence-style finding: an intentional export may explain it.",
            evidence=os.path.basename(source), confidence="POSSIBLE",
            asset_id="terraform:state:file")
    state_like = fmt in ("terraform_state", "terraform_plan",
                         "pulumi_stack")
    for res in parsed.resources:
        keys = res.get("secret_literal_keys") or []
        if not keys:
            continue
        if state_like:
            add(Severity.HIGH, "state_secrets_present",
                f"Secret values present in provided {family} state/plan "
                f"data ({res['type']}.{res['name']})",
                "Literal secret attribute values are stored in the "
                f"provided data at {', '.join(keys[:5])} (values "
                "redacted). Anyone with this file has the secrets; "
                "rotate them and keep state/exports access-controlled.",
                evidence=f"{res['asset_id']} keys: {', '.join(keys[:5])}",
                line_no=res["line"], asset_id=res["asset_id"])
        elif fmt in ("terraform_hcl", "terraform_json",
                     "cloudformation", "arm"):
            add(Severity.HIGH, "hardcoded_resource_secret",
                f"Hardcoded secret in resource definition "
                f"({res['type']}.{res['name']})",
                "A literal secret value is written into the resource "
                f"definition at {', '.join(keys[:5])} (value redacted). "
                "Pass it via a sensitive variable/parameter or secret "
                "manager reference and rotate the exposed value.",
                evidence=f"{res['asset_id']} keys: {', '.join(keys[:5])}",
                line_no=res["line"], asset_id=res["asset_id"])
    if state_like:
        for output in parsed.outputs:
            if output.get("secret_literal"):
                add(Severity.HIGH, "state_secrets_present",
                    f"Secret output value in provided state/plan data "
                    f"({output['name']})",
                    "A secret-named output carries a literal value in "
                    "the provided data (value redacted).",
                    evidence=f"output {output['name']}: [redacted]",
                    asset_id=f"terraform:output:{output['name']}")
    for change in parsed.extra.get("resource_changes") or []:
        if change.get("after_secret_keys"):
            asset = (f"{_provider_for(change['type'], fmt)}:"
                     f"{change['type']}:{change['name']}")
            add(Severity.HIGH, "state_secrets_present",
                f"Secret values in plan change data ({change['address']})",
                "The planned change carries literal secret values at "
                f"{', '.join(change['after_secret_keys'][:5])} (values "
                "redacted); treat plan files as secret-bearing.",
                evidence=f"{change['address']} keys: "
                         f"{', '.join(change['after_secret_keys'][:5])}",
                asset_id=asset)

    # --- backend encryption / locking / credentials ---------------------
    for backend in parsed.backends:
        btype = backend["type"].lower()
        attrs = backend["attributes"]
        asset = f"terraform:backend:{btype}"
        if backend.get("credential_keys"):
            add(Severity.HIGH, "provider_credentials_hardcoded",
                f"Hardcoded credentials in {btype} backend block",
                "Backend access credentials are literal values in the "
                "configuration (values redacted); use environment/"
                "instance credentials and rotate the exposed values.",
                evidence=f"backend {btype} keys: "
                         f"{', '.join(backend['credential_keys'][:5])}",
                line_no=backend["line"], asset_id=asset)
        if btype == "s3":
            if attrs.get("encrypt") is not True \
                    and not attrs.get("kms_key_id"):
                add(Severity.MEDIUM, "backend_encryption_absent",
                    "S3 backend without encryption enabled",
                    "The s3 backend sets neither encrypt = true nor a "
                    "kms_key_id, so state (with any secrets in it) may "
                    "be stored unencrypted. Bucket default encryption "
                    "outside this file may cover it.",
                    evidence="backend \"s3\" { ... }",
                    confidence="POSSIBLE", line_no=backend["line"],
                    asset_id=asset)
            if not attrs.get("dynamodb_table") \
                    and attrs.get("use_lockfile") is not True:
                add(Severity.MEDIUM, "backend_locking_absent",
                    "S3 backend without state locking",
                    "The s3 backend configures neither dynamodb_table "
                    "nor use_lockfile, so concurrent applies can corrupt "
                    "state. Locking configured elsewhere may cover it.",
                    evidence="backend \"s3\" { ... }",
                    confidence="POSSIBLE", line_no=backend["line"],
                    asset_id=asset)
        elif btype == "local":
            add(Severity.LOW, "backend_encryption_absent",
                "Local backend: state stored unencrypted on disk",
                "The local backend keeps state as a plaintext file; "
                "anyone with the file has every secret in state. Use "
                "an encrypted, locked remote backend for shared work.",
                evidence="backend \"local\" { ... }",
                confidence="POSSIBLE", line_no=backend["line"],
                asset_id=asset)
            add(Severity.LOW, "backend_locking_absent",
                "Local backend: no shared state locking",
                "The local backend has no cross-operator locking, so "
                "concurrent applies can corrupt state.",
                evidence="backend \"local\" { ... }",
                confidence="POSSIBLE", line_no=backend["line"],
                asset_id=asset)
        # gcs/azurerm/remote/consul/etc. provide native encryption
        # and/or locking; absence of explicit flags is not flagged.

    # --- provider credentials / version pinning -------------------------
    for provider in parsed.providers:
        if provider.get("credential_keys"):
            keys = provider["credential_keys"]
            sev = Severity.CRITICAL if len(keys) >= 2 else Severity.HIGH
            add(sev, "provider_credentials_hardcoded",
                f"Hardcoded credentials in provider block "
                f"({provider['name']})",
                "Provider credentials are literal values in the "
                f"configuration at {', '.join(keys[:5])} (values "
                "redacted). Use environment/instance/workload identity "
                "credentials and rotate the exposed values.",
                evidence=f"provider \"{provider['name']}\" keys: "
                         f"{', '.join(keys[:5])}",
                line_no=provider["line"],
                asset_id=f"terraform:provider:{provider['name']}")
    for required in parsed.extra.get("required_providers") or []:
        if not _version_is_pinned(required.get("version")):
            add(Severity.MEDIUM, "provider_version_unpinned",
                f"Provider version not pinned ({required['name']})",
                "required_providers sets no version constraint (or only "
                "a lower bound), so provider upgrades land unreviewed. "
                "Pin with ~> or an exact version and commit the lock file.",
                evidence=f"required_providers {required['name']}",
                line_no=required["line"],
                asset_id=f"terraform:provider:{required['name']}")

    # --- module pinning / module secret args -----------------------------
    for module in parsed.modules:
        unpinned = _module_unpinned(module)
        if unpinned:
            sev, why = unpinned
            add(sev, "module_source_unpinned",
                f"Module source not pinned ({module['name']})",
                f"The module source is unpinned: {why}. Unpinned modules "
                "execute whatever the source contains at init time with "
                "the operator's cloud credentials.",
                evidence=f"module \"{module['name']}\" source = "
                         f"{module.get('source')}",
                line_no=module["line"],
                asset_id=f"terraform:module:{module['name']}")
        if module.get("secret_literal_keys"):
            add(Severity.HIGH, "hardcoded_resource_secret",
                f"Hardcoded secret passed to module ({module['name']})",
                "A literal secret value is passed as a module argument "
                f"at {', '.join(module['secret_literal_keys'][:5])} "
                "(value redacted).",
                evidence=f"module \"{module['name']}\" keys: "
                         f"{', '.join(module['secret_literal_keys'][:5])}",
                line_no=module["line"],
                asset_id=f"terraform:module:{module['name']}")
    for locals_entry in parsed.extra.get("locals") or []:
        if locals_entry.get("secret_literal_keys"):
            add(Severity.HIGH, "hardcoded_resource_secret",
                "Hardcoded secret in locals block",
                "A literal secret value is defined in locals at "
                f"{', '.join(locals_entry['secret_literal_keys'][:5])} "
                "(value redacted).",
                evidence="locals keys: "
                         f"{', '.join(locals_entry['secret_literal_keys'][:5])}",
                line_no=locals_entry["line"],
                asset_id="terraform:locals:locals")

    # --- variable / parameter defaults -----------------------------------
    for variable in parsed.variables:
        if not variable.get("has_default"):
            continue
        if fmt == "terraform_tfvars":
            if variable.get("default_secret_literal"):
                add(Severity.HIGH, "hardcoded_resource_secret",
                    f"Plaintext secret in tfvars ({variable['name']})",
                    "A secret value is stored in plaintext in the "
                    "tfvars file (value redacted); inject it via "
                    "environment/secret manager and keep tfvars with "
                    "secrets out of version control.",
                    evidence=f"{variable['name']} = [redacted]",
                    line_no=variable["line"],
                    asset_id=f"terraform:variable:{variable['name']}")
            continue
        if fmt == "terraform_plan":
            continue  # plan variable values are state-like, handled above
        insecure = _insecure_default(
            variable["name"], variable.get("default"),
            bool(variable.get("default_secret_literal")))
        if insecure:
            sev, why = insecure
            add(sev, "insecure_variable_default",
                f"Insecure variable default ({variable['name']})",
                f"The variable {why}; defaults are what gets deployed "
                "when nobody overrides them.",
                evidence=f"variable \"{variable['name']}\" default",
                confidence="POSSIBLE" if sev == Severity.MEDIUM
                           else "LIKELY",
                line_no=variable["line"],
                asset_id=f"terraform:variable:{variable['name']}")
    for param in parsed.parameters:
        asset = f"{family}:parameter:{param['name']}"
        if param.get("has_default"):
            insecure = _insecure_default(
                param["name"], param.get("default"),
                bool(param.get("default_secret_literal")))
            if insecure:
                sev, why = insecure
                add(sev, "insecure_variable_default",
                    f"Insecure parameter default ({param['name']})",
                    f"The parameter {why}; defaults are what gets "
                    "deployed when nobody overrides them.",
                    evidence=f"parameter {param['name']} default",
                    confidence="POSSIBLE" if sev == Severity.MEDIUM
                               else "LIKELY",
                    line_no=param["line"], asset_id=asset)
        if _is_secret_key(param["name"]) and not param.get("no_echo") \
                and "securestring" not in param["type"].lower():
            add(Severity.MEDIUM, "parameter_secret_not_protected",
                f"Secret parameter not protected ({param['name']})",
                "A secret-named parameter is declared without NoEcho "
                "(CloudFormation) / securestring (ARM), so its value "
                "can surface in console/API responses and logs.",
                evidence=f"parameter {param['name']} type "
                         f"{param['type'] or 'String'}",
                confidence="POSSIBLE", line_no=param["line"],
                asset_id=asset)

    # --- prevent_destroy / DeletionPolicy absence (INFO) ------------------
    for res in parsed.resources:
        if res.get("kind") != "resource":
            continue
        attrs = res["attributes"]
        if fmt in ("terraform_hcl", "terraform_json") \
                and res["type"] in _TF_DATA_TYPES:
            lifecycle = attrs.get("lifecycle")
            prevented = isinstance(lifecycle, dict) and \
                lifecycle.get("prevent_destroy") is True
            if not prevented:
                add(Severity.INFO, "prevent_destroy_absent",
                    f"No prevent_destroy on data resource "
                    f"({res['type']}.{res['name']})",
                    "A data-bearing resource has no lifecycle "
                    "prevent_destroy guard in the provided definition; "
                    "an accidental destroy/replace would delete its "
                    "data. Informational: the guard may be deliberate "
                    "to omit, and it only blocks Terraform-driven "
                    "destroy.",
                    evidence=res["asset_id"],
                    confidence="POSSIBLE", line_no=res["line"],
                    asset_id=res["asset_id"])
        elif fmt == "cloudformation" and res["type"] in _CFN_DATA_TYPES:
            if attrs.get("DeletionPolicy") not in ("Retain", "Snapshot"):
                add(Severity.INFO, "prevent_destroy_absent",
                    f"No DeletionPolicy Retain/Snapshot on data resource "
                    f"({res['type']} {res['name']})",
                    "A data-bearing resource has no DeletionPolicy: "
                    "Retain/Snapshot in the provided template, so stack "
                    "deletion deletes its data. Informational.",
                    evidence=res["asset_id"],
                    confidence="POSSIBLE", line_no=res["line"],
                    asset_id=res["asset_id"])

    # --- plan drift / destructive changes ---------------------------------
    for drift in parsed.extra.get("resource_drift") or []:
        asset = (f"{_provider_for(drift['type'], fmt)}:{drift['type']}:"
                 f"{drift['name']}")
        add(Severity.MEDIUM, "plan_drift_evidence",
            f"Drift evidence in plan ({drift['address']})",
            "The provided plan records resource drift: live state "
            "differs from the last applied state (out-of-band change "
            "or unmanaged dependency). Reconcile before applying.",
            evidence=f"{drift['address']} actions: "
                     f"{', '.join(drift['actions']) or 'drift'}",
            asset_id=asset)
    for change in parsed.extra.get("resource_changes") or []:
        if "delete" in change["actions"]:
            asset = (f"{_provider_for(change['type'], fmt)}:"
                     f"{change['type']}:{change['name']}")
            replace = "create" in change["actions"]
            add(Severity.HIGH, "plan_destructive_change",
                f"Plan {'replaces' if replace else 'destroys'} "
                f"{change['address']}",
                "The provided plan "
                + ("replaces (delete + create) this resource; for "
                   "data-bearing resources that means data loss unless "
                   "migrated." if replace else
                   "destroys this resource."),
                evidence=f"{change['address']} actions: "
                         f"{', '.join(change['actions'])}",
                asset_id=asset)

    # --- sensitive outputs --------------------------------------------------
    if fmt in ("terraform_hcl", "terraform_json"):
        for output in parsed.outputs:
            value = output.get("value") or ""
            secret_ref = bool(re.search(
                r"(?i)\.(?:password|passwd|secret|token|api[_-]?key|"
                r"private[_-]?key)\b", value))
            if (secret_ref or _is_secret_key(output["name"])) \
                    and not output.get("sensitive"):
                add(Severity.MEDIUM, "sensitive_output_not_marked",
                    f"Secret output not marked sensitive "
                    f"({output['name']})",
                    "An output exposing a secret value is not marked "
                    "sensitive = true, so it prints in plan/apply logs "
                    "and CI output.",
                    evidence=f"output \"{output['name']}\"",
                    line_no=output["line"],
                    asset_id=f"terraform:output:{output['name']}")

    # --- Ansible --------------------------------------------------------------
    if family == "ansible":
        for key in parsed.extra.get("vars_secret_literal_keys") or []:
            add(Severity.HIGH, "ansible_plaintext_secret",
                f"Plaintext secret in Ansible vars ({key})",
                "A secret value is stored in plaintext (no Ansible "
                "Vault encryption or external lookup) at "
                f"{key} (value redacted). Encrypt it with Vault or "
                "fetch it from a secret manager, and rotate it.",
                evidence=f"{key}: [redacted]",
                asset_id=f"ansible:var:{key}")
        for task in parsed.tasks:
            for key in (task.get("vars_secret_literal_keys") or []) + \
                    (task.get("environment_secret_literal_keys") or []) + \
                    (task.get("args_secret_literal_keys") or []):
                add(Severity.HIGH, "ansible_plaintext_secret",
                    f"Plaintext secret in Ansible task "
                    f"({task['name'] or task['module']})",
                    "A secret value is written in plaintext in the "
                    f"task at {key} (value redacted); use Vault or an "
                    "external lookup and rotate it.",
                    evidence=f"task {task['name'] or task['module']} "
                             f"{key}: [redacted]",
                    line_no=task["line"],
                    asset_id=f"ansible:task:{task['name'] or task['module']}")
            if task.get("_shell_credentials"):
                add(Severity.HIGH, "ansible_shell_with_credentials",
                    f"Credentials in Ansible shell task "
                    f"({task['name'] or task['module']})",
                    "A shell/command task embeds credentials in the "
                    "command line, where they are visible in process "
                    "lists, logs and history and break idempotency "
                    "checks. Pass secrets via environment with no_log "
                    "or a dedicated module instead.",
                    evidence=task.get("_command_redacted", ""),
                    line_no=task["line"],
                    asset_id=f"ansible:task:{task['name'] or task['module']}")

    # --- Pulumi config ---------------------------------------------------------
    for entry in parsed.extra.get("config_entries") or []:
        if entry.get("secret_literal"):
            add(Severity.HIGH, "pulumi_plaintext_config_secret",
                f"Plaintext secret in Pulumi stack config "
                f"({entry['key']})",
                "A secret config value is stored in plaintext in the "
                "stack config file (value redacted) instead of as an "
                "encrypted `secure:` value. Re-set it with "
                "`pulumi config set --secret` and rotate it.",
                evidence=f"{entry['key']}: [redacted]",
                line_no=entry["line"],
                asset_id=f"pulumi:config:{entry['key']}")

    return findings


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class IacAnalysis:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    resources: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "resources": self.resources,
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": str(getattr(f.confidence, "value",
                                           f.confidence)),
                 "tier": f.tier, "metadata": f.metadata}
                for f in self.findings],
        }

    def to_scan_result(self, scanner_name: str = "iac") -> ScanResult:
        return ScanResult(
            scanner_name=scanner_name,
            description="IaC analysis of provided Terraform/"
                        "CloudFormation/ARM/Pulumi/Ansible definitions, "
                        "plan/state and stack data (offline; observed "
                        "tier, absence findings POSSIBLE)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "resources": self.resources})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("check_id"), f.file_path,
               f.metadata.get("asset_id"), f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out[:MAX_FINDINGS]


def _finalize(findings: List[Finding], sources: List[str],
              errors: List[str], files: int,
              resources: List[Dict[str, Any]],
              formats: List[str]) -> IacAnalysis:
    unique = _dedupe(findings)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("check_id")),
                               f.file_path, f.line_number))
    unique = unique[:MAX_FINDINGS]
    summary = {
        "files": files,
        "sources": list(sources),
        "resources": len(resources),
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_check_id": dict(Counter(
            str(f.metadata.get("check_id")) for f in unique)),
        "by_format": dict(Counter(formats)),
        "by_tier": dict(Counter(f.tier for f in unique)),
        "checks_catalog": list(CHECK_IDS),
        "checks_total": len(CHECK_IDS),
    }
    return IacAnalysis(findings=unique, summary=summary, errors=errors,
                       sources=sources, resources=resources)


def discover_iac_corpus(corpus, *, events=()):
    """Corpus discovery over stack snapshots + activity
    aggregates (app.iac_diff, corpus-seeded offline, provided
    data only, no backend/registry/cloud contact)."""
    from .iac_diff import discover_iac_corpus as _d
    return _d(corpus, events=events)


def analyze_iac_differential(baseline, current):
    """Snapshot differential between two IaC corpora
    (app.iac_diff)."""
    from .iac_diff import analyze_iac_differential as _d
    return _d(baseline, current)


discover_stack_corpus = discover_iac_corpus
analyze_stack_differential = analyze_iac_differential

_CORPUS_KEYS = ("iac_corpus", "stack_corpus",
                "iac_snapshots", "stack_snapshots")
_AGGREGATE_KEYS = ("iac_activity_aggregates",
                   "activity_aggregates")
_BASELINE_KEYS = ("iac_baseline_snapshot", "baseline_snapshot")
_CURRENT_KEYS = ("iac_current_snapshot", "current_snapshot")


def analyze_iac(data: Any, source: str = "",
                discovered: bool = False, *,
                iac_corpus: Any = None,
                iac_activity_aggregates: Any = None,
                iac_baseline_snapshot: Any = None,
                iac_current_snapshot: Any = None) -> IacAnalysis:
    """Analyse one provided IaC document / export.

    ``discovered`` marks a file found inside a scanned tree (vs
    explicitly provided); it enables the state-file-exposure check.
    Wave 36 bundle keys (``iac_corpus``,
    ``iac_activity_aggregates``,
    ``iac_baseline_snapshot``/``iac_current_snapshot``, or
    matching kwargs) route to corpus discovery/differential
    additively; corpus keys are consumed, never parsed as a
    definition.
    """
    src = source or "provided"
    bundle = dict(data) if isinstance(data, dict) else {}
    corpus = iac_corpus
    aggregates = iac_activity_aggregates
    baseline = iac_baseline_snapshot
    current = iac_current_snapshot
    for key in _CORPUS_KEYS:
        if corpus is None and bundle.get(key):
            corpus = bundle.pop(key)
        else:
            bundle.pop(key, None)
    for key in _AGGREGATE_KEYS:
        if aggregates is None and bundle.get(key):
            aggregates = bundle.pop(key)
        else:
            bundle.pop(key, None)
    for key in _BASELINE_KEYS:
        if baseline is None and bundle.get(key) is not None:
            baseline = bundle.pop(key)
        else:
            bundle.pop(key, None)
    for key in _CURRENT_KEYS:
        if current is None and bundle.get(key) is not None:
            current = bundle.pop(key)
        else:
            bundle.pop(key, None)
    remaining = bundle if isinstance(data, dict) else data
    if isinstance(remaining, str) and not remaining.strip() \
            and not corpus and baseline is None:
        return _finalize([], [src], [], files=0, resources=[],
                         formats=[])
    if isinstance(remaining, dict) and not remaining \
            and (corpus or baseline is not None):
        result = _finalize([], [src], [], files=0, resources=[],
                           formats=[])
    else:
        parsed = parse_iac(remaining, source=src)
        findings = _analyze_parsed(parsed, discovered=discovered)
        result = _finalize(findings, [src], list(parsed.errors),
                           files=1,
                           resources=list(parsed.resources),
                           formats=[parsed.format])
    extra = []
    if corpus:
        findings, discovery = discover_iac_corpus(
            corpus, events=aggregates or ())
        extra.extend(findings)
        result.summary["discovery"] = discovery
    if baseline is not None and current is not None:
        findings, differential = analyze_iac_differential(
            baseline, current)
        extra.extend(findings)
        result.summary["differential"] = differential
    if extra:
        result.findings = _dedupe(result.findings + extra)
        result.findings.sort(
            key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                           str(f.metadata.get("check_id")),
                           f.file_path, f.line_number))
        result.summary["findings"] = len(result.findings)
        result.summary["by_severity"] = dict(Counter(
            f.severity.value for f in result.findings))
        result.summary["by_check_id"] = dict(Counter(
            str(f.metadata.get("check_id"))
            for f in result.findings))
        result.summary["by_tier"] = dict(Counter(
            f.tier for f in result.findings))
    return result


def analyze_iac_paths(paths: Sequence[str]) -> IacAnalysis:
    """Analyse provided files/directories (bounded walk).

    Directories are walked for recognised IaC files only
    (``*.tf``, ``*.tf.json``, ``*.tfvars``, ``*.tfstate``,
    ``Pulumi.*.yaml``, CloudFormation/Ansible YAML in the usual
    locations, ARM/plan/stack JSON by name); an explicitly named
    file is always analysed.  State files discovered in a tree are
    flagged as exposure; explicitly provided state is only checked
    for secrets.  Unreadable/missing paths are recorded in ``errors``.
    """
    files, errors = _collect_paths(paths)
    findings: List[Finding] = []
    sources: List[str] = []
    resources: List[Dict[str, Any]] = []
    formats: List[str] = []
    analysed = 0
    seen_files = set()
    for path, discovered in files:
        if path in seen_files:
            continue
        seen_files.add(path)
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                errors.append(f"{path}: skipped, exceeds size cap")
                continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append(f"{path}: {exc.strerror or exc}")
            continue
        sources.append(path)
        analysed += 1
        parsed = parse_iac(text, source=path)
        formats.append(parsed.format)
        errors.extend(parsed.errors)
        resources.extend(parsed.resources[:MAX_RESOURCES])
        findings.extend(_analyze_parsed(parsed, discovered=discovered))
    return _finalize(findings, sources, errors, files=analysed,
                     resources=resources[:MAX_RESOURCES],
                     formats=formats)


class IacScanner:
    """Scanner wrapper (same shape as the cicd_pipeline lane)."""

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "iac"

    @property
    def description(self) -> str:
        return ("IaC analysis of provided Terraform/CloudFormation/"
                "ARM/Pulumi/Ansible definitions, plan/state and stack "
                "data (offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "iac_paths", []) or [])
        if not paths:
            result = ScanResult(scanner_name="iac",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_iac_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
