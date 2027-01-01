"""Offline cloud posture analyzer for AWS, Azure, and GCP.

Evaluates operator-provided configuration snapshots, IAM policies, storage
configurations, metadata-service settings, and IaC files (JSON, YAML,
CloudFormation, ARM, Terraform HCL and Terraform plan JSON) without making
any network or cloud API calls.  Beyond presence checks it models
effective access from the provided data: IAM wildcard-pattern expansion
and condition strength, permission-boundary/SCP interplay, PassRole and
service-account impersonation chains, security-group/NSG/firewall
world-open rules (with earlier-deny shadowing), S3 Public-Access-Block
neutralization, and logging guardrails (only claimed when that section
was provided).  All findings use ``tier="observed"`` -- provided data is
never VERIFIED -- and redact sensitive material (private keys, SAS
signatures, access key secrets, user-data/plan secrets) before storing
evidence.

Wave 29 adds offline corpus discovery + snapshot differential over
cloud account/tenant snapshots and activity/audit aggregates
(``app.cloud_diff``); aggregates are provided data, never
VERIFIED, discovery is corpus-seeded offline and no cloud API is
called and no credential is used.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import json
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .models import Finding, ScanResult, Severity
from .templates.yaml_loader import YamlParseError, load_yaml

# ---------------------------------------------------------------------------
# Helpers & redaction
# ---------------------------------------------------------------------------

_CLOUD_FILE_EXTS = (".json", ".yaml", ".yml", ".tf", ".tfvars")
_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_FINDINGS = 5000
_MAX_LIST = 10000

_SENSITIVE_QUERY_RE = re.compile(r"(?i)([?&](?:sig|signature|token|sas|key)=)([^&\s'\"]+)")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_AWS_SECRET_KEY_RE = re.compile(
    r"(?i)(aws_secret_access_key\s*[:=]\s*['\"]?)([A-Za-z0-9/+=]{20,})"
)
_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:password|passwd|pwd|secret|token|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|credential|"
    r"session[_-]?key)[\"']?\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;\"\]}]+)")


def _redact_value(value: str) -> str:
    text = str(value or "")
    if not text:
        return "[redacted]"
    digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"[redacted sha256:{digest} len={len(text)}]"


def _sanitize_evidence(text: str, limit: int = 400) -> str:
    clean = str(text or "")
    clean = _PEM_RE.sub(lambda m: _redact_value(m.group(0)), clean)
    clean = _SENSITIVE_QUERY_RE.sub(lambda m: m.group(1) + _redact_value(m.group(2)), clean)
    clean = _AWS_SECRET_KEY_RE.sub(lambda m: m.group(1) + _redact_value(m.group(2)), clean)
    clean = _SECRET_KV_RE.sub(lambda m: m.group(1) + _redact_value(m.group(2)), clean)
    return clean[:limit]


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value[:_MAX_LIST]
    if isinstance(value, tuple):
        return list(value)[:_MAX_LIST]
    return [value]


def _as_str_list(value: Any) -> List[str]:
    return [str(v) for v in _as_list(value) if v is not None]


def _bool_value(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes", "enabled", "required"):
            return True
        if low in ("false", "0", "no", "disabled", "optional"):
            return False
    return None


def _cloud_finding(
    findings: List[Finding],
    *,
    provider: str,
    check_id: str,
    severity: Severity,
    title: str,
    description: str,
    resource: str = "",
    evidence: str = "",
    remediation: str = "",
    cwe: str = "CWE-276",
    file_path: str = "",
    confidence: str = "LIKELY",
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    meta: Dict[str, Any] = {
        "tier": "observed",
        "mode_lane": "cloud",
        "provider": provider,
        "check_id": check_id,
        "resource": resource,
        "cwe": cwe,
    }
    if extra:
        meta.update(extra)
    if len(findings) >= _MAX_FINDINGS:
        return
    findings.append(
        Finding(
            severity=severity,
            category="cloud",
            title=title,
            description=description,
            evidence=_sanitize_evidence(evidence),
            file_path=file_path,
            remediation=remediation,
            confidence=confidence,
            metadata=meta,
            tier="observed",
        )
    )


def _check_kill_switch(ctx: Any, action: str = "cloud_posture") -> None:
    ks = getattr(ctx, "kill_switch", None)
    if ks is not None:
        ks.check(action)


def _audit(ctx: Any, detail: str, decision: str = "executed") -> None:
    audit = getattr(ctx, "audit", None)
    if audit is not None:
        audit.record(
            "cloud_posture",
            mode=getattr(ctx, "mode", ""),
            decision=decision,
            detail=detail,
            decider=getattr(ctx, "decider", "operator") or "operator",
        )


def _load_structured(path: Path) -> Any:
    if path.stat().st_size > _MAX_FILE_BYTES:
        raise ValueError(f"cloud input exceeds {_MAX_FILE_BYTES} bytes")
    text = path.read_text(encoding="utf-8", errors="ignore")
    suffix = path.suffix.lower()
    if suffix == ".json":
        return json.loads(text)
    if suffix in (".yaml", ".yml"):
        return load_yaml(text)
    return None


def load_cloud_input(path: str) -> Dict[str, Any]:
    """Load structured cloud posture input from JSON or YAML file."""
    if not path:
        return {}
    data = _load_structured(Path(path))
    return data if isinstance(data, dict) else {}


# ---------------------------------------------------------------------------
# AWS checks
# ---------------------------------------------------------------------------

_AWS_PRIVESC_ACTIONS = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:addusertogroup",
    "iam:updateassumerolepolicy",
    "iam:passrole",
    "sts:assumerole",
    "lambda:updatefunctioncode",
}

_AWS_PASSROLE_CONSUMERS = frozenset({
    "lambda:createfunction", "ec2:runinstances",
    "cloudformation:createstack", "cloudformation:updatestack",
    "ecs:runtask", "ecs:registertaskdefinition", "ecs:createservice",
    "glue:createdevendpoint", "glue:createjob", "codebuild:startbuild",
    "sagemaker:createnotebookinstance", "sagemaker:createtrainingjob",
    "datapipeline:createpipeline", "elasticmapreduce:runjobflow",
    "states:createstatemachine", "batch:submitjob",
})

_AWS_SECRET_ACTIONS = (
    "secretsmanager:getsecretvalue",
    "ssm:getparameter",
    "ssm:getparameters",
    "ssm:getparametersbypath",
    "kms:decrypt",
    "kms:reencrypt",
)

_AWS_HIGH_RISK_SERVICES = frozenset({"iam", "sts", "kms", "s3", "ec2", "lambda", "organizations", "secretsmanager"})

_AWS_PUBLIC_ACL_URIS = (
    "http://acs.amazonaws.com/groups/global/allusers",
    "http://acs.amazonaws.com/groups/global/authenticatedusers",
)

_AWS_ACCOUNT_ARN_RE = re.compile(r"arn:aws[a-z-]*:iam::(\d{12}):")
_AWS_STRONG_TRUST_CONDS = (
    "sts:externalid",
    "aws:principalorgid",
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:principalaccount",
)

_AWS_STRONG_BUCKET_CONDS = _AWS_STRONG_TRUST_CONDS + (
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceip",
)


_AWS_BROAD_RESOURCE_TAILS = (
    "role/*", "user/*", "group/*", "policy/*", "key/*", "table/*",
    "function:*", "secret:*", "bucket/*",
)


def _is_broad_resource(resource: str) -> bool:
    """True for '*', any-account ARNs, and all-of-a-kind ARN tails.

    ``arn:aws:s3:::app/*`` (one bucket's objects) is scoped, while
    ``arn:aws:iam::111122223333:role/*`` (every role) is broad.
    """
    rs = str(resource or "").strip()
    if rs in ("*", "*:*"):
        return True
    if rs.endswith(":*") and rs.count(":") <= 2:
        return True
    parts = rs.split(":", 5)
    if len(parts) == 6 and parts[0] == "arn":
        _arn, _partition, _service, _region, account, tail = parts
        if account == "*":
            return True
        tail_low = tail.lower()
        if tail_low in ("*", "*/*") or tail_low.endswith(":*"):
            return True
        if any(tail_low == t or tail_low.endswith("/" + t)
               for t in _AWS_BROAD_RESOURCE_TAILS):
            return True
        if _service == "s3" and tail_low.split("/")[0] in ("*", ""):
            return True
        return False
    return rs.endswith("/*") and rs.count(":") <= 2


def _is_wildcard_resource(resources: Sequence[str]) -> bool:
    return any(_is_broad_resource(r) for r in resources)


def _aws_has_strong_trust_condition(condition: Any) -> bool:
    return _aws_condition_strength(condition)[0] == "strong"


def _aws_has_strong_bucket_condition(condition: Any) -> bool:
    return _aws_condition_strength(condition)[0] == "strong"


def _aws_principal_is_wildcard(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for vals in principal.values():
            for v in _as_str_list(vals):
                if v.strip() == "*":
                    return True
    return False


# ---------------------------------------------------------------------------
# Shared depth helpers: condition strength, action patterns, network rules,
# config-secret scanning.  All analysis is over provided data only.
# ---------------------------------------------------------------------------

_AWS_STRONG_COND_KEYS = frozenset({
    "sts:externalid", "aws:principalorgid", "aws:sourcearn",
    "aws:sourceaccount", "aws:principalaccount", "aws:principalarn",
    "aws:sourcevpc", "aws:sourcevpce", "kms:viaservice",
    "iam:passedtoservice", "aws:principalorgpaths",
})


def _condition_entries(condition: Any) -> List[Tuple[str, str, List[str]]]:
    """Flatten an IAM Condition block to (operator, key, values) rows."""
    rows: List[Tuple[str, str, List[str]]] = []
    if not isinstance(condition, dict):
        return rows
    for operator, kv in list(condition.items())[:32]:
        if not isinstance(kv, dict):
            continue
        for key, vals in list(kv.items())[:32]:
            rows.append((str(operator).lower(), str(key).lower(),
                         [str(v) for v in _as_list(vals)][:16]))
    return rows


def _aws_condition_strength(condition: Any) -> Tuple[str, List[str]]:
    """Classify an Allow-statement condition: strong / partial / weak / none.

    A condition that names a strong key but with a world-open value
    (``aws:SourceIp: 0.0.0.0/0``, ``aws:PrincipalOrgID: "*"``) narrows
    nothing and must not suppress or downgrade a finding.
    """
    rows = _condition_entries(condition)
    if not rows:
        return "none", []
    weak: List[str] = []
    strong = False
    for operator, key, values in rows:
        lowered = [v.strip().lower() for v in values]
        if key in ("aws:sourceip", "aws:sourceipv6") or key.endswith(":sourceip"):
            if any(v in ("0.0.0.0/0", "::/0", "*", "0.0.0.0", "::")
                   for v in lowered):
                weak.append(f"{key}={values}")
            elif lowered:
                strong = True
            continue
        if key == "aws:multifactorauthpresent":
            if any(v in ("true", "1") for v in lowered) and "not" not in operator:
                strong = True
            elif any(v in ("false", "0") for v in lowered):
                weak.append("aws:MultiFactorAuthPresent=false on Allow")
            continue
        if key in _AWS_STRONG_COND_KEYS or key.startswith("kms:encryptioncontext"):
            if any(v in ("*", "*:*", "") or v.startswith("arn:aws")
                   and ":*:" in v for v in lowered):
                weak.append(f"{key}={values}")
            elif lowered and "not" not in operator:
                strong = True
            continue
        if key.endswith(":sub") or key in ("aws:username", "aws:principaltype"):
            if any(v in ("*", "*:*") or v.endswith("/*:*") or v.endswith(":*")
                   for v in lowered):
                weak.append(f"{key}={values}")
            elif lowered:
                strong = True
    if strong:
        return "strong", weak
    if weak:
        return "weak", weak
    return "partial", weak


def _aws_action_pattern_hits(patterns: Sequence[str],
                             catalog: Iterable[str]) -> Dict[str, List[str]]:
    """Map action patterns (incl. mid-string wildcards) to catalog matches."""
    hits: Dict[str, List[str]] = {}
    catalog_list = sorted(catalog)
    for pattern in patterns:
        matched = [a for a in catalog_list
                   if fnmatch.fnmatchcase(a, pattern)]
        if matched:
            hits[pattern] = matched[:6]
    return hits


_PLACEHOLDER_VALUE_RE = re.compile(
    r"(?i)^(?:\$\{.*\}|\{\{.*\}\}|<[^>]*>|change[_-]?me|example|placeholder|"
    r"x{3,}|\*{3,}|null|none|true|false|vault:.*|arn:aws:secretsmanager:.*|"
    r"os\.environ.*|process\.env.*|%[a-z_]+%|\$\(.*\))$")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)([\w-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|auth[_-]?token|client[_-]?secret))"
    r"\s*[:=]\s*['\"]?([^\s'\";,]{8,})")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._\-]{16,})")
_AWS_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")


def _is_placeholder_secret(value: str) -> bool:
    return bool(_PLACEHOLDER_VALUE_RE.match(str(value or "").strip()))


def _scan_config_secrets(text: Any) -> List[str]:
    """Labels of secret material embedded in provided config text.

    Returns only labels (never values) so evidence cannot leak secrets.
    Placeholder references (``${VAR}``, ``CHANGE_ME``, Secrets Manager ARNs)
    are ignored.
    """
    body = str(text or "")[:200_000]
    labels: List[str] = []
    if _PEM_RE.search(body):
        labels.append("private-key PEM")
    if _AWS_KEY_ID_RE.search(body):
        labels.append("AWS access key id")
    if _AWS_SECRET_KEY_RE.search(body):
        labels.append("aws_secret_access_key")
    for m in _SECRET_ASSIGN_RE.finditer(body):
        if not _is_placeholder_secret(m.group(2)):
            labels.append(f"{m.group(1).lower()} assignment")
            break
    for m in _BEARER_RE.finditer(body):
        if not _is_placeholder_secret(m.group(1)):
            labels.append("Bearer token")
            break
    return labels


def _secret_env_keys(variables: Any) -> List[str]:
    """Env-var names whose provided values look like embedded secrets."""
    if not isinstance(variables, dict):
        return []
    keys: List[str] = []
    for key, value in list(variables.items())[:256]:
        val = str(value or "")
        secretish_name = bool(re.search(
            r"(?i)password|passwd|secret|token|api[_-]?key|private[_-]?key|"
            r"credential", str(key)))
        if len(val) >= 8 and not _is_placeholder_secret(val) and (
                secretish_name or _AWS_KEY_ID_RE.search(val)
                or _PEM_RE.search(val)):
            keys.append(str(key))
    return keys


# --- network exposure (SG / NSG / firewall share one rule model) -----------

_SENSITIVE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    111: "RPC", 135: "RPC", 137: "NetBIOS", 139: "NetBIOS", 445: "SMB",
    1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 2375: "Docker",
    2379: "etcd", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 5986: "WinRM", 6379: "Redis",
    6443: "Kubernetes API", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}
_WORLD_SOURCES = frozenset({
    "0.0.0.0/0", "::/0", "*", "internet", "any", "0.0.0.0", "::",
    "0.0.0.0/0,::/0",
})


def _is_world_source(source: Any) -> bool:
    return str(source or "").strip().lower() in _WORLD_SOURCES


def _parse_port_ranges(raw: Any) -> List[Tuple[int, int]]:
    """Parse '22', '1024-65535', '*', 22, ['80','443'] into (lo, hi) ranges."""
    ranges: List[Tuple[int, int]] = []
    for item in _as_list(raw)[:64]:
        text = str(item).strip()
        if text in ("*", "all", ""):
            ranges.append((0, 65535))
            continue
        m = re.fullmatch(r"(\d{1,5})(?:\s*[-:]\s*(\d{1,5}))?", text)
        if m:
            lo = int(m.group(1))
            hi = int(m.group(2)) if m.group(2) else lo
            ranges.append((min(lo, hi), max(lo, hi)))
    return ranges


def _rule_covers(deny: Dict[str, Any], allow: Dict[str, Any]) -> bool:
    """True when an earlier-priority deny rule covers an allow rule."""
    if deny.get("priority") is None or allow.get("priority") is None:
        return False
    if deny["priority"] >= allow["priority"]:
        return False
    if not any(_is_world_source(s) for s in deny.get("sources", [])):
        return False
    deny_proto = str(deny.get("protocol", "")).lower()
    allow_proto = str(allow.get("protocol", "")).lower()
    if deny_proto not in ("*", "all", "-1", "") and deny_proto != allow_proto:
        return False
    for lo, hi in allow.get("ports", []):
        if not any(dlo <= lo and hi <= dhi
                   for dlo, dhi in deny.get("ports", [])):
            return False
    return bool(allow.get("ports"))


def _analyze_world_open_rules(
    findings: List[Finding], *, provider: str, prefix: str, resource: str,
    rules: List[Dict[str, Any]], file_path: str = "",
) -> None:
    """Flag world-open inbound allow rules not shadowed by an earlier deny.

    ``rules`` rows: {access, protocol, ports:[(lo,hi)], sources, priority}.
    Public web ports (80/443 only) are treated as intentional.
    """
    denies = [r for r in rules if str(r.get("access", "")).lower() == "deny"]
    for rule in rules[:512]:
        if str(rule.get("access", "allow")).lower() != "allow":
            continue
        if not any(_is_world_source(s) for s in rule.get("sources", [])):
            continue
        if any(_rule_covers(d, rule) for d in denies):
            continue
        protocol = str(rule.get("protocol", "")).strip().lower()
        ports: List[Tuple[int, int]] = rule.get("ports") or [(0, 65535)]
        all_proto = protocol in ("-1", "all", "*", "")
        width = max((hi - lo + 1) for lo, hi in ports)
        sensitive = sorted(
            p for p in _SENSITIVE_PORTS
            if any(lo <= p <= hi for lo, hi in ports))
        web_only = all(lo == hi and lo in (80, 443) for lo, hi in ports)
        port_text = ",".join(
            str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ports[:8])
        if all_proto or width >= 10000:
            check, severity = f"{prefix}_wide", Severity.CRITICAL
            detail = "all protocols/ports" if all_proto else f"ports {port_text}"
        elif width >= 1000 and not [p for p in sensitive
                                    if p not in (8080, 8443, 53, 25)]:
            check, severity = f"{prefix}_wide", Severity.HIGH
            detail = f"wide port range {port_text}"
        elif sensitive:
            check, severity = f"{prefix}_sensitive", Severity.HIGH
            detail = ("sensitive port(s) " + ", ".join(
                f"{p}/{_SENSITIVE_PORTS[p]}" for p in sensitive[:8]))
        elif width >= 1000:
            check, severity = f"{prefix}_wide", Severity.HIGH
            detail = f"wide port range {port_text}"
        elif web_only:
            continue
        else:
            check, severity = prefix, Severity.MEDIUM
            detail = f"port(s) {port_text}"
        _cloud_finding(
            findings, provider=provider, check_id=check, severity=severity,
            title=f"{provider.upper()} network rule open to the world "
                  f"({detail}): {resource}",
            description=(
                f"'{resource}' allows inbound {protocol or 'all'} traffic "
                f"from a world source (0.0.0.0/0, ::/0, Internet or *) to "
                f"{detail}, based on the provided rule set."),
            resource=resource,
            evidence=f"protocol={protocol or 'all'} ports={port_text} "
                     f"sources={rule.get('sources', [])[:4]}",
            remediation="Restrict source ranges to trusted networks, a VPN/"
                        "bastion, or a referenced security group; never "
                        "expose admin/database ports to the internet.",
            cwe="CWE-284", file_path=file_path,
        )


def _analyze_aws_iam_policy(
    findings: List[Finding],
    doc: Any,
    resource_name: str,
    file_path: str = "",
) -> None:
    if not isinstance(doc, dict):
        return
    statements = _as_list(doc.get("Statement"))
    # An unconditional explicit Deny of every action on every resource
    # negates the whole policy (explicit deny wins in IAM evaluation),
    # so Allow statements in it grant nothing -- flagging them would be
    # a false positive on a deliberately locked-down policy.
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).strip().lower() != "deny":
            continue
        deny_actions = [a.lower() for a in _as_str_list(stmt.get("Action"))]
        deny_resources = _as_str_list(stmt.get("Resource"))
        if any(a in ("*", "*:*") for a in deny_actions) \
                and _is_wildcard_resource(deny_resources) \
                and not stmt.get("Condition"):
            return
    passrole_unscoped = False
    passrole_consumers: List[str] = []
    for idx, stmt in enumerate(statements):
        if not isinstance(stmt, dict):
            continue
        effect = str(stmt.get("Effect", "")).strip().lower()
        # Explicit Deny statements narrow access and must never be flagged.
        if effect != "allow":
            continue
        actions = [a.lower() for a in _as_str_list(stmt.get("Action"))]
        not_actions = [a.lower() for a in _as_str_list(stmt.get("NotAction"))]
        resources = _as_str_list(stmt.get("Resource"))
        not_resources = _as_str_list(stmt.get("NotResource"))
        condition = stmt.get("Condition")
        has_cond = isinstance(condition, dict) and bool(condition)
        cond_strength, cond_weak = _aws_condition_strength(condition)
        broad_res = _is_wildcard_resource(resources) or not resources
        # PassRole chain material is collected across statements: the
        # escalation needs PassRole plus a service that runs code as the
        # passed role, neither of which is damning alone when scoped.
        if _aws_action_pattern_hits(actions, {"iam:passrole"}):
            passed_to = any(
                key == "iam:passedtoservice"
                for _op, key, _vals in _condition_entries(condition))
            if broad_res or not passed_to:
                passrole_unscoped = True
        passrole_consumers.extend(
            _aws_action_pattern_hits(actions, _AWS_PASSROLE_CONSUMERS))
        sid = str(stmt.get("Sid") or f"stmt-{idx}")

        if not_actions and (broad_res or not resources):
            _cloud_finding(
                findings,
                provider="aws",
                check_id="aws.iam.not_action_allow",
                severity=Severity.HIGH,
                title=f"AWS IAM policy uses Allow with NotAction: {resource_name}",
                description=(
                    f"Statement '{sid}' allows all actions except a denylist on broad resources, "
                    "which often grants unintended administrative permissions as services evolve."
                ),
                resource=resource_name,
                evidence=f"NotAction={not_actions} Resource={resources or ['*']}",
                remediation="Replace NotAction with explicit least-privilege Action allowlists.",
                cwe="CWE-269",
                file_path=file_path,
            )

        if not_resources:
            _cloud_finding(
                findings,
                provider="aws",
                check_id="aws.iam.not_resource_allow",
                severity=Severity.HIGH,
                title=f"AWS IAM policy uses Allow with NotResource: {resource_name}",
                description=(
                    f"Statement '{sid}' grants permissions to every resource except listed exclusions."
                ),
                resource=resource_name,
                evidence=f"Action={actions} NotResource={not_resources}",
                remediation="Replace NotResource with explicit Resource ARNs.",
                cwe="CWE-269",
                file_path=file_path,
            )

        if any(a in ("*", "*:*") for a in actions) and broad_res:
            _cloud_finding(
                findings,
                provider="aws",
                check_id="aws.iam.wildcard_admin",
                severity=(Severity.HIGH if cond_strength in ("strong", "partial")
                          else Severity.CRITICAL),
                title=f"AWS IAM wildcard admin policy: {resource_name}",
                description=(
                    f"Statement '{sid}' grants Action '*' on Resource '*'"
                    + (" (with a narrowing condition)."
                       if cond_strength in ("strong", "partial")
                       else " without an effective narrowing condition.")
                ),
                resource=resource_name,
                evidence=f"Effect=Allow Action=* Resource={resources}",
                remediation="Scope actions and resources to the minimum required ARNs.",
                cwe="CWE-269",
                file_path=file_path,
            )
            if cond_strength == "weak":
                _cloud_finding(
                    findings, provider="aws",
                    check_id="aws.iam.ineffective_condition",
                    severity=Severity.HIGH,
                    title=f"AWS IAM condition narrows nothing: {resource_name}",
                    description=(
                        f"Statement '{sid}' carries condition(s) "
                        f"{cond_weak} that look restrictive but admit "
                        "everyone (world-open source or '*' value), so the "
                        "grant above is effectively unconditional."),
                    resource=resource_name,
                    evidence=f"Condition={json.dumps(condition)[:240]}",
                    remediation="Use a specific source range, org id, "
                                "external id or MFA-present condition.",
                    cwe="CWE-863", file_path=file_path,
                )
            continue

        if broad_res:
            svc_wildcards = [
                a for a in actions
                if a.endswith(":*") and a.split(":", 1)[0] in _AWS_HIGH_RISK_SERVICES
            ]
            if svc_wildcards:
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.iam.privilege_escalation",
                    severity=Severity.HIGH,
                    title=f"AWS IAM broad service wildcard on '*': {resource_name}",
                    description=(
                        f"Statement '{sid}' grants full access to high-risk service(s) "
                        f"{', '.join(svc_wildcards)} across Resource '*'."
                    ),
                    resource=resource_name,
                    evidence=f"Action={svc_wildcards} Resource={resources}",
                    remediation="Replace service wildcards with specific actions and resource ARNs.",
                    cwe="CWE-269",
                    file_path=file_path,
                )

            privesc_map = _aws_action_pattern_hits(
                [a for a in actions if not a.endswith(":*")],
                _AWS_PRIVESC_ACTIONS)
            privesc_hits = sorted(privesc_map)
            if privesc_hits:
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.iam.privilege_escalation",
                    severity=Severity.HIGH,
                    title=f"AWS IAM privilege-escalation action on '*': {resource_name}",
                    description=(
                        f"Statement '{sid}' permits privilege-escalation action(s) "
                        f"{', '.join(sorted(set(privesc_hits)))} on a broad resource"
                        + (" (wildcard patterns expand to "
                           + ", ".join(sorted({m for v in privesc_map.values()
                                               for m in v})[:6]) + ")."
                           if any("*" in a for a in privesc_hits) else ".")
                    ),
                    resource=resource_name,
                    evidence=f"Action={privesc_hits} Resource={resources}",
                    remediation="Restrict IAM/STS/PassRole/Lambda permissions to specific target ARNs and conditions.",
                    cwe="CWE-269",
                    file_path=file_path,
                )

            secret_hits = sorted(_aws_action_pattern_hits(
                actions, set(_AWS_SECRET_ACTIONS)))
            if secret_hits and cond_strength != "strong":
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.iam.unscoped_secret_access",
                    severity=Severity.MEDIUM,
                    title=f"AWS IAM unscoped secret/KMS access: {resource_name}",
                    description=(
                        f"Statement '{sid}' allows reading secrets or decrypting data across Resource '*' "
                        "without a narrowing condition."
                    ),
                    resource=resource_name,
                    evidence=f"Action={secret_hits} Resource={resources}",
                    remediation="Scope secret/KMS actions to explicit secret/key ARNs and add encryption context conditions.",
                    cwe="CWE-732",
                    file_path=file_path,
                )

    if passrole_unscoped and passrole_consumers:
        _cloud_finding(
            findings, provider="aws", check_id="aws.iam.passrole_chain",
            severity=Severity.HIGH,
            title=f"AWS IAM PassRole escalation chain: {resource_name}",
            description=(
                "Policy combines iam:PassRole (broad resource or no "
                "iam:PassedToService condition) with "
                f"{', '.join(sorted(set(passrole_consumers))[:4])}, letting "
                "the holder run code as a more privileged role."),
            resource=resource_name,
            evidence=f"PassRole + {sorted(set(passrole_consumers))[:4]}",
            remediation="Scope PassRole to specific role ARNs and require "
                        "iam:PassedToService for the intended service only.",
            cwe="CWE-269", file_path=file_path,
        )


def _analyze_aws_trust_policy(
    findings: List[Finding],
    doc: Any,
    role_name: str,
    account_id: str = "",
    file_path: str = "",
) -> None:
    if not isinstance(doc, dict):
        return
    for idx, stmt in enumerate(_as_list(doc.get("Statement"))):
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).strip().lower() != "allow":
            continue
        principal = stmt.get("Principal")
        condition = stmt.get("Condition")
        actions = [a.lower() for a in _as_str_list(stmt.get("Action"))]
        sid = str(stmt.get("Sid") or f"trust-{idx}")

        if _aws_principal_is_wildcard(principal) and not _aws_has_strong_trust_condition(condition):
            _cloud_finding(
                findings,
                provider="aws",
                check_id="aws.iam.trust_wildcard_principal",
                severity=Severity.CRITICAL,
                title=f"AWS IAM role trust allows wildcard principal: {role_name}",
                description=(
                    f"Trust statement '{sid}' allows any principal to assume role '{role_name}' "
                    "without a restrictive org/source/external-id condition."
                ),
                resource=role_name,
                evidence=json.dumps({"Principal": principal, "Action": actions}),
                remediation="Restrict Principal to explicit AWS accounts/roles/services and require conditions.",
                cwe="CWE-284",
                file_path=file_path,
            )
            continue

        if isinstance(principal, dict):
            aws_principals = _as_str_list(principal.get("AWS"))
            for p_str in aws_principals:
                m = _AWS_ACCOUNT_ARN_RE.search(p_str)
                ext_acct = m.group(1) if m else (p_str if re.fullmatch(r"\d{12}", p_str.strip()) else "")
                if ext_acct and account_id and ext_acct != str(account_id):
                    if not _aws_has_strong_trust_condition(condition):
                        _cloud_finding(
                            findings,
                            provider="aws",
                            check_id="aws.iam.trust_cross_account_no_external_id",
                            severity=Severity.HIGH,
                            title=f"AWS cross-account role trust without ExternalId: {role_name}",
                            description=(
                                f"Role '{role_name}' trusts external account {ext_acct} without "
                                "sts:ExternalId, aws:PrincipalOrgID, or aws:SourceArn/SourceAccount."
                            ),
                            resource=role_name,
                            evidence=json.dumps({"Principal": p_str, "Condition": condition}),
                            remediation="Add sts:ExternalId or aws:PrincipalOrgID conditions to mitigate confused-deputy risks.",
                            cwe="CWE-346",
                            file_path=file_path,
                        )

            federated = _as_str_list(principal.get("Federated"))
            if federated:
                cond_text = json.dumps(condition or {}).lower()
                if not cond_text or ":sub" not in cond_text or re.search(r"repo:[^\"']*/\*:\*", cond_text) or '":sub": "*"' in cond_text:
                    _cloud_finding(
                        findings,
                        provider="aws",
                        check_id="aws.iam.trust_federated_unrestricted",
                        severity=Severity.HIGH,
                        title=f"AWS federated OIDC trust overly broad: {role_name}",
                        description=(
                            f"Federated trust on role '{role_name}' lacks a tightly scoped subject (:sub) condition."
                        ),
                        resource=role_name,
                        evidence=json.dumps({"Federated": federated, "Condition": condition}),
                        remediation="Constrain OIDC :sub claims to specific repositories, branches, or environments.",
                        cwe="CWE-284",
                        file_path=file_path,
                    )


def _s3_policy_denies_insecure_transport(policy: Any) -> bool:
    if not isinstance(policy, dict):
        return False
    for stmt in _as_list(policy.get("Statement")):
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).strip().lower() != "deny":
            continue
        cond = json.dumps(stmt.get("Condition") or {}).lower()
        if re.search(r'"aws:securetransport"\s*:\s*(?:"false"|false\b)', cond):
            return True
    return False


def _analyze_aws_s3_bucket(
    findings: List[Finding],
    bucket: Dict[str, Any],
    file_path: str = "",
    account_id: str = "",
) -> None:
    name = str(bucket.get("name") or bucket.get("bucket") or "unnamed-bucket")
    pab = bucket.get("public_access_block") or bucket.get("PublicAccessBlockConfiguration")
    pab_keys = (
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    )
    # Interplay: RestrictPublicBuckets neutralizes an existing public
    # policy and IgnorePublicAcls neutralizes public ACLs.  The grant is
    # then latent (one PAB change from live), not currently exploitable,
    # so severity drops instead of claiming public exposure.
    restrict_public = isinstance(pab, dict) and _bool_value(
        pab.get("RestrictPublicBuckets")) is True
    ignore_acls = isinstance(pab, dict) and _bool_value(
        pab.get("IgnorePublicAcls")) is True
    if not isinstance(pab, dict):
        _cloud_finding(
            findings,
            provider="aws",
            check_id="aws.s3.public_access_block_disabled",
            severity=Severity.HIGH,
            title=f"AWS S3 Public Access Block missing: {name}",
            description=f"Bucket '{name}' has no explicit S3 Public Access Block configuration.",
            resource=name,
            evidence="public_access_block missing",
            remediation="Enable all four S3 Public Access Block settings unless intentionally public.",
            cwe="CWE-276",
            file_path=file_path,
        )
    else:
        disabled = [k for k in pab_keys if _bool_value(pab.get(k)) is not True]
        if disabled:
            _cloud_finding(
                findings,
                provider="aws",
                check_id="aws.s3.public_access_block_disabled",
                severity=Severity.HIGH,
                title=f"AWS S3 Public Access Block incomplete: {name}",
                description=f"Bucket '{name}' has disabled Public Access Block setting(s): {', '.join(disabled)}.",
                resource=name,
                evidence=json.dumps({k: pab.get(k) for k in disabled}),
                remediation="Set all four Public Access Block flags to true.",
                cwe="CWE-276",
                file_path=file_path,
            )

    acl = bucket.get("acl")
    if isinstance(acl, str):
        acl_norm = acl.strip().lower().replace("-", "").replace("_", "")
        if acl_norm in ("publicread", "publicreadwrite", "authenticatedread"):
            sev = (Severity.LOW if ignore_acls else
                   Severity.CRITICAL if "write" in acl_norm else Severity.HIGH)
            _cloud_finding(
                findings,
                provider="aws",
                check_id="aws.s3.public_acl",
                severity=sev,
                title=f"AWS S3 public canned ACL ({acl}): {name}",
                description=f"Bucket '{name}' uses public canned ACL '{acl}'.",
                resource=name,
                evidence=f"AccessControl={acl}",
                remediation="Set bucket ACL to private and enable BucketOwnerEnforced object ownership.",
                cwe="CWE-276",
                file_path=file_path,
            )
    elif isinstance(acl, dict):
        for grant in _as_list(acl.get("Grants")):
            if not isinstance(grant, dict):
                continue
            grantee = grant.get("Grantee") or {}
            uri = str(grantee.get("URI") or "").strip().lower()
            perm = str(grant.get("Permission") or "").upper()
            if uri in _AWS_PUBLIC_ACL_URIS:
                sev = (Severity.LOW if ignore_acls else
                       Severity.CRITICAL if perm in ("WRITE", "WRITE_ACP", "FULL_CONTROL")
                       else Severity.HIGH)
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.s3.public_acl",
                    severity=sev,
                    title=f"AWS S3 public ACL grant ({perm}): {name}",
                    description=f"Bucket '{name}' grants {perm} to public group {uri}.",
                    resource=name,
                    evidence=f"URI={uri} Permission={perm}",
                    remediation="Remove public ACL grants and block public ACLs.",
                    cwe="CWE-276",
                    file_path=file_path,
                )

    ownership = bucket.get("object_ownership") or bucket.get("ObjectOwnership")
    if isinstance(ownership, dict):
        rules = _as_list(ownership.get("Rules"))
        ownership = str(rules[0].get("ObjectOwnership") or "") \
            if rules and isinstance(rules[0], dict) else ""
    if str(ownership or "").strip().lower() in (
            "bucketownerpreferred", "objectwriter"):
        _cloud_finding(
            findings, provider="aws", check_id="aws.s3.acls_enabled",
            severity=Severity.LOW,
            title=f"AWS S3 ACLs still enabled ({ownership}): {name}",
            description=f"Bucket '{name}' uses object ownership "
                        f"'{ownership}', so ACLs can still grant access "
                        "outside the bucket policy.",
            resource=name, evidence=f"object_ownership={ownership}",
            remediation="Set object ownership to BucketOwnerEnforced to "
                        "disable ACLs.",
            cwe="CWE-732", file_path=file_path)

    policy = bucket.get("policy")
    if isinstance(policy, dict):
        for stmt in _as_list(policy.get("Statement")):
            if not isinstance(stmt, dict):
                continue
            if str(stmt.get("Effect", "")).strip().lower() != "allow":
                continue
            actions = [a.lower() for a in _as_str_list(stmt.get("Action"))]
            write_like = any(
                a in ("*", "s3:*") or "put" in a or "delete" in a
                or "write" in a for a in actions)
            strong_cond = _aws_has_strong_bucket_condition(
                stmt.get("Condition"))
            if stmt.get("NotPrincipal") is not None and not strong_cond:
                _cloud_finding(
                    findings, provider="aws",
                    check_id="aws.s3.not_principal_allow",
                    severity=(Severity.LOW if restrict_public else
                              Severity.CRITICAL if write_like
                              else Severity.HIGH),
                    title=f"AWS S3 bucket policy Allow with NotPrincipal: {name}",
                    description=(
                        f"Bucket '{name}' grants {actions} to everyone "
                        "except the NotPrincipal exclusion, which includes "
                        "anonymous and cross-account callers."),
                    resource=name,
                    evidence=f"NotPrincipal={stmt.get('NotPrincipal')} "
                             f"Action={actions}",
                    remediation="Replace NotPrincipal with an explicit "
                                "Principal allowlist.",
                    cwe="CWE-276", file_path=file_path,
                    extra={"neutralized_by_pab": restrict_public})
                continue
            if _aws_principal_is_wildcard(stmt.get("Principal")) \
                    and not strong_cond:
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.s3.public_policy",
                    severity=(Severity.LOW if restrict_public else
                              Severity.CRITICAL if write_like
                              else Severity.HIGH),
                    title=f"AWS S3 bucket policy allows wildcard principal: {name}",
                    description=(
                        f"Bucket '{name}' policy grants {actions} to "
                        "Principal '*' without an effective condition"
                        + ("; RestrictPublicBuckets currently neutralizes "
                           "it, so the exposure is latent until PAB changes."
                           if restrict_public else ".")
                    ),
                    resource=name,
                    evidence=json.dumps({"Principal": stmt.get("Principal"), "Action": actions}),
                    remediation="Remove wildcard Principal Allow statements or scope with strict source conditions.",
                    cwe="CWE-276",
                    file_path=file_path,
                    extra={"neutralized_by_pab": restrict_public},
                )
                continue
            external = [a for a in _principal_accounts(stmt.get("Principal"))
                        if account_id and a != str(account_id)]
            if external and not strong_cond:
                _cloud_finding(
                    findings, provider="aws",
                    check_id="aws.s3.external_principal",
                    severity=(Severity.LOW if restrict_public else
                              Severity.HIGH if write_like
                              else Severity.MEDIUM),
                    title=f"AWS S3 bucket policy grants external account: {name}",
                    description=(
                        f"Bucket '{name}' grants {actions} to external "
                        f"account(s) {external} without an org/source "
                        "condition."),
                    resource=name,
                    evidence=f"external={external} Action={actions}",
                    remediation="Remove cross-account grants or constrain "
                                "them with aws:PrincipalOrgID/SourceArn.",
                    cwe="CWE-284", file_path=file_path,
                    extra={"neutralized_by_pab": restrict_public})

    if not _s3_policy_denies_insecure_transport(policy):
        _cloud_finding(
            findings,
            provider="aws",
            check_id="aws.s3.transport_not_enforced",
            severity=Severity.MEDIUM,
            title=f"AWS S3 bucket does not enforce TLS-only transport: {name}",
            description=f"Bucket '{name}' lacks a Deny statement for aws:SecureTransport == false.",
            resource=name,
            evidence="No Deny aws:SecureTransport=false policy statement",
            remediation="Add a bucket policy denying requests where aws:SecureTransport is false.",
            cwe="CWE-319",
            file_path=file_path,
        )

    enc = bucket.get("encryption")
    enc_enabled = _bool_value(enc.get("enabled")) if isinstance(enc, dict) else _bool_value(enc)
    if enc_enabled is False:
        _cloud_finding(
            findings,
            provider="aws",
            check_id="aws.s3.encryption_disabled",
            severity=Severity.MEDIUM,
            title=f"AWS S3 default encryption disabled: {name}",
            description=f"Bucket '{name}' does not have default server-side encryption enabled.",
            resource=name,
            evidence=f"encryption={enc}",
            remediation="Enable SSE-KMS or SSE-S3 default encryption on the bucket.",
            cwe="CWE-311",
            file_path=file_path,
        )

    if _bool_value(bucket.get("versioning")) is False:
        _cloud_finding(
            findings,
            provider="aws",
            check_id="aws.s3.versioning_disabled",
            severity=Severity.LOW,
            title=f"AWS S3 versioning disabled: {name}",
            description=f"Bucket '{name}' has versioning disabled, reducing recovery from deletion/overwrite.",
            resource=name,
            evidence="versioning=false",
            remediation="Enable S3 bucket versioning for critical data buckets.",
            cwe="CWE-754",
            file_path=file_path,
        )

    if _bool_value(bucket.get("logging")) is False:
        _cloud_finding(
            findings,
            provider="aws",
            check_id="aws.s3.logging_disabled",
            severity=Severity.LOW,
            title=f"AWS S3 access logging disabled: {name}",
            description=f"Bucket '{name}' does not have server access logging configured.",
            resource=name,
            evidence="logging=false",
            remediation="Enable S3 server access logging or CloudTrail S3 data events.",
            cwe="CWE-778",
            file_path=file_path,
        )


def _analyze_aws_metadata_options(
    findings: List[Finding],
    meta: Dict[str, Any],
    resource_name: str,
    *,
    is_eks: bool = False,
    file_path: str = "",
) -> None:
    tokens = str(meta.get("httpTokens") or meta.get("HttpTokens") or meta.get("http_tokens") or "").strip().lower()
    hop_raw = meta.get("httpPutResponseHopLimit")
    if hop_raw is None:
        hop_raw = meta.get("HttpPutResponseHopLimit", meta.get("http_put_response_hop_limit"))
    hop = int(hop_raw) if isinstance(hop_raw, (int, float)) or (isinstance(hop_raw, str) and hop_raw.isdigit()) else None
    tags = str(meta.get("instanceMetadataTags") or meta.get("instance_metadata_tags") or "").strip().lower()

    if is_eks:
        if tokens != "required" or (hop is not None and hop > 1):
            _cloud_finding(
                findings,
                provider="aws",
                check_id="aws.metadata.eks_imdsv1_or_hop_limit",
                severity=Severity.HIGH,
                title=f"AWS EKS node metadata protection weak: {resource_name}",
                description=(
                    f"EKS cluster '{resource_name}' uses httpTokens='{tokens or 'unset'}' "
                    f"and hop_limit={hop}; pods may retrieve node IAM credentials via IMDS."
                ),
                resource=resource_name,
                evidence=json.dumps(meta),
                remediation="Enforce httpTokens=required and httpPutResponseHopLimit=1 on EKS nodes; use IRSA/Pod Identity.",
                cwe="CWE-918",
                file_path=file_path,
            )
        return

    if tokens != "required":
        _cloud_finding(
            findings,
            provider="aws",
            check_id="aws.metadata.imdsv1_enabled",
            severity=Severity.HIGH,
            title=f"AWS EC2 IMDSv1 allowed (httpTokens != required): {resource_name}",
            description=(
                f"Instance '{resource_name}' allows IMDSv1 (httpTokens='{tokens or 'unset'}'), "
                "exposing instance credentials to simple SSRF GET requests."
            ),
            resource=resource_name,
            evidence=json.dumps(meta),
            remediation="Set metadata_options.http_tokens = 'required' to enforce IMDSv2.",
            cwe="CWE-918",
            file_path=file_path,
        )
    if hop is not None and hop > 1:
        _cloud_finding(
            findings,
            provider="aws",
            check_id="aws.metadata.hop_limit_high",
            severity=Severity.MEDIUM,
            title=f"AWS EC2 IMDS hop limit > 1 ({hop}): {resource_name}",
            description=(
                f"Instance '{resource_name}' sets httpPutResponseHopLimit={hop}, allowing "
                "containerized or proxied workloads to reach IMDSv2."
            ),
            resource=resource_name,
            evidence=f"httpPutResponseHopLimit={hop}",
            remediation="Set httpPutResponseHopLimit to 1 on instances unless explicitly required.",
            cwe="CWE-918",
            file_path=file_path,
        )
    if tags == "enabled":
        _cloud_finding(
            findings,
            provider="aws",
            check_id="aws.metadata.instance_tags_exposed",
            severity=Severity.LOW,
            title=f"AWS EC2 instance tags exposed via IMDS: {resource_name}",
            description=f"Instance '{resource_name}' exposes instance tags through the metadata service.",
            resource=resource_name,
            evidence="instanceMetadataTags=enabled",
            remediation="Disable instanceMetadataTags unless workloads require reading tags from IMDS.",
            cwe="CWE-200",
            file_path=file_path,
        )


def _analyze_aws(findings: List[Finding], aws: Dict[str, Any]) -> None:
    account_id = str(aws.get("account_id") or "")
    iam = aws.get("iam") or {}
    if isinstance(iam, dict):
        summary = iam.get("account_summary") or {}
        if isinstance(summary, dict):
            if int(summary.get("AccountAccessKeysPresent") or 0) > 0:
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.iam.root_access_key",
                    severity=Severity.CRITICAL,
                    title="AWS root account has active access keys",
                    description="Root account access keys exist; compromise grants unrestricted account takeover.",
                    resource=f"account:{account_id or 'root'}",
                    evidence=f"AccountAccessKeysPresent={summary.get('AccountAccessKeysPresent')}",
                    remediation="Delete root access keys and use federated/IAM roles with least privilege.",
                    cwe="CWE-269",
                )
            if "AccountMFAEnabled" in summary and int(summary.get("AccountMFAEnabled") or 0) == 0:
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.iam.root_mfa_disabled",
                    severity=Severity.CRITICAL,
                    title="AWS root account MFA disabled",
                    description="Root account does not have multi-factor authentication enabled.",
                    resource=f"account:{account_id or 'root'}",
                    evidence="AccountMFAEnabled=0",
                    remediation="Enable hardware or phishing-resistant MFA on the root account.",
                    cwe="CWE-308",
                )

        pw = iam.get("password_policy") or {}
        if isinstance(pw, dict) and pw:
            weak_reasons: List[str] = []
            if int(pw.get("MinimumPasswordLength") or 0) < 14:
                weak_reasons.append(f"MinimumPasswordLength={pw.get('MinimumPasswordLength')}")
            if _bool_value(pw.get("RequireSymbols")) is False:
                weak_reasons.append("RequireSymbols=false")
            if _bool_value(pw.get("RequireNumbers")) is False:
                weak_reasons.append("RequireNumbers=false")
            if _bool_value(pw.get("RequireUppercaseCharacters")) is False:
                weak_reasons.append("RequireUppercaseCharacters=false")
            max_age = pw.get("MaxPasswordAge")
            if max_age is not None and int(max_age) > 90:
                weak_reasons.append(f"MaxPasswordAge={max_age}")
            reuse = pw.get("PasswordReusePrevention")
            if reuse is not None and int(reuse) < 24:
                weak_reasons.append(f"PasswordReusePrevention={reuse}")
            if weak_reasons:
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.iam.password_policy_weak",
                    severity=Severity.MEDIUM,
                    title="AWS IAM password policy is weak",
                    description="Account password policy fails recommended baseline: " + ", ".join(weak_reasons),
                    resource=f"account:{account_id or 'iam-password-policy'}",
                    evidence=", ".join(weak_reasons),
                    remediation="Enforce length >= 14, complexity, reuse prevention >= 24, and max age <= 90 days.",
                    cwe="CWE-521",
                )

        for user in _as_list(iam.get("users")):
            if not isinstance(user, dict):
                continue
            uname = str(user.get("user_name") or user.get("UserName") or "unknown")
            _analyze_aws_principal_policies(findings, user, "user", uname)
            if _bool_value(user.get("mfa_active")) is False:
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.iam.user_mfa_disabled",
                    severity=Severity.HIGH,
                    title=f"AWS IAM user missing MFA: {uname}",
                    description=f"IAM user '{uname}' does not have MFA enabled.",
                    resource=f"user:{uname}",
                    evidence="mfa_active=false",
                    remediation="Enable MFA for all IAM users or migrate to SSO/federated identities.",
                    cwe="CWE-308",
                )
            for key in _as_list(user.get("access_keys")):
                if not isinstance(key, dict):
                    continue
                status = str(key.get("status") or "Active").lower()
                age = int(key.get("age_days") or 0)
                if status == "active" and age > 90:
                    key_id = str(key.get("access_key_id") or "")
                    _cloud_finding(
                        findings,
                        provider="aws",
                        check_id="aws.iam.stale_access_key",
                        severity=Severity.MEDIUM,
                        title=f"AWS IAM stale active access key ({age}d): {uname}",
                        description=f"Active access key for user '{uname}' is {age} days old (>90 days).",
                        resource=f"user:{uname}",
                        evidence=f"key_id={key_id[:8]}*** age_days={age}",
                        remediation="Rotate IAM access keys every 90 days or replace with temporary role credentials.",
                        cwe="CWE-798",
                    )

        for pol in _as_list(iam.get("policies")):
            if isinstance(pol, dict):
                pname = str(pol.get("name") or "unnamed-policy")
                doc = pol.get("document") or pol.get("PolicyDocument") or pol
                _analyze_aws_iam_policy(findings, doc, pname)

        for role in _as_list(iam.get("roles")):
            if isinstance(role, dict):
                rname = str(role.get("name") or role.get("RoleName")
                            or "unnamed-role")
                trust = role.get("trust_policy") or role.get("AssumeRolePolicyDocument")
                _analyze_aws_trust_policy(findings, trust, rname, account_id=account_id)
                _analyze_aws_principal_policies(findings, role, "role", rname)

        for group in _as_list(iam.get("groups")):
            if isinstance(group, dict):
                gname = str(group.get("name") or group.get("GroupName")
                            or "unnamed-group")
                _analyze_aws_principal_policies(findings, group, "group",
                                                gname)

    _analyze_aws_scps(findings, aws)
    _analyze_aws_logging(findings, aws)

    for bucket in _as_list(aws.get("s3_buckets")):
        if isinstance(bucket, dict):
            _analyze_aws_s3_bucket(findings, bucket, account_id=account_id)

    for sg in _as_list(aws.get("security_groups")):
        if isinstance(sg, dict):
            _analyze_aws_security_group(findings, sg)

    for key in _as_list(aws.get("kms_keys")):
        if isinstance(key, dict):
            _analyze_aws_kms_key(findings, key, account_id=account_id)

    for fn in _as_list(aws.get("lambda_functions")):
        if isinstance(fn, dict):
            _analyze_aws_lambda(findings, fn)

    for db in _as_list(aws.get("rds_instances")):
        if isinstance(db, dict):
            _analyze_aws_rds(findings, db)

    for snap in _as_list(aws.get("ebs_snapshots")):
        if isinstance(snap, dict):
            _analyze_aws_ebs(findings, snap, snapshot=True)
    for vol in _as_list(aws.get("ebs_volumes")):
        if isinstance(vol, dict):
            _analyze_aws_ebs(findings, vol, snapshot=False)

    for inst in _as_list(aws.get("ec2_instances")):
        if isinstance(inst, dict):
            iid = str(inst.get("instance_id") or inst.get("id") or "unknown-instance")
            meta = inst.get("metadata_options") or {}
            if isinstance(meta, dict) and meta:
                _analyze_aws_metadata_options(findings, meta, iid, is_eks=False)
            secret_labels = _scan_config_secrets(
                inst.get("user_data") or inst.get("UserData") or "")
            if secret_labels:
                _cloud_finding(
                    findings, provider="aws",
                    check_id="aws.ec2.userdata_secret",
                    severity=Severity.HIGH,
                    title=f"AWS EC2 user-data embeds secret material: {iid}",
                    description=(
                        f"Instance '{iid}' user-data contains "
                        f"{', '.join(secret_labels)}; user-data is readable "
                        "by anyone with ec2:DescribeInstanceAttribute and "
                        "from inside the instance via IMDS."),
                    resource=iid,
                    evidence="secret labels (values redacted): "
                             + ", ".join(secret_labels),
                    remediation="Fetch secrets at boot from Secrets "
                                "Manager/SSM using the instance role; "
                                "rotate anything already in user-data.",
                    cwe="CWE-798")

    for eks in _as_list(aws.get("eks_clusters")):
        if isinstance(eks, dict):
            ename = str(eks.get("name") or "unknown-eks")
            meta = eks.get("node_metadata_options") or eks.get("metadata_options") or {}
            if isinstance(meta, dict) and meta:
                _analyze_aws_metadata_options(findings, meta, ename, is_eks=True)
            cidrs = _as_str_list(eks.get("public_access_cidrs"))
            vpc = eks.get("vpc_config") if isinstance(
                eks.get("vpc_config"), dict) else {}
            if not cidrs:
                cidrs = _as_str_list(vpc.get("public_access_cidrs"))
            public_ep = _bool_value(eks.get(
                "endpoint_public_access", vpc.get("endpoint_public_access")))
            if public_ep is True and any(_is_world_source(c) for c in cidrs):
                _cloud_finding(
                    findings, provider="aws",
                    check_id="aws.eks.public_endpoint",
                    severity=Severity.HIGH,
                    title=f"AWS EKS API endpoint open to the world: {ename}",
                    description=f"Cluster '{ename}' exposes its Kubernetes "
                                "API endpoint to 0.0.0.0/0.",
                    resource=ename,
                    evidence=f"endpoint_public_access=true cidrs={cidrs[:4]}",
                    remediation="Disable the public endpoint or restrict "
                                "public_access_cidrs to trusted ranges.",
                    cwe="CWE-284")
            if _bool_value(eks.get("secrets_encryption_enabled")) is False:
                _cloud_finding(
                    findings, provider="aws",
                    check_id="aws.eks.secrets_encryption_disabled",
                    severity=Severity.MEDIUM,
                    title=f"AWS EKS secrets encryption disabled: {ename}",
                    description=f"Cluster '{ename}' does not envelope-"
                                "encrypt Kubernetes secrets with KMS.",
                    resource=ename, evidence="secrets_encryption_enabled=false",
                    remediation="Enable EKS secrets encryption with a KMS key.",
                    cwe="CWE-311")
            logging_flag = eks.get("control_plane_logging")
            logging_off = _bool_value(logging_flag) is False or (
                isinstance(logging_flag, list) and not logging_flag)
            if logging_off:
                _cloud_finding(
                    findings, provider="aws",
                    check_id="aws.eks.control_plane_logging_disabled",
                    severity=Severity.MEDIUM,
                    title=f"AWS EKS control-plane logging disabled: {ename}",
                    description=f"Cluster '{ename}' sends no control-plane "
                                "logs (api/audit/authenticator) to CloudWatch.",
                    resource=ename, evidence="control_plane_logging=off",
                    remediation="Enable api, audit and authenticator "
                                "control-plane log types.",
                    cwe="CWE-778")


# ---------------------------------------------------------------------------
# AWS depth: security groups, KMS/Lambda/RDS/EBS/EKS, logging, principals
# ---------------------------------------------------------------------------

def _aws_sg_rules(rules: Any, *, egress: bool = False) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for rule in _as_list(rules)[:256]:
        if not isinstance(rule, dict):
            continue
        protocol = str(rule.get("protocol") or rule.get("IpProtocol")
                       or rule.get("ip_protocol") or "").strip().lower()
        from_port = rule.get("from_port", rule.get("FromPort"))
        to_port = rule.get("to_port", rule.get("ToPort"))
        if protocol in ("-1", "all", "*"):
            ports = [(0, 65535)]
        elif isinstance(from_port, (int, float)) and isinstance(to_port, (int, float)):
            ports = [(int(min(from_port, to_port)), int(max(from_port, to_port)))]
        elif from_port is not None:
            ports = _parse_port_ranges(from_port)
        else:
            ports = [(0, 65535)]
        sources: List[str] = []
        sources += _as_str_list(rule.get("cidr_blocks"))
        sources += _as_str_list(rule.get("ipv6_cidr_blocks"))
        sources += _as_str_list(rule.get("cidr_ipv4"))
        sources += _as_str_list(rule.get("cidr_ipv6"))
        for rng in _as_list(rule.get("IpRanges")) + _as_list(rule.get("Ipv6Ranges")):
            if isinstance(rng, dict):
                sources.append(str(rng.get("CidrIp") or rng.get("CidrIpv6") or ""))
        rows.append({"access": "allow", "protocol": protocol,
                     "ports": ports, "sources": [s for s in sources if s],
                     "priority": None})
    return rows


def _analyze_aws_security_group(findings: List[Finding], sg: Dict[str, Any],
                                file_path: str = "") -> None:
    name = str(sg.get("name") or sg.get("group_name") or sg.get("id")
               or sg.get("group_id") or "security-group")
    ingress = sg.get("ingress")
    if ingress is None:
        ingress = sg.get("IpPermissions")
    _analyze_world_open_rules(
        findings, provider="aws", prefix="aws.network.sg_world_open",
        resource=name, rules=_aws_sg_rules(ingress), file_path=file_path)
    egress = sg.get("egress")
    if egress is None:
        egress = sg.get("IpPermissionsEgress")
    for rule in _aws_sg_rules(egress, egress=True):
        if not any(_is_world_source(s) for s in rule["sources"]):
            continue
        width = max((hi - lo + 1) for lo, hi in rule["ports"])
        if rule["protocol"] in ("-1", "all", "*") or width >= 10000:
            _cloud_finding(
                findings, provider="aws",
                check_id="aws.network.sg_egress_unrestricted",
                severity=Severity.LOW,
                title=f"AWS security group egress unrestricted: {name}",
                description=f"'{name}' allows all outbound traffic to the "
                            "world, easing data exfiltration and C2.",
                resource=name,
                evidence=f"egress protocol={rule['protocol'] or 'all'} "
                         f"sources={rule['sources'][:4]}",
                remediation="Restrict egress to required destinations/ports.",
                cwe="CWE-284", file_path=file_path)


def _principal_accounts(principal: Any) -> List[str]:
    accounts: List[str] = []
    values: List[str] = []
    if isinstance(principal, dict):
        for vals in principal.values():
            values += _as_str_list(vals)
    elif isinstance(principal, str):
        values = [principal]
    for value in values:
        m = _AWS_ACCOUNT_ARN_RE.search(value)
        if m:
            accounts.append(m.group(1))
        elif re.fullmatch(r"\d{12}", value.strip()):
            accounts.append(value.strip())
    return accounts


def _analyze_aws_kms_key(findings: List[Finding], key: Dict[str, Any],
                         account_id: str = "", file_path: str = "") -> None:
    name = str(key.get("name") or key.get("id") or key.get("key_id")
               or "kms-key")
    if _bool_value(key.get("enable_key_rotation",
                           key.get("rotation_enabled"))) is False:
        _cloud_finding(
            findings, provider="aws", check_id="aws.kms.rotation_disabled",
            severity=Severity.MEDIUM,
            title=f"AWS KMS key rotation disabled: {name}",
            description=f"Key '{name}' does not rotate its backing key "
                        "material automatically.",
            resource=name, evidence="enable_key_rotation=false",
            remediation="Enable automatic annual key rotation.",
            cwe="CWE-324", file_path=file_path)
    policy = key.get("policy") or key.get("key_policy")
    if not isinstance(policy, dict):
        return
    for stmt in _as_list(policy.get("Statement")):
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).strip().lower() != "allow":
            continue
        actions = [a.lower() for a in _as_str_list(stmt.get("Action"))]
        strength, _weak = _aws_condition_strength(stmt.get("Condition"))
        if _aws_principal_is_wildcard(stmt.get("Principal")) \
                and strength != "strong":
            _cloud_finding(
                findings, provider="aws", check_id="aws.kms.public_key_policy",
                severity=Severity.CRITICAL,
                title=f"AWS KMS key policy allows wildcard principal: {name}",
                description=f"Key '{name}' grants {actions} to Principal '*' "
                            "without a strong condition; anyone can use the "
                            "key subject to IAM in their own account.",
                resource=name,
                evidence=f"Principal=* Action={actions}",
                remediation="Restrict the key policy to explicit principals "
                            "and kms:ViaService/encryption-context conditions.",
                cwe="CWE-276", file_path=file_path)
            continue
        external = [a for a in _principal_accounts(stmt.get("Principal"))
                    if account_id and a != str(account_id)]
        crypto = [a for a in actions if a in (
            "kms:*", "*", "kms:decrypt", "kms:encrypt",
            "kms:generatedatakey", "kms:reencryptfrom", "kms:reencryptto")]
        if external and crypto and strength != "strong":
            _cloud_finding(
                findings, provider="aws", check_id="aws.kms.external_access",
                severity=Severity.HIGH,
                title=f"AWS KMS key usable from external account: {name}",
                description=f"Key '{name}' grants {crypto} to external "
                            f"account(s) {external} without a ViaService or "
                            "encryption-context condition.",
                resource=name,
                evidence=f"external={external} Action={crypto}",
                remediation="Remove cross-account key access or constrain it "
                            "with kms:ViaService/encryption-context conditions.",
                cwe="CWE-284", file_path=file_path)


def _analyze_aws_lambda(findings: List[Finding], fn: Dict[str, Any],
                        file_path: str = "") -> None:
    name = str(fn.get("name") or fn.get("function_name") or "lambda-function")
    env = fn.get("environment") or {}
    variables: Any = None
    if isinstance(env, dict):
        variables = env.get("variables") or env.get("Variables") or env
    elif isinstance(env, list) and env and isinstance(env[0], dict):
        variables = env[0].get("variables")
    secret_keys = _secret_env_keys(variables)
    if secret_keys:
        _cloud_finding(
            findings, provider="aws", check_id="aws.lambda.env_secret",
            severity=Severity.HIGH,
            title=f"AWS Lambda environment embeds secret value(s): {name}",
            description=f"Function '{name}' stores secret-looking values in "
                        f"environment variable(s) {secret_keys}; anyone with "
                        "lambda:GetFunctionConfiguration can read them.",
            resource=name,
            evidence="env keys (values redacted): " + ", ".join(secret_keys),
            remediation="Move secrets to Secrets Manager/SSM and reference "
                        "them by ARN, fetching at runtime.",
            cwe="CWE-798", file_path=file_path)
    policy = fn.get("resource_policy") or fn.get("policy")
    if not isinstance(policy, dict):
        return
    for stmt in _as_list(policy.get("Statement")):
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).strip().lower() != "allow":
            continue
        principal = stmt.get("Principal")
        strength, _weak = _aws_condition_strength(stmt.get("Condition"))
        if _aws_principal_is_wildcard(principal) and strength != "strong":
            _cloud_finding(
                findings, provider="aws",
                check_id="aws.lambda.public_resource_policy",
                severity=Severity.CRITICAL,
                title=f"AWS Lambda resource policy allows anyone: {name}",
                description=f"Function '{name}' can be invoked by Principal "
                            "'*' without a strong condition.",
                resource=name, evidence="Principal=* Action=lambda:InvokeFunction",
                remediation="Restrict the resource policy to explicit "
                            "principals with aws:SourceArn conditions.",
                cwe="CWE-276", file_path=file_path)
        elif isinstance(principal, dict) and principal.get("Service") \
                and strength != "strong":
            services = _as_str_list(principal.get("Service"))
            _cloud_finding(
                findings, provider="aws",
                check_id="aws.lambda.confused_deputy",
                severity=Severity.HIGH,
                title=f"AWS Lambda service principal without source "
                      f"condition: {name}",
                description=f"Function '{name}' trusts service(s) {services} "
                            "with no aws:SourceArn/SourceAccount condition; "
                            "any account's resource of that service may "
                            "invoke it (confused deputy).",
                resource=name, evidence=f"Service={services} Condition=none/weak",
                remediation="Add aws:SourceArn or aws:SourceAccount "
                            "conditions naming your own resources.",
                cwe="CWE-346", file_path=file_path)


def _analyze_aws_rds(findings: List[Finding], db: Dict[str, Any],
                     file_path: str = "") -> None:
    name = str(db.get("name") or db.get("identifier") or db.get("id")
               or "rds-instance")
    if _bool_value(db.get("publicly_accessible",
                           db.get("PubliclyAccessible"))) is True:
        _cloud_finding(
            findings, provider="aws", check_id="aws.rds.publicly_accessible",
            severity=Severity.HIGH,
            title=f"AWS RDS instance publicly accessible: {name}",
            description=f"Database '{name}' has a public endpoint; exposure "
                        "then depends entirely on its security group.",
            resource=name, evidence="publicly_accessible=true",
            remediation="Set publicly_accessible=false and place the "
                        "instance in private subnets.",
            cwe="CWE-284", file_path=file_path)
    if _bool_value(db.get("storage_encrypted",
                           db.get("StorageEncrypted"))) is False:
        _cloud_finding(
            findings, provider="aws", check_id="aws.rds.unencrypted",
            severity=Severity.MEDIUM,
            title=f"AWS RDS storage not encrypted: {name}",
            description=f"Database '{name}' does not encrypt storage at rest.",
            resource=name, evidence="storage_encrypted=false",
            remediation="Enable storage encryption with a KMS key.",
            cwe="CWE-311", file_path=file_path)
    retention = db.get("backup_retention_period",
                       db.get("BackupRetentionPeriod"))
    if isinstance(retention, (int, float)) and retention == 0:
        _cloud_finding(
            findings, provider="aws", check_id="aws.rds.backups_disabled",
            severity=Severity.LOW,
            title=f"AWS RDS automated backups disabled: {name}",
            description=f"Database '{name}' keeps no automated backups "
                        "(retention 0 days).",
            resource=name, evidence="backup_retention_period=0",
            remediation="Set backup retention to at least 7 days.",
            cwe="CWE-754", file_path=file_path)


def _analyze_aws_ebs(findings: List[Finding], item: Dict[str, Any],
                     *, snapshot: bool, file_path: str = "") -> None:
    name = str(item.get("id") or item.get("name")
               or ("ebs-snapshot" if snapshot else "ebs-volume"))
    shared = [str(s).lower() for s in _as_str_list(
        item.get("shared_with") or item.get("sharedWith"))]
    if snapshot and (_bool_value(item.get("public")) is True
                     or "all" in shared):
        _cloud_finding(
            findings, provider="aws", check_id="aws.ebs.snapshot_public",
            severity=Severity.CRITICAL,
            title=f"AWS EBS snapshot shared publicly: {name}",
            description=f"Snapshot '{name}' is shared with all AWS accounts; "
                        "anyone can copy and read its contents.",
            resource=name, evidence=f"shared_with={shared or ['all']}",
            remediation="Remove public snapshot permissions immediately and "
                        "rotate any secrets the volume contained.",
            cwe="CWE-276", file_path=file_path)
    if _bool_value(item.get("encrypted", item.get("Encrypted"))) is False:
        _cloud_finding(
            findings, provider="aws", check_id="aws.ebs.unencrypted",
            severity=Severity.MEDIUM,
            title=f"AWS EBS {'snapshot' if snapshot else 'volume'} not "
                  f"encrypted: {name}",
            description=f"'{name}' is not encrypted at rest.",
            resource=name, evidence="encrypted=false",
            remediation="Encrypt volumes/snapshots with KMS and enable EBS "
                        "encryption by default.",
            cwe="CWE-311", file_path=file_path)


_AWS_MANAGED_ADMIN = {
    "administratoraccess": Severity.CRITICAL,
    "poweruseraccess": Severity.HIGH,
    "iamfullaccess": Severity.HIGH,
    "organizationsfullaccess": Severity.HIGH,
}


def _boundary_state(principal: Dict[str, Any]) -> str:
    """'none' | 'restrictive' | 'ineffective' for a permission boundary."""
    boundary = principal.get("permission_boundary") or principal.get(
        "permissions_boundary") or principal.get("PermissionsBoundary")
    if not boundary:
        return "none"
    name = ""
    doc: Any = None
    if isinstance(boundary, str):
        name = boundary.rsplit("/", 1)[-1]
    elif isinstance(boundary, dict):
        name = str(boundary.get("name") or boundary.get("arn") or "")
        name = name.rsplit("/", 1)[-1]
        doc = boundary.get("document") or boundary.get("PolicyDocument")
    if name.lower() in _AWS_MANAGED_ADMIN:
        return "ineffective"
    if isinstance(doc, dict):
        for stmt in _as_list(doc.get("Statement")):
            if not isinstance(stmt, dict):
                continue
            if str(stmt.get("Effect", "")).lower() != "allow":
                continue
            actions = [a.lower() for a in _as_str_list(stmt.get("Action"))]
            if any(a in ("*", "*:*") for a in actions) or \
                    _as_str_list(stmt.get("NotAction")):
                return "ineffective"
        return "restrictive"
    return "restrictive" if name else "none"


def _analyze_aws_principal_policies(
    findings: List[Finding], principal: Dict[str, Any], kind: str,
    name: str, file_path: str = "",
) -> None:
    """Attached managed policies, inline documents, boundary interplay."""
    resource = f"{kind}:{name}"
    boundary = _boundary_state(principal)
    attached = (principal.get("attached_policies")
                or principal.get("attached_policy_arns")
                or principal.get("managed_policies") or [])
    for entry in _as_list(attached)[:128]:
        doc = None
        label = ""
        if isinstance(entry, dict):
            label = str(entry.get("name") or entry.get("arn")
                        or entry.get("PolicyArn") or "")
            doc = entry.get("document") or entry.get("PolicyDocument")
        else:
            label = str(entry)
        short = label.rsplit("/", 1)[-1]
        severity = _AWS_MANAGED_ADMIN.get(short.lower())
        if severity is not None:
            if boundary == "restrictive":
                continue  # effective permissions are capped by the boundary
            _cloud_finding(
                findings, provider="aws",
                check_id="aws.iam.managed_admin_policy", severity=severity,
                title=f"AWS {kind} has managed admin policy "
                      f"({short}): {name}",
                description=f"{kind} '{name}' is attached to {short}"
                            + (" with no permission boundary."
                               if boundary == "none" else
                               " and its permission boundary does not "
                               "restrict it."),
                resource=resource, evidence=f"attached={label} boundary={boundary}",
                remediation="Replace managed admin policies with scoped "
                            "policies and/or a restrictive permission boundary.",
                cwe="CWE-269", file_path=file_path)
        if isinstance(doc, dict):
            _analyze_aws_iam_policy(findings, doc, resource,
                                    file_path=file_path)
    if boundary == "ineffective":
        _cloud_finding(
            findings, provider="aws",
            check_id="aws.iam.permission_boundary_ineffective",
            severity=Severity.HIGH,
            title=f"AWS {kind} permission boundary restricts nothing: {name}",
            description=f"{kind} '{name}' has a permission boundary that is "
                        "itself an admin/wildcard policy, so it caps nothing.",
            resource=resource, evidence="boundary=admin/wildcard",
            remediation="Use a boundary that allows only the services, "
                        "actions and resources the principal needs.",
            cwe="CWE-269", file_path=file_path)
    inline = (principal.get("inline_policies")
              or principal.get("policy_documents") or [])
    for entry in _as_list(inline)[:64]:
        if isinstance(entry, dict):
            doc = entry.get("document") or entry.get("PolicyDocument") or entry
            _analyze_aws_iam_policy(findings, doc, resource,
                                    file_path=file_path)


_SCP_GUARDRAIL_ACTIONS = (
    "organizations:leaveorganization",
    "cloudtrail:stoplogging",
    "cloudtrail:deletetrail",
    "guardduty:deletedetector",
)


def _analyze_aws_scps(findings: List[Finding], aws: Dict[str, Any]) -> None:
    orgs = aws.get("organizations") if isinstance(
        aws.get("organizations"), dict) else {}
    scps = (orgs.get("service_control_policies") or orgs.get("scps")
            or aws.get("service_control_policies") or aws.get("scps"))
    if not isinstance(scps, list) or not scps:
        return  # no SCP data provided: make no guardrail claim
    covered = set()
    for scp in scps[:128]:
        if not isinstance(scp, dict):
            continue
        doc = scp.get("document") or scp.get("PolicyDocument") or scp
        if not isinstance(doc, dict):
            continue
        for stmt in _as_list(doc.get("Statement")):
            if not isinstance(stmt, dict):
                continue
            if str(stmt.get("Effect", "")).strip().lower() != "deny":
                continue
            condition = stmt.get("Condition")
            entries = _condition_entries(condition)
            # A conditioned deny (other than the AWS-service carve-out)
            # does not reliably cover every principal.
            if entries and not all(
                    key == "aws:principalisawsservice"
                    for _op, key, _v in entries):
                continue
            patterns = [a.lower() for a in _as_str_list(stmt.get("Action"))]
            not_actions = [a.lower()
                           for a in _as_str_list(stmt.get("NotAction"))]
            for target in _SCP_GUARDRAIL_ACTIONS:
                if any(fnmatch.fnmatchcase(target, p) for p in patterns):
                    covered.add(target)
                elif not_actions and not any(
                        fnmatch.fnmatchcase(target, p) for p in not_actions):
                    covered.add(target)
    missing = [a for a in _SCP_GUARDRAIL_ACTIONS if a not in covered]
    if missing:
        _cloud_finding(
            findings, provider="aws", check_id="aws.org.scp_guardrail_gap",
            severity=Severity.MEDIUM,
            title="AWS SCP set lacks core guardrail denies",
            description=(
                "In the provided service control policies, no unconditional "
                "Deny covers: " + ", ".join(missing) + ". Member accounts "
                "can therefore leave the org or blind its audit trail "
                "unless another SCP (not provided) denies these."),
            resource="organization",
            evidence="missing guardrails: " + ", ".join(missing),
            remediation="Add an SCP denying LeaveOrganization and "
                        "audit-trail tampering (CloudTrail/GuardDuty/Config) "
                        "for all principals except the security account.",
            cwe="CWE-862")


def _enabled_flag(section: Any) -> Optional[bool]:
    if isinstance(section, dict):
        for key in ("enabled", "Enabled", "is_enabled"):
            if key in section:
                return _bool_value(section.get(key))
        return None
    return _bool_value(section)


def _analyze_aws_logging(findings: List[Finding], aws: Dict[str, Any]) -> None:
    logging = aws.get("logging") if isinstance(aws.get("logging"), dict) else {}
    sections = {
        "cloudtrail": logging.get("cloudtrail", aws.get("cloudtrail")),
        "guardduty": logging.get("guardduty", aws.get("guardduty")),
        "config": logging.get("config", aws.get("config")),
        "vpc_flow_logs": logging.get("vpc_flow_logs",
                                     aws.get("vpc_flow_logs")),
    }
    if all(v is None for v in sections.values()) and not any(
            k in aws for k in ("guardduty_enabled", "config_enabled")):
        return  # partial snapshot: no logging claim
    trail = sections["cloudtrail"]
    if isinstance(trail, dict):
        gaps: List[str] = []
        if _enabled_flag(trail) is False:
            gaps.append("trail disabled")
        if _bool_value(trail.get("multi_region",
                                 trail.get("IsMultiRegionTrail"))) is False:
            gaps.append("not multi-region")
        if _bool_value(trail.get("log_file_validation",
                                 trail.get("LogFileValidationEnabled"))) is False:
            gaps.append("log file validation off")
        if _bool_value(trail.get("encrypted",
                                 trail.get("KmsKeyId") is not None
                                 if "KmsKeyId" in trail else None)) is False:
            gaps.append("logs not KMS-encrypted")
        if gaps:
            _cloud_finding(
                findings, provider="aws",
                check_id="aws.logging.cloudtrail_gap",
                severity=Severity.HIGH,
                title="AWS CloudTrail coverage gaps",
                description="Provided CloudTrail configuration has gap(s): "
                            + ", ".join(gaps) + ".",
                resource="cloudtrail", evidence=", ".join(gaps),
                remediation="Run an organization trail: enabled, "
                            "multi-region, log-file validation on, "
                            "KMS-encrypted, delivered to a locked bucket.",
                cwe="CWE-778")
    for key, check, label in (
            ("guardduty", "aws.logging.guardduty_disabled", "GuardDuty"),
            ("config", "aws.logging.config_disabled", "AWS Config"),
            ("vpc_flow_logs", "aws.logging.vpc_flow_logs_disabled",
             "VPC flow logs")):
        enabled = _enabled_flag(sections[key])
        if enabled is None:
            enabled = _bool_value(aws.get(f"{key}_enabled"))
        if enabled is False:
            _cloud_finding(
                findings, provider="aws", check_id=check,
                severity=Severity.MEDIUM,
                title=f"AWS {label} disabled",
                description=f"Provided configuration shows {label} disabled, "
                            "reducing detection and forensic coverage.",
                resource=key, evidence=f"{key}.enabled=false",
                remediation=f"Enable {label} in every account and region.",
                cwe="CWE-778")


# ---------------------------------------------------------------------------
# Azure checks
# ---------------------------------------------------------------------------

_AZURE_OVERBROAD_ROLES = frozenset({
    "owner",
    "contributor",
    "user access administrator",
    "global administrator",
})

_AZURE_DANGEROUS_ACTIONS = (
    "microsoft.authorization/*/write",
    "microsoft.authorization/roleassignments/write",
    "microsoft.compute/virtualmachines/runcommand/action",
    "microsoft.keyvault/vaults/secrets/read",
    "microsoft.managedidentity/userassignedidentities/assign/action",
)


def _is_broad_azure_scope(scope: str) -> bool:
    s = scope.strip().rstrip("/").lower()
    if not s or s == "/":
        return True
    if "/providers/microsoft.management/managementgroups/" in s:
        return True
    return bool(re.fullmatch(r"/subscriptions/[^/]+", s))


def _analyze_azure_storage(
    findings: List[Finding],
    acct: Dict[str, Any],
    file_path: str = "",
) -> None:
    props = acct.get("properties") if isinstance(acct.get("properties"), dict) else acct
    name = str(acct.get("name") or props.get("name") or "unnamed-storage")

    if _bool_value(props.get("allowBlobPublicAccess")) is True or _bool_value(props.get("allow_nested_items_to_be_public")) is True:
        _cloud_finding(
            findings,
            provider="azure",
            check_id="azure.storage.public_blob_access",
            severity=Severity.HIGH,
            title=f"Azure Storage public blob access enabled: {name}",
            description=f"Storage account '{name}' permits anonymous public blob access.",
            resource=name,
            evidence="allowBlobPublicAccess=true",
            remediation="Set allowBlobPublicAccess to false unless anonymous public reads are required.",
            cwe="CWE-276",
            file_path=file_path,
        )

    for container in _as_list(acct.get("containers")):
        if not isinstance(container, dict):
            continue
        pa = str(container.get("publicAccess") or "None").strip().lower()
        if pa in ("blob", "container"):
            cname = str(container.get("name") or "container")
            _cloud_finding(
                findings,
                provider="azure",
                check_id="azure.storage.public_blob_access",
                severity=Severity.CRITICAL if pa == "container" else Severity.HIGH,
                title=f"Azure Blob container allows public access ({pa}): {name}/{cname}",
                description=f"Container '{cname}' in storage account '{name}' allows anonymous {pa} access.",
                resource=f"{name}/{cname}",
                evidence=f"publicAccess={container.get('publicAccess')}",
                remediation="Set container publicAccess to None.",
                cwe="CWE-276",
                file_path=file_path,
            )

    if _bool_value(props.get("supportsHttpsTrafficOnly")) is False or _bool_value(props.get("https_traffic_only_enabled")) is False:
        _cloud_finding(
            findings,
            provider="azure",
            check_id="azure.storage.http_allowed",
            severity=Severity.HIGH,
            title=f"Azure Storage allows unencrypted HTTP traffic: {name}",
            description=f"Storage account '{name}' has supportsHttpsTrafficOnly set to false.",
            resource=name,
            evidence="supportsHttpsTrafficOnly=false",
            remediation="Enable supportsHttpsTrafficOnly (Secure Transfer Required).",
            cwe="CWE-319",
            file_path=file_path,
        )

    min_tls = str(props.get("minimumTlsVersion") or props.get("min_tls_version") or "").strip().upper()
    if min_tls in ("TLS1_0", "TLS1_1"):
        _cloud_finding(
            findings,
            provider="azure",
            check_id="azure.storage.tls_outdated",
            severity=Severity.MEDIUM,
            title=f"Azure Storage minimum TLS outdated ({min_tls}): {name}",
            description=f"Storage account '{name}' allows deprecated TLS version {min_tls}.",
            resource=name,
            evidence=f"minimumTlsVersion={min_tls}",
            remediation="Set minimumTlsVersion to TLS1_2 or higher.",
            cwe="CWE-327",
            file_path=file_path,
        )

    if _bool_value(props.get("allowSharedKeyAccess")) is True:
        _cloud_finding(
            findings,
            provider="azure",
            check_id="azure.storage.shared_key_enabled",
            severity=Severity.MEDIUM,
            title=f"Azure Storage Shared Key access enabled: {name}",
            description=f"Storage account '{name}' permits authorization via long-lived account keys.",
            resource=name,
            evidence="allowSharedKeyAccess=true",
            remediation="Disable Shared Key access and enforce Microsoft Entra ID RBAC.",
            cwe="CWE-798",
            file_path=file_path,
        )

    net_acls = props.get("networkAcls") or {}
    if isinstance(net_acls, dict) and str(net_acls.get("defaultAction") or "").strip().lower() == "allow":
        _cloud_finding(
            findings,
            provider="azure",
            check_id="azure.storage.network_open",
            severity=Severity.MEDIUM,
            title=f"Azure Storage network ACLs default to Allow: {name}",
            description=f"Storage account '{name}' allows network traffic from all networks by default.",
            resource=name,
            evidence="networkAcls.defaultAction=Allow",
            remediation="Set networkAcls.defaultAction to Deny and allowlist trusted VNets/IPs or Private Endpoints.",
            cwe="CWE-284",
            file_path=file_path,
        )

    for sas in _as_list(acct.get("sas_policies")):
        if not isinstance(sas, dict):
            continue
        perms = str(sas.get("permissions") or "").lower()
        proto = str(sas.get("protocol") or "").lower()
        ip_restricted = _bool_value(sas.get("ip_restricted"))
        expiry_days = int(sas.get("expiry_days") or 0)
        issues: List[str] = []
        if any(p in perms for p in ("w", "d", "c")) and "l" in perms:
            issues.append(f"broad_perms={perms}")
        if "http," in proto or proto == "http":
            issues.append(f"insecure_protocol={proto}")
        if ip_restricted is False:
            issues.append("ip_restricted=false")
        if expiry_days > 90:
            issues.append(f"expiry_days={expiry_days}")
        if issues:
            tok = str(sas.get("token") or "")
            ev = ", ".join(issues)
            if tok:
                ev += f"; token={_sanitize_evidence(tok)}"
            _cloud_finding(
                findings,
                provider="azure",
                check_id="azure.storage.sas_overbroad",
                severity=Severity.HIGH,
                title=f"Azure Storage overbroad SAS policy: {name}/{sas.get('name') or 'sas'}",
                description="SAS configuration has excessive scope/lifetime: " + ", ".join(issues),
                resource=f"{name}/{sas.get('name') or 'sas'}",
                evidence=ev,
                remediation="Use short-lived, HTTPS-only, IP-restricted, least-privilege user delegation SAS tokens.",
                cwe="CWE-732",
                file_path=file_path,
            )


def _analyze_azure(findings: List[Finding], azure: Dict[str, Any]) -> None:
    rbac = azure.get("rbac") or {}
    if isinstance(rbac, dict):
        for ra in _as_list(rbac.get("role_assignments")):
            if not isinstance(ra, dict):
                continue
            role = str(ra.get("role") or "").strip()
            scope = str(ra.get("scope") or "").strip()
            principal = str(ra.get("principal") or "unknown")
            assignment_type = str(ra.get("assignment_type")
                                  or ra.get("state") or "").strip().lower()
            if assignment_type in ("eligible", "pim", "just-in-time",
                                   "just_in_time"):
                continue  # PIM eligible: not standing privilege
            principal_type = str(ra.get("principal_type")
                                 or ra.get("principalType") or "").lower()
            if principal_type == "guest" \
                    and role.lower() in _AZURE_OVERBROAD_ROLES \
                    and _is_broad_azure_scope(scope):
                _cloud_finding(
                    findings, provider="azure",
                    check_id="azure.rbac.guest_privileged",
                    severity=Severity.CRITICAL,
                    title=f"Azure guest principal holds {role}: {principal}",
                    description=f"External guest '{principal}' holds "
                                f"'{role}' at broad scope '{scope}'; a "
                                "compromised home tenant becomes this "
                                "subscription's problem.",
                    resource=principal,
                    evidence=f"principal_type=Guest role={role} scope={scope}",
                    remediation="Remove privileged roles from guests; use "
                                "PIM-eligible, narrowly scoped assignments.",
                    cwe="CWE-269")
                continue
            if role.lower() in _AZURE_OVERBROAD_ROLES and _is_broad_azure_scope(scope):
                _cloud_finding(
                    findings,
                    provider="azure",
                    check_id="azure.rbac.overbroad_role",
                    severity=Severity.HIGH,
                    title=f"Azure overbroad RBAC assignment ({role}) for {principal}",
                    description=f"Principal '{principal}' holds '{role}' at broad scope '{scope}'.",
                    resource=principal,
                    evidence=f"role={role} scope={scope}",
                    remediation="Grant least-privilege roles at resource-group or resource scope.",
                    cwe="CWE-269",
                )

        for rdef in _as_list(rbac.get("role_definitions")):
            if not isinstance(rdef, dict):
                continue
            rname = str(rdef.get("name") or "custom-role")
            props = rdef.get("properties") if isinstance(rdef.get("properties"), dict) else rdef
            scopes = _as_str_list(props.get("assignableScopes"))
            broad = any(_is_broad_azure_scope(s) for s in scopes) if scopes else False
            for perm in _as_list(props.get("permissions")):
                if not isinstance(perm, dict):
                    continue
                actions = [a.lower() for a in _as_str_list(perm.get("actions")) + _as_str_list(perm.get("dataActions"))]
                not_actions = [a.lower() for a in
                               _as_str_list(perm.get("notActions"))
                               + _as_str_list(perm.get("notDataActions"))]
                # Effective permissions are actions minus notActions: a
                # '*' role that merely carves out roleAssignments/write
                # is still near-Owner (roleDefinitions/write, runCommand,
                # data-plane reads all remain).
                if "*" in actions and "*" not in not_actions:
                    _cloud_finding(
                        findings,
                        provider="azure",
                        check_id="azure.rbac.custom_role_wildcard",
                        severity=Severity.CRITICAL if broad else Severity.HIGH,
                        title=f"Azure custom role grants wildcard actions: {rname}",
                        description=(
                            f"Custom role '{rname}' grants '*' actions "
                            f"over scope(s) {scopes}"
                            + (f"; notActions {not_actions} carve out only "
                               "a fraction of that surface."
                               if not_actions else ".")),
                        resource=rname,
                        evidence=f"actions={actions} notActions={not_actions} "
                                 f"assignableScopes={scopes}",
                        remediation="Replace wildcard actions with explicit operations and narrow assignableScopes.",
                        cwe="CWE-269",
                    )
                dangerous = sorted({
                    target for pattern in actions if pattern != "*"
                    for target in _AZURE_DANGEROUS_ACTIONS
                    if fnmatch.fnmatchcase(target, pattern)
                    and not any(fnmatch.fnmatchcase(target, na)
                                for na in not_actions)})
                if "*" in actions and not dangerous:
                    remaining = [
                        target for target in _AZURE_DANGEROUS_ACTIONS
                        if not any(fnmatch.fnmatchcase(target, na)
                                   for na in not_actions)]
                    if remaining:
                        dangerous = remaining[:3]
                if dangerous:
                    _cloud_finding(
                        findings,
                        provider="azure",
                        check_id="azure.rbac.dangerous_permissions",
                        severity=Severity.HIGH,
                        title=f"Azure custom role includes dangerous permissions: {rname}",
                        description=f"Role '{rname}' includes high-risk permission(s): {', '.join(dangerous)}.",
                        resource=rname,
                        evidence=f"dangerous={dangerous} assignableScopes={scopes}",
                        remediation="Remove role-assignment/runCommand/secret-read permissions unless strictly required.",
                        cwe="CWE-269",
                    )

    entra = azure.get("entra") or {}
    if isinstance(entra, dict):
        if _bool_value(entra.get("block_legacy_auth")) is False:
            _cloud_finding(
                findings,
                provider="azure",
                check_id="azure.auth.legacy_auth_allowed",
                severity=Severity.HIGH,
                title="Azure Entra legacy authentication not blocked",
                description="Legacy authentication protocols bypass modern MFA and Conditional Access controls.",
                resource="entra",
                evidence="block_legacy_auth=false",
                remediation="Enable Conditional Access policy blocking legacy authentication clients.",
                cwe="CWE-308",
            )
        if _bool_value(entra.get("require_mfa_privileged")) is False:
            _cloud_finding(
                findings,
                provider="azure",
                check_id="azure.auth.privileged_mfa_missing",
                severity=Severity.CRITICAL,
                title="Azure Entra MFA not enforced for privileged roles",
                description="Privileged directory roles do not require MFA via Conditional Access.",
                resource="entra",
                evidence="require_mfa_privileged=false",
                remediation="Enforce phishing-resistant MFA for all privileged Entra ID roles.",
                cwe="CWE-308",
            )
        if _bool_value(entra.get("guest_invite_unrestricted")) is True:
            _cloud_finding(
                findings,
                provider="azure",
                check_id="azure.auth.guest_invite_unrestricted",
                severity=Severity.MEDIUM,
                title="Azure Entra external guest invitations unrestricted",
                description="Any user can invite external guest accounts into the tenant.",
                resource="entra",
                evidence="guest_invite_unrestricted=true",
                remediation="Restrict guest invitations to Guest Inviter role and administrators.",
                cwe="CWE-284",
            )

    for acct in _as_list(azure.get("storage_accounts")):
        if isinstance(acct, dict):
            _analyze_azure_storage(findings, acct)

    for vm in _as_list(azure.get("vms")):
        if not isinstance(vm, dict):
            continue
        vname = str(vm.get("name") or "unknown-vm")
        secret_labels = _scan_config_secrets(
            vm.get("custom_data") or vm.get("user_data") or "")
        if secret_labels:
            _cloud_finding(
                findings, provider="azure",
                check_id="azure.vm.customdata_secret",
                severity=Severity.HIGH,
                title=f"Azure VM custom data embeds secret material: {vname}",
                description=f"VM '{vname}' custom data contains "
                            f"{', '.join(secret_labels)}; custom data is "
                            "readable via the Azure API and inside the VM.",
                resource=vname,
                evidence="secret labels (values redacted): "
                         + ", ".join(secret_labels),
                remediation="Fetch secrets at boot from Key Vault with the "
                            "managed identity; rotate embedded values.",
                cwe="CWE-798")
        if _bool_value(vm.get("metadata_egress_restricted")) is False:
            _cloud_finding(
                findings,
                provider="azure",
                check_id="azure.metadata.imds_unrestricted",
                severity=Severity.MEDIUM,
                title=f"Azure VM IMDS egress unrestricted: {vname}",
                description=f"VM '{vname}' does not restrict egress to 169.254.169.254/32 for untrusted processes.",
                resource=vname,
                evidence="metadata_egress_restricted=false",
                remediation="Apply host firewall/proxy rules limiting access to Azure IMDS endpoint.",
                cwe="CWE-918",
            )
        mi = vm.get("managed_identity") or {}
        if isinstance(mi, dict):
            mrole = str(mi.get("role") or "")
            mscope = str(mi.get("scope") or "")
            if mrole.lower() in _AZURE_OVERBROAD_ROLES and _is_broad_azure_scope(mscope):
                _cloud_finding(
                    findings,
                    provider="azure",
                    check_id="azure.metadata.managed_identity_overbroad",
                    severity=Severity.HIGH,
                    title=f"Azure VM managed identity overbroad ({mrole}): {vname}",
                    description=f"VM '{vname}' managed identity holds '{mrole}' at '{mscope}', amplifying IMDS SSRF impact.",
                    resource=vname,
                    evidence=f"managed_identity.role={mrole} scope={mscope}",
                    remediation="Scope managed identity permissions strictly to required resources.",
                    cwe="CWE-269",
                )

    _analyze_azure_logging(findings, azure)

    for nsg in _as_list(azure.get("network_security_groups")):
        if isinstance(nsg, dict):
            _analyze_azure_nsg(findings, nsg)

    for vault in _as_list(azure.get("key_vaults")):
        if isinstance(vault, dict):
            _analyze_azure_key_vault(findings, vault)

    for server in _as_list(azure.get("sql_servers")):
        if isinstance(server, dict):
            _analyze_azure_sql(findings, server)

    for aks in _as_list(azure.get("aks_clusters")):
        if not isinstance(aks, dict):
            continue
        aname = str(aks.get("name") or "unknown-aks")
        if _bool_value(aks.get("oidc_issuer_enabled")) is False or _bool_value(aks.get("workload_identity_enabled")) is False:
            _cloud_finding(
                findings,
                provider="azure",
                check_id="azure.metadata.aks_workload_identity_off",
                severity=Severity.HIGH,
                title=f"Azure AKS Workload Identity not enabled: {aname}",
                description=f"AKS cluster '{aname}' lacks OIDC/Workload Identity; pods risk abusing node IMDS.",
                resource=aname,
                evidence=f"oidc={aks.get('oidc_issuer_enabled')} workload_identity={aks.get('workload_identity_enabled')}",
                remediation="Enable OIDC issuer and Azure AD Workload Identity on AKS.",
                cwe="CWE-918",
            )
        authorized = _as_str_list(aks.get("authorized_ip_ranges"))
        if _bool_value(aks.get("private_cluster_enabled")) is False \
                and any(_is_world_source(c) for c in authorized):
            _cloud_finding(
                findings, provider="azure", check_id="azure.aks.public_api",
                severity=Severity.HIGH,
                title=f"Azure AKS API server open to the world: {aname}",
                description=f"Cluster '{aname}' is not private and its "
                            "authorized IP ranges include 0.0.0.0/0.",
                resource=aname,
                evidence=f"private_cluster_enabled=false ranges={authorized[:4]}",
                remediation="Use a private cluster or restrict authorized "
                            "IP ranges to trusted networks.",
                cwe="CWE-284")
        if _bool_value(aks.get("local_accounts_enabled")) is True:
            _cloud_finding(
                findings, provider="azure",
                check_id="azure.aks.local_accounts_enabled",
                severity=Severity.MEDIUM,
                title=f"Azure AKS local accounts enabled: {aname}",
                description=f"Cluster '{aname}' allows local admin accounts "
                            "that bypass Entra ID conditional access.",
                resource=aname, evidence="local_accounts_enabled=true",
                remediation="Disable local accounts and enforce Entra ID "
                            "RBAC for Kubernetes authorization.",
                cwe="CWE-862")


# ---------------------------------------------------------------------------
# Azure depth: NSG, Key Vault, SQL, AKS, logging
# ---------------------------------------------------------------------------

def _azure_nsg_rules(rules: Any) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for rule in _as_list(rules)[:512]:
        if not isinstance(rule, dict):
            continue
        props = rule.get("properties") if isinstance(
            rule.get("properties"), dict) else rule
        if str(props.get("direction") or "Inbound").strip().lower() != "inbound":
            continue
        sources = _as_str_list(props.get("source_address_prefix")
                               or props.get("sourceAddressPrefix"))
        sources += _as_str_list(props.get("source_address_prefixes")
                                or props.get("sourceAddressPrefixes"))
        ports = _parse_port_ranges(
            props.get("destination_port_ranges")
            or props.get("destinationPortRanges")
            or props.get("destination_port_range")
            or props.get("destinationPortRange") or "*")
        priority = props.get("priority")
        rows.append({
            "access": str(props.get("access") or "Allow").strip().lower(),
            "protocol": str(props.get("protocol") or "*").strip().lower(),
            "ports": ports, "sources": sources,
            "priority": int(priority) if isinstance(priority, (int, float))
            else None,
        })
    return rows


def _analyze_azure_nsg(findings: List[Finding], nsg: Dict[str, Any],
                       file_path: str = "") -> None:
    name = str(nsg.get("name") or "nsg")
    rules = nsg.get("security_rules") or nsg.get("securityRules") \
        or nsg.get("rules")
    _analyze_world_open_rules(
        findings, provider="azure", prefix="azure.network.nsg_world_open",
        resource=name, rules=_azure_nsg_rules(rules), file_path=file_path)


def _analyze_azure_key_vault(findings: List[Finding], vault: Dict[str, Any],
                             file_path: str = "") -> None:
    props = vault.get("properties") if isinstance(
        vault.get("properties"), dict) else vault
    name = str(vault.get("name") or props.get("name") or "key-vault")

    def flag(*keys: str) -> Optional[bool]:
        for key in keys:
            if key in props:
                return _bool_value(props.get(key))
            if key in vault:
                return _bool_value(vault.get(key))
        return None

    if flag("enablePurgeProtection", "purge_protection_enabled") is False:
        _cloud_finding(
            findings, provider="azure",
            check_id="azure.keyvault.purge_protection_disabled",
            severity=Severity.MEDIUM,
            title=f"Azure Key Vault purge protection disabled: {name}",
            description=f"Vault '{name}' allows permanent deletion of "
                        "soft-deleted secrets/keys, defeating recovery.",
            resource=name, evidence="enablePurgeProtection=false",
            remediation="Enable purge protection (it cannot be disabled "
                        "once on).",
            cwe="CWE-754", file_path=file_path)
    if flag("enableSoftDelete", "soft_delete_enabled") is False:
        _cloud_finding(
            findings, provider="azure",
            check_id="azure.keyvault.soft_delete_disabled",
            severity=Severity.MEDIUM,
            title=f"Azure Key Vault soft delete disabled: {name}",
            description=f"Vault '{name}' permanently deletes secrets/keys "
                        "immediately.",
            resource=name, evidence="enableSoftDelete=false",
            remediation="Enable soft delete with a retention window.",
            cwe="CWE-754", file_path=file_path)
    public_net = props.get("publicNetworkAccess",
                           vault.get("publicNetworkAccess"))
    public_flag = flag("public_network_access_enabled")
    net_acls = props.get("networkAcls") or props.get("network_acls") or {}
    default_action = str(net_acls.get("defaultAction")
                         or net_acls.get("default_action") or "").lower() \
        if isinstance(net_acls, dict) else ""
    if str(public_net or "").strip().lower() == "enabled" \
            or public_flag is True or default_action == "allow":
        _cloud_finding(
            findings, provider="azure",
            check_id="azure.keyvault.public_network_access",
            severity=Severity.HIGH,
            title=f"Azure Key Vault reachable from public networks: {name}",
            description=f"Vault '{name}' accepts data-plane traffic from "
                        "public networks instead of private endpoints / "
                        "firewall allowlists.",
            resource=name,
            evidence=f"publicNetworkAccess={public_net} "
                     f"networkAcls.defaultAction={default_action or 'unset'}",
            remediation="Disable public network access and use Private "
                        "Endpoints with networkAcls.defaultAction=Deny.",
            cwe="CWE-284", file_path=file_path)
    rbac_mode = flag("enableRbacAuthorization", "rbac_authorization_enabled",
                     "enable_rbac_authorization")
    if rbac_mode is True:
        return  # access policies are ignored in RBAC mode
    policies = vault.get("access_policies") or props.get("accessPolicies") \
        or props.get("access_policies") or []
    for policy in _as_list(policies)[:128]:
        if not isinstance(policy, dict):
            continue
        perms = policy.get("permissions") if isinstance(
            policy.get("permissions"), dict) else {}
        secrets = [str(s).lower() for s in _as_str_list(perms.get("secrets"))]
        keys = [str(s).lower() for s in _as_str_list(perms.get("keys"))]
        broad = ("all" in secrets or "purge" in secrets
                 or ({"get", "list"} <= set(secrets)
                     and bool({"set", "delete"} & set(secrets)))
                 or "all" in keys)
        if broad:
            principal = str(policy.get("object_id")
                            or policy.get("objectId") or "principal")
            _cloud_finding(
                findings, provider="azure",
                check_id="azure.keyvault.access_policy_broad",
                severity=Severity.HIGH,
                title=f"Azure Key Vault broad access policy: {name}",
                description=f"Vault '{name}' access policy for {principal} "
                            f"grants secrets={secrets} keys={keys} via the "
                            "legacy access-policy model.",
                resource=name,
                evidence=f"principal={principal} secrets={secrets} keys={keys}",
                remediation="Migrate to Azure RBAC data-plane roles scoped "
                            "to individual secrets; remove set/delete/purge "
                            "from readers.",
                cwe="CWE-269", file_path=file_path)


def _analyze_azure_sql(findings: List[Finding], server: Dict[str, Any],
                       file_path: str = "") -> None:
    props = server.get("properties") if isinstance(
        server.get("properties"), dict) else server
    name = str(server.get("name") or "sql-server")
    public = _bool_value(props.get(
        "public_network_access_enabled",
        props.get("publicNetworkAccess") == "Enabled"
        if "publicNetworkAccess" in props else None))
    world_rule = False
    azure_services_rule = False
    for rule in _as_list(server.get("firewall_rules")
                         or props.get("firewall_rules"))[:128]:
        if not isinstance(rule, dict):
            continue
        start = str(rule.get("start_ip") or rule.get("startIpAddress") or "")
        end = str(rule.get("end_ip") or rule.get("endIpAddress") or "")
        if start == "0.0.0.0" and end == "255.255.255.255":
            world_rule = True
        elif start == "0.0.0.0" and end == "0.0.0.0":
            # Azure's special "allow Azure services" rule: any Azure
            # tenant's resources, not the whole internet.
            azure_services_rule = True
    if world_rule:
        _cloud_finding(
            findings, provider="azure",
            check_id="azure.sql.firewall_world_open",
            severity=Severity.CRITICAL,
            title=f"Azure SQL firewall open to the whole internet: {name}",
            description=f"Server '{name}' firewall rule 0.0.0.0-"
                        "255.255.255.255 admits every IPv4 source.",
            resource=name, evidence="firewall 0.0.0.0-255.255.255.255",
            remediation="Remove the world rule; use Private Endpoints or "
                        "narrow IP allowlists.",
            cwe="CWE-284", file_path=file_path)
    elif public is True:
        _cloud_finding(
            findings, provider="azure",
            check_id="azure.sql.public_access",
            severity=Severity.MEDIUM if azure_services_rule else Severity.HIGH,
            title=f"Azure SQL public network access enabled: {name}",
            description=f"Server '{name}' accepts public-network "
                        "connections"
                        + (" including the allow-Azure-services rule, which "
                           "admits resources from any Azure tenant."
                           if azure_services_rule else "."),
            resource=name,
            evidence="public_network_access_enabled=true"
                     + (" azure_services_rule=true" if azure_services_rule
                        else ""),
            remediation="Disable public network access and use Private "
                        "Endpoints.",
            cwe="CWE-284", file_path=file_path)
    tls = str(props.get("minimal_tls_version")
              or props.get("minimalTlsVersion") or "").strip()
    if tls in ("1.0", "1.1", "TLS1_0", "TLS1_1"):
        _cloud_finding(
            findings, provider="azure", check_id="azure.sql.tls_outdated",
            severity=Severity.MEDIUM,
            title=f"Azure SQL minimum TLS outdated ({tls}): {name}",
            description=f"Server '{name}' allows TLS {tls}.",
            resource=name, evidence=f"minimal_tls_version={tls}",
            remediation="Set minimum TLS version to 1.2 or higher.",
            cwe="CWE-327", file_path=file_path)


def _analyze_azure_logging(findings: List[Finding],
                           azure: Dict[str, Any]) -> None:
    logging = azure.get("logging") if isinstance(
        azure.get("logging"), dict) else {}
    if not logging:
        return
    defender = logging.get("defender")
    if _enabled_flag(defender) is False:
        _cloud_finding(
            findings, provider="azure",
            check_id="azure.logging.defender_disabled",
            severity=Severity.MEDIUM,
            title="Microsoft Defender for Cloud disabled",
            description="Provided configuration shows Defender plans "
                        "disabled, reducing workload threat detection.",
            resource="defender", evidence="defender.enabled=false",
            remediation="Enable Defender plans for servers, storage, "
                        "Key Vault and databases.",
            cwe="CWE-778")
    diag = logging.get("diagnostic_settings")
    retention = logging.get("activity_log_retention_days")
    gaps: List[str] = []
    if _enabled_flag(diag) is False:
        gaps.append("diagnostic settings disabled")
    if isinstance(retention, (int, float)) and retention < 365:
        gaps.append(f"activity log retention {int(retention)}d (<365d)")
    if gaps:
        _cloud_finding(
            findings, provider="azure",
            check_id="azure.logging.diagnostic_gap",
            severity=Severity.MEDIUM,
            title="Azure diagnostic/activity-log coverage gaps",
            description="Provided logging configuration has gap(s): "
                        + ", ".join(gaps) + ".",
            resource="azure-logging", evidence=", ".join(gaps),
            remediation="Send activity and resource logs to Log Analytics "
                        "with at least a year of retention.",
            cwe="CWE-778")


# ---------------------------------------------------------------------------
# GCP checks
# ---------------------------------------------------------------------------

_GCP_PUBLIC_MEMBERS = frozenset({"allusers", "allauthenticatedusers"})
_GCP_PRIMITIVE_ROLES = frozenset({"roles/owner", "roles/editor"})
_GCP_PRIVESC_ROLES = frozenset({
    "roles/iam.securityadmin",
    "roles/iam.serviceaccountadmin",
    "roles/iam.serviceaccounttokencreator",
    "roles/iam.serviceaccountkeyadmin",
    "roles/iam.workloadidentitypooladmin",
    "roles/resourcemanager.organizationadmin",
    "roles/cloudfunctions.admin",
    "roles/run.admin",
    "roles/deploymentmanager.editor",
})


def _is_default_gcp_sa(member: str) -> bool:
    low = member.lower()
    return "-compute@developer.gserviceaccount.com" in low or "@appspot.gserviceaccount.com" in low


def _analyze_gcp_bindings(
    findings: List[Finding],
    iam_policy: Any,
    resource_name: str,
    *,
    is_storage: bool = False,
    file_path: str = "",
) -> None:
    if not isinstance(iam_policy, dict):
        return
    for binding in _as_list(iam_policy.get("bindings")):
        if not isinstance(binding, dict):
            continue
        role = str(binding.get("role") or "").strip()
        role_low = role.lower()
        members = _as_str_list(binding.get("members"))
        cond = binding.get("condition")
        cond_note = f" (condition: {cond.get('expression')})" if isinstance(cond, dict) and cond.get("expression") else ""
        cond_strength = _gcp_condition_strength(cond)
        if cond_strength == "weak" and (
                role_low in _GCP_PRIMITIVE_ROLES
                or role_low in _GCP_PRIVESC_ROLES
                or any(m.strip().lower() in _GCP_PUBLIC_MEMBERS
                       for m in members)):
            _cloud_finding(
                findings, provider="gcp",
                check_id="gcp.iam.ineffective_condition",
                severity=Severity.MEDIUM,
                title=f"GCP IAM condition narrows nothing ({role}): "
                      f"{resource_name}",
                description=(
                    f"Binding of {role} on '{resource_name}' carries a "
                    "condition that is always true, expired, or scoped to "
                    "every project resource, so it does not mitigate the "
                    "grant."),
                resource=resource_name,
                evidence=f"role={role}{cond_note}",
                remediation="Scope the condition to a specific resource "
                            "and a future expiry, or remove the grant.",
                cwe="CWE-863", file_path=file_path)

        for member in members:
            m_low = member.strip().lower()
            if m_low in _GCP_PUBLIC_MEMBERS:
                check_id = "gcp.storage.public_binding" if is_storage else "gcp.iam.public_member"
                admin_like = "admin" in role_low or "owner" in role_low or "editor" in role_low
                _cloud_finding(
                    findings,
                    provider="gcp",
                    check_id=check_id,
                    severity=Severity.CRITICAL if admin_like else Severity.HIGH,
                    title=f"GCP public IAM binding ({member} -> {role}): {resource_name}",
                    description=f"Resource '{resource_name}' grants {role} to {member}{cond_note}.",
                    resource=resource_name,
                    evidence=f"role={role} member={member}{cond_note}",
                    remediation="Remove allUsers/allAuthenticatedUsers from IAM bindings.",
                    cwe="CWE-276",
                    file_path=file_path,
                )
            elif not is_storage and cond_strength != "strong":
                if role_low in _GCP_PRIMITIVE_ROLES:
                    _cloud_finding(
                        findings,
                        provider="gcp",
                        check_id="gcp.iam.primitive_role",
                        severity=Severity.HIGH if _is_default_gcp_sa(m_low) or role_low == "roles/owner" else Severity.MEDIUM,
                        title=f"GCP primitive role assigned ({role}): {member}",
                        description=f"Member '{member}' holds overly broad primitive role '{role}' on '{resource_name}'.",
                        resource=resource_name,
                        evidence=f"role={role} member={member}",
                        remediation="Replace primitive roles with granular predefined or custom IAM roles.",
                        cwe="CWE-269",
                        file_path=file_path,
                    )
                if role_low in _GCP_PRIVESC_ROLES:
                    _cloud_finding(
                        findings,
                        provider="gcp",
                        check_id="gcp.iam.privilege_escalation",
                        severity=Severity.HIGH,
                        title=f"GCP privilege-escalation role ({role}): {member}",
                        description=f"Member '{member}' holds sensitive role '{role}' on '{resource_name}'.",
                        resource=resource_name,
                        evidence=f"role={role} member={member}",
                        remediation="Restrict impersonation/key-admin/IAM-admin roles using conditions and PAM.",
                        cwe="CWE-269",
                        file_path=file_path,
                    )
                if m_low.startswith("principalset://") and m_low.endswith("/*"):
                    _cloud_finding(
                        findings,
                        provider="gcp",
                        check_id="gcp.iam.workload_identity_unrestricted",
                        severity=Severity.HIGH,
                        title=f"GCP Workload Identity principalSet wildcard: {resource_name}",
                        description=f"Workload Identity binding '{member}' grants {role} with a wildcard selector.",
                        resource=resource_name,
                        evidence=f"role={role} member={member}",
                        remediation="Restrict principalSet:// bindings to specific attribute.repository or subject values.",
                        cwe="CWE-284",
                        file_path=file_path,
                    )


def _analyze_gcp(findings: List[Finding], gcp: Dict[str, Any]) -> None:
    project_id = str(gcp.get("project_id") or "gcp-project")
    _analyze_gcp_bindings(findings, gcp.get("iam_policy"), project_id, is_storage=False)
    _analyze_gcp_custom_roles(findings, gcp)
    _analyze_gcp_impersonation(findings, gcp)
    _analyze_gcp_firewall(findings, gcp)
    _analyze_gcp_logging(findings, gcp)
    for sql_inst in _as_list(gcp.get("cloud_sql_instances")):
        if isinstance(sql_inst, dict):
            _analyze_gcp_sql(findings, sql_inst)

    for sa in _as_list(gcp.get("service_accounts")):
        if not isinstance(sa, dict):
            continue
        email = str(sa.get("email") or sa.get("client_email") or "service-account")
        if int(sa.get("user_managed_keys") or 0) > 0:
            _cloud_finding(
                findings,
                provider="gcp",
                check_id="gcp.iam.sa_user_managed_key",
                severity=Severity.HIGH,
                title=f"GCP service account has user-managed keys: {email}",
                description=f"Service account '{email}' has {sa.get('user_managed_keys')} active user-managed key(s).",
                resource=email,
                evidence=f"user_managed_keys={sa.get('user_managed_keys')}",
                remediation="Remove user-managed keys and use Workload Identity Federation or short-lived tokens.",
                cwe="CWE-798",
            )

    org_policies = gcp.get("org_policies") or {}
    if isinstance(org_policies, dict):
        for constraint, val in org_policies.items():
            enforced = None
            if isinstance(val, dict):
                enforced = _bool_value(val.get("enforced"))
                list_policy = val.get("list_policy") \
                    if isinstance(val.get("list_policy"), dict) else val
                allowed = [str(v).lower() for v in _as_str_list(
                    list_policy.get("allowed_values")
                    or list_policy.get("allowedValues"))]
                if any(v in ("all", "*") for v in allowed):
                    enforced = False
                bool_policy = val.get("boolean_policy")
                if isinstance(bool_policy, dict) and _bool_value(
                        bool_policy.get("enforced")) is False:
                    enforced = False
            else:
                enforced = _bool_value(val)
            if enforced is False:
                _cloud_finding(
                    findings,
                    provider="gcp",
                    check_id="gcp.iam.org_policy_weak",
                    severity=Severity.MEDIUM,
                    title=f"GCP organization policy not enforced: {constraint}",
                    description=f"Recommended organization policy constraint '{constraint}' is disabled.",
                    resource=project_id,
                    evidence=f"{constraint}=false",
                    remediation=f"Enforce organization policy constraint '{constraint}'.",
                    cwe="CWE-276",
                )

    for bucket in _as_list(gcp.get("storage_buckets")):
        if not isinstance(bucket, dict):
            continue
        bname = str(bucket.get("name") or "gcs-bucket")
        _analyze_gcp_bindings(findings, bucket.get("iam_policy"), bname, is_storage=True)
        for entry in _as_list(bucket.get("acl"))[:128]:
            if not isinstance(entry, dict):
                continue
            entity = str(entry.get("entity") or "").strip()
            acl_role = str(entry.get("role") or "").upper()
            if entity.lower() in ("allusers", "allauthenticatedusers"):
                _cloud_finding(
                    findings, provider="gcp",
                    check_id="gcp.storage.public_binding",
                    severity=(Severity.CRITICAL if acl_role in
                              ("WRITER", "OWNER") else Severity.HIGH),
                    title=f"GCP GCS legacy ACL grants {entity} "
                          f"{acl_role}: {bname}",
                    description=f"Bucket '{bname}' ACL grants {acl_role} "
                                f"to {entity} outside IAM policy.",
                    resource=bname,
                    evidence=f"entity={entity} role={acl_role}",
                    remediation="Remove public ACL entries and enable "
                                "uniform bucket-level access.",
                    cwe="CWE-276")
        ubla = bucket.get("uniformBucketLevelAccess")
        ubla_on = _bool_value(ubla.get("enabled")) if isinstance(ubla, dict) else _bool_value(ubla)
        if ubla_on is False:
            _cloud_finding(
                findings,
                provider="gcp",
                check_id="gcp.storage.ubla_disabled",
                severity=Severity.MEDIUM,
                title=f"GCP GCS uniform bucket-level access disabled: {bname}",
                description=f"Bucket '{bname}' still allows legacy object ACLs alongside IAM policies.",
                resource=bname,
                evidence="uniformBucketLevelAccess.enabled=false",
                remediation="Enable uniform bucket-level access on GCS buckets.",
                cwe="CWE-732",
            )
        pap = str(bucket.get("publicAccessPrevention") or "").strip().lower()
        if pap and pap != "enforced":
            _cloud_finding(
                findings,
                provider="gcp",
                check_id="gcp.storage.public_access_prevention_off",
                severity=Severity.MEDIUM,
                title=f"GCP GCS public access prevention not enforced ({pap}): {bname}",
                description=f"Bucket '{bname}' sets publicAccessPrevention to '{pap}'.",
                resource=bname,
                evidence=f"publicAccessPrevention={pap}",
                remediation="Set publicAccessPrevention to 'enforced' on private buckets.",
                cwe="CWE-276",
            )
        if _bool_value(bucket.get("versioning")) is False:
            _cloud_finding(
                findings,
                provider="gcp",
                check_id="gcp.storage.versioning_disabled",
                severity=Severity.LOW,
                title=f"GCP GCS object versioning disabled: {bname}",
                description=f"Bucket '{bname}' has object versioning disabled.",
                resource=bname,
                evidence="versioning=false",
                remediation="Enable object versioning on critical GCS buckets.",
                cwe="CWE-754",
            )
        if _bool_value(bucket.get("logging")) is False:
            _cloud_finding(
                findings,
                provider="gcp",
                check_id="gcp.storage.logging_disabled",
                severity=Severity.LOW,
                title=f"GCP GCS access logging disabled: {bname}",
                description=f"Bucket '{bname}' has access logging disabled.",
                resource=bname,
                evidence="logging=false",
                remediation="Enable GCS usage logs or Cloud Audit Logs for data access.",
                cwe="CWE-778",
            )

    for inst in _as_list(gcp.get("compute_instances")):
        if not isinstance(inst, dict):
            continue
        iname = str(inst.get("name") or "gce-instance")
        meta = inst.get("metadata") or {}
        if isinstance(meta, dict):
            if _bool_value(meta.get("disable-legacy-endpoints")) is not True:
                _cloud_finding(
                    findings,
                    provider="gcp",
                    check_id="gcp.metadata.legacy_endpoints_enabled",
                    severity=Severity.HIGH,
                    title=f"GCP Compute legacy metadata endpoints enabled: {iname}",
                    description=(
                        f"Instance '{iname}' does not set metadata disable-legacy-endpoints='true', "
                        "allowing metadata queries without Metadata-Flavor: Google."
                    ),
                    resource=iname,
                    evidence=f"disable-legacy-endpoints={meta.get('disable-legacy-endpoints')}",
                    remediation="Set metadata 'disable-legacy-endpoints=true' at project or instance level.",
                    cwe="CWE-918",
                )
            if _bool_value(meta.get("block-project-ssh-keys")) is False:
                _cloud_finding(
                    findings,
                    provider="gcp",
                    check_id="gcp.metadata.project_ssh_keys_allowed",
                    severity=Severity.LOW,
                    title=f"GCP Compute allows project-wide SSH keys: {iname}",
                    description=f"Instance '{iname}' allows project-wide SSH keys via metadata.",
                    resource=iname,
                    evidence="block-project-ssh-keys=false",
                    remediation="Set metadata 'block-project-ssh-keys=true' and prefer OS Login.",
                    cwe="CWE-284",
                )
        for sa in _as_list(inst.get("service_accounts")):
            if not isinstance(sa, dict):
                continue
            email = str(sa.get("email") or "")
            scopes = _as_str_list(sa.get("scopes"))
            full_scope = any("cloud-platform" in s.lower() for s in scopes)
            if _is_default_gcp_sa(email) and full_scope:
                _cloud_finding(
                    findings,
                    provider="gcp",
                    check_id="gcp.metadata.default_sa_full_scopes",
                    severity=Severity.HIGH,
                    title=f"GCP Compute uses default SA with full cloud-platform scope: {iname}",
                    description=f"Instance '{iname}' runs as default SA '{email}' with cloud-platform scope.",
                    resource=iname,
                    evidence=f"email={email} scopes={scopes}",
                    remediation="Use a dedicated least-privilege service account and narrow OAuth scopes.",
                    cwe="CWE-269",
                )

    for gke in _as_list(gcp.get("gke_clusters")):
        if not isinstance(gke, dict):
            continue
        gname = str(gke.get("name") or "gke-cluster")
        wmc = gke.get("workloadMetadataConfig") or {}
        mode = str(wmc.get("mode") if isinstance(wmc, dict) else "").strip().upper()
        if mode != "GKE_METADATA":
            _cloud_finding(
                findings,
                provider="gcp",
                check_id="gcp.metadata.gke_concealment_disabled",
                severity=Severity.HIGH,
                title=f"GCP GKE metadata server concealment disabled: {gname}",
                description=(
                    f"GKE cluster '{gname}' uses workloadMetadataConfig.mode='{mode or 'unset'}'; "
                    "pods can access the node's metadata service and service account token."
                ),
                resource=gname,
                evidence=f"workloadMetadataConfig.mode={mode or 'unset'}",
                remediation="Enable Workload Identity and set workloadMetadataConfig.mode to GKE_METADATA.",
                cwe="CWE-918",
            )
        if _bool_value(gke.get("disable_legacy_endpoints")) is False:
            _cloud_finding(
                findings,
                provider="gcp",
                check_id="gcp.metadata.legacy_endpoints_enabled",
                severity=Severity.HIGH,
                title=f"GCP GKE legacy metadata endpoints enabled: {gname}",
                description=f"GKE cluster '{gname}' does not disable legacy metadata endpoints.",
                resource=gname,
                evidence="disable_legacy_endpoints=false",
                remediation="Set disable-legacy-endpoints='true' on GKE node pools.",
                cwe="CWE-918",
            )
        private_cfg = gke.get("private_cluster_config") \
            or gke.get("privateClusterConfig") or {}
        private_nodes = None
        if isinstance(private_cfg, dict):
            private_nodes = _bool_value(private_cfg.get(
                "enable_private_nodes",
                private_cfg.get("enablePrivateNodes")))
        if private_nodes is False:
            _cloud_finding(
                findings, provider="gcp", check_id="gcp.gke.public_nodes",
                severity=Severity.MEDIUM,
                title=f"GCP GKE nodes have public IPs: {gname}",
                description=f"Cluster '{gname}' does not enable private "
                            "nodes, so nodes are reachable from the "
                            "internet subject to firewall rules.",
                resource=gname, evidence="enable_private_nodes=false",
                remediation="Enable private nodes (and a private endpoint "
                            "where possible).",
                cwe="CWE-284")
        master_nets = _as_str_list(gke.get("master_authorized_networks")
                                   or gke.get("masterAuthorizedNetworks"))
        if any(_is_world_source(n) for n in master_nets):
            _cloud_finding(
                findings, provider="gcp",
                check_id="gcp.gke.master_authorized_networks_open",
                severity=Severity.HIGH,
                title=f"GCP GKE control plane open to the world: {gname}",
                description=f"Cluster '{gname}' authorizes 0.0.0.0/0 to "
                            "reach the Kubernetes API endpoint.",
                resource=gname,
                evidence=f"master_authorized_networks={master_nets[:4]}",
                remediation="Restrict master authorized networks to "
                            "trusted ranges or use a private endpoint.",
                cwe="CWE-284")
        if _bool_value(gke.get("enable_legacy_abac",
                               gke.get("enableLegacyAbac"))) is True:
            _cloud_finding(
                findings, provider="gcp",
                check_id="gcp.gke.legacy_abac_enabled",
                severity=Severity.HIGH,
                title=f"GCP GKE legacy ABAC enabled: {gname}",
                description=f"Cluster '{gname}' enables legacy ABAC, "
                            "which grants broad static permissions "
                            "bypassing RBAC.",
                resource=gname, evidence="enable_legacy_abac=true",
                remediation="Disable legacy ABAC and use Kubernetes RBAC "
                            "with Google IAM.",
                cwe="CWE-862")


# ---------------------------------------------------------------------------
# GCP depth: custom roles, conditional bindings, impersonation, firewall,
# Cloud SQL, GKE, audit logging
# ---------------------------------------------------------------------------

_GCP_DANGEROUS_PERMISSIONS = frozenset({
    "iam.serviceaccounts.actas",
    "iam.serviceaccounts.getaccesstoken",
    "iam.serviceaccounts.signblob",
    "iam.serviceaccounts.signjwt",
    "iam.serviceaccountkeys.create",
    "iam.roles.update",
    "iam.roles.create",
    "resourcemanager.projects.setiampolicy",
    "resourcemanager.organizations.setiampolicy",
    "resourcemanager.folders.setiampolicy",
    "cloudfunctions.functions.create",
    "cloudfunctions.functions.update",
    "run.services.create",
    "run.services.update",
    "deploymentmanager.deployments.create",
    "compute.instances.setserviceaccount",
    "storage.buckets.setiampolicy",
    "secretmanager.secrets.get",
    "secretmanager.versions.access",
})


def _gcp_condition_strength(condition: Any) -> str:
    """'strong' | 'weak' | 'none' for a GCP IAM binding condition (CEL)."""
    if not isinstance(condition, dict):
        return "none"
    expr = str(condition.get("expression") or "").strip()
    if not expr:
        return "none"
    low = expr.lower()
    if low in ("true", "1 == 1") or "|| true" in low or "true ||" in low:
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
                return "weak"  # expired: latent grant, condition spent
        except ValueError:
            pass
    if re.search(r"resource\.name\s*==\s*'[^']+'", low):
        return "strong"
    if re.search(r"resource\.name\.startswith\('projects/[^/']+/(?:"
                 r"serviceaccounts|buckets|instances)/[^']+'\)", low):
        return "strong"
    if expiry:
        return "strong"
    if "resource.name.startswith('projects/')" in low.replace(" ", "") \
            or 'resource.name.startswith("projects/")' in low.replace(" ", ""):
        return "weak"
    return "weak" if "true" in low else "none"


def _analyze_gcp_custom_roles(findings: List[Finding],
                              gcp: Dict[str, Any]) -> None:
    for role in _as_list(gcp.get("custom_roles"))[:256]:
        if not isinstance(role, dict):
            continue
        name = str(role.get("title") or role.get("name") or "custom-role")
        perms = [str(p).lower() for p in _as_str_list(
            role.get("includedPermissions") or role.get("included_permissions")
            or role.get("permissions"))]
        if "*" in perms:
            _cloud_finding(
                findings, provider="gcp",
                check_id="gcp.iam.custom_role_dangerous",
                severity=Severity.CRITICAL,
                title=f"GCP custom role grants wildcard permission: {name}",
                description=f"Custom role '{name}' includes '*'.",
                resource=name, evidence="includedPermissions=['*']",
                remediation="Replace '*' with explicit permissions.",
                cwe="CWE-269")
            continue
        dangerous = sorted(set(perms) & _GCP_DANGEROUS_PERMISSIONS)
        if dangerous:
            _cloud_finding(
                findings, provider="gcp",
                check_id="gcp.iam.custom_role_dangerous",
                severity=Severity.HIGH,
                title=f"GCP custom role includes escalation permissions: {name}",
                description=(
                    f"Custom role '{name}' includes {dangerous}, which "
                    "enable service-account impersonation or IAM policy "
                    "rewrites."),
                resource=name, evidence=f"dangerous={dangerous}",
                remediation="Remove actAs/token/setIamPolicy permissions or "
                            "gate the role behind PAM and conditions.",
                cwe="CWE-269")


def _analyze_gcp_impersonation(findings: List[Finding],
                               gcp: Dict[str, Any]) -> None:
    """Token-creator on a powerful SA is a one-hop escalation chain."""
    powerful: Dict[str, List[str]] = {}
    policy = gcp.get("iam_policy") if isinstance(
        gcp.get("iam_policy"), dict) else {}
    for binding in _as_list(policy.get("bindings")):
        if not isinstance(binding, dict):
            continue
        role = str(binding.get("role") or "")
        role_low = role.lower()
        is_powerful = (
            role_low in _GCP_PRIMITIVE_ROLES
            or role_low in _GCP_PRIVESC_ROLES
            or role_low.endswith(".admin")
            or role_low in ("roles/iam.securityadmin",))
        if not is_powerful:
            continue
        for member in _as_str_list(binding.get("members")):
            if member.lower().startswith("serviceaccount:"):
                email = member.split(":", 1)[1].strip().lower()
                powerful.setdefault(email, []).append(role)
    if not powerful:
        return
    for sa in _as_list(gcp.get("service_accounts"))[:512]:
        if not isinstance(sa, dict):
            continue
        email = str(sa.get("email") or sa.get("client_email") or "")
        roles_held = powerful.get(email.lower())
        if not roles_held:
            continue
        sa_policy = sa.get("iam_policy") if isinstance(
            sa.get("iam_policy"), dict) else {}
        for binding in _as_list(sa_policy.get("bindings")):
            if not isinstance(binding, dict):
                continue
            role_low = str(binding.get("role") or "").lower()
            if role_low not in ("roles/iam.serviceaccounttokencreator",
                                "roles/iam.serviceaccountuser",
                                "roles/iam.workloadidentityuser"):
                continue
            if _gcp_condition_strength(binding.get("condition")) == "strong":
                continue
            members = _as_str_list(binding.get("members"))
            _cloud_finding(
                findings, provider="gcp",
                check_id="gcp.iam.sa_impersonation_chain",
                severity=Severity.HIGH,
                title=f"GCP impersonation chain into powerful SA {email}",
                description=(
                    f"{members} can impersonate {email} "
                    f"({binding.get('role')}), and that service account "
                    f"holds {roles_held} on the project: one hop to "
                    "project-level privilege."),
                resource=email,
                evidence=f"impersonators={members[:4]} sa_roles={roles_held}",
                remediation="Remove token-creator/user grants on powerful "
                            "service accounts, or add resource/time "
                            "conditions and PAM approval.",
                cwe="CWE-269")


def _gcp_firewall_rules(rules: Any) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for rule in _as_list(rules)[:512]:
        if not isinstance(rule, dict):
            continue
        if _bool_value(rule.get("disabled")) is True:
            continue
        if str(rule.get("direction") or "INGRESS").strip().upper() != "INGRESS":
            continue
        sources = _as_str_list(rule.get("sourceRanges")
                               or rule.get("source_ranges"))
        priority = rule.get("priority")
        priority = int(priority) if isinstance(priority, (int, float)) else 1000
        for access, key in (("allow", "allowed"), ("deny", "denied"),
                            ("allow", "allow"), ("deny", "deny")):
            for entry in _as_list(rule.get(key)):
                if not isinstance(entry, dict):
                    continue
                protocol = str(entry.get("IPProtocol")
                               or entry.get("protocol") or "all").lower()
                ports_raw = entry.get("ports")
                ports = _parse_port_ranges(ports_raw) if ports_raw \
                    else [(0, 65535)]
                rows.append({"access": access, "protocol": protocol,
                             "ports": ports, "sources": sources,
                             "priority": priority,
                             "name": str(rule.get("name") or "firewall")})
    return rows


def _analyze_gcp_firewall(findings: List[Finding],
                          gcp: Dict[str, Any]) -> None:
    rows = _gcp_firewall_rules(gcp.get("firewall_rules")
                               or gcp.get("firewallRules"))
    # Group by rule name so a covering deny in another rule suppresses.
    denies = [r for r in rows if r["access"] == "deny"]
    for row in rows:
        if row["access"] != "allow":
            continue
        _analyze_world_open_rules(
            findings, provider="gcp",
            prefix="gcp.network.firewall_world_open",
            resource=row["name"], rules=[row] + denies)


def _analyze_gcp_sql(findings: List[Finding], inst: Dict[str, Any],
                     file_path: str = "") -> None:
    name = str(inst.get("name") or "cloud-sql")
    settings = inst.get("settings") if isinstance(
        inst.get("settings"), dict) else inst
    ip_cfg = settings.get("ipConfiguration") or settings.get(
        "ip_configuration") or {}
    if not isinstance(ip_cfg, dict):
        ip_cfg = {}
    networks = [str(n.get("value") or "") if isinstance(n, dict) else str(n)
                for n in _as_list(ip_cfg.get("authorizedNetworks")
                                  or ip_cfg.get("authorized_networks"))]
    if any(_is_world_source(n) for n in networks):
        _cloud_finding(
            findings, provider="gcp",
            check_id="gcp.sql.authorized_network_world",
            severity=Severity.CRITICAL,
            title=f"GCP Cloud SQL authorized network is the world: {name}",
            description=f"Instance '{name}' authorizes 0.0.0.0/0, so any "
                        "internet host may attempt database logins.",
            resource=name, evidence=f"authorizedNetworks={networks[:4]}",
            remediation="Remove 0.0.0.0/0; use private IP / Cloud SQL "
                        "Auth Proxy with IAM authentication.",
            cwe="CWE-284", file_path=file_path)
    if _bool_value(ip_cfg.get("ipv4Enabled",
                              ip_cfg.get("ipv4_enabled"))) is True:
        _cloud_finding(
            findings, provider="gcp", check_id="gcp.sql.public_ip",
            severity=Severity.HIGH,
            title=f"GCP Cloud SQL has a public IPv4 address: {name}",
            description=f"Instance '{name}' enables a public IP instead "
                        "of private-IP-only access.",
            resource=name, evidence="ipv4Enabled=true",
            remediation="Disable public IP and use private services access.",
            cwe="CWE-284", file_path=file_path)
    if _bool_value(ip_cfg.get("requireSsl",
                              ip_cfg.get("require_ssl"))) is False:
        _cloud_finding(
            findings, provider="gcp", check_id="gcp.sql.ssl_not_required",
            severity=Severity.MEDIUM,
            title=f"GCP Cloud SQL does not require SSL: {name}",
            description=f"Instance '{name}' accepts unencrypted database "
                        "connections.",
            resource=name, evidence="requireSsl=false",
            remediation="Require SSL/TLS for all Cloud SQL connections.",
            cwe="CWE-319", file_path=file_path)


def _analyze_gcp_logging(findings: List[Finding],
                         gcp: Dict[str, Any]) -> None:
    logging = gcp.get("logging") if isinstance(gcp.get("logging"), dict) \
        else {}
    if not logging:
        return
    gaps: List[str] = []
    for cfg in _as_list(logging.get("audit_log_config"))[:64]:
        if not isinstance(cfg, dict):
            continue
        service = str(cfg.get("service") or "allServices")
        log_types = [str(x).upper() for x in _as_str_list(
            cfg.get("log_types") or cfg.get("logTypes"))]
        if _bool_value(cfg.get("data_read_enabled")) is False \
                or (log_types and "DATA_READ" not in log_types):
            gaps.append(f"{service}: DATA_READ audit logs off")
        if _bool_value(cfg.get("data_write_enabled")) is False:
            gaps.append(f"{service}: DATA_WRITE audit logs off")
    if _enabled_flag(logging.get("audit_logs")) is False:
        gaps.append("audit logs disabled")
    if gaps:
        _cloud_finding(
            findings, provider="gcp", check_id="gcp.logging.audit_log_gap",
            severity=Severity.MEDIUM,
            title="GCP Cloud Audit Log coverage gaps",
            description="Provided logging configuration has gap(s): "
                        + ", ".join(gaps[:6]) + ".",
            resource=str(gcp.get("project_id") or "gcp-project"),
            evidence=", ".join(gaps[:6]),
            remediation="Enable DATA_READ/DATA_WRITE audit logs for "
                        "sensitive services and export them to a locked "
                        "log bucket.",
            cwe="CWE-778")


# ---------------------------------------------------------------------------
# Terraform plan JSON (terraform show -json) -> same analyzers
# ---------------------------------------------------------------------------

def _is_terraform_plan(doc: Any) -> bool:
    return isinstance(doc, dict) and (
        isinstance(doc.get("planned_values"), dict)
        or isinstance(doc.get("resource_changes"), list)
        or ("terraform_version" in doc and "variables" in doc))


def _iter_plan_resources(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    resources: List[Dict[str, Any]] = []

    def walk(module: Any, depth: int) -> None:
        if depth > 6 or not isinstance(module, dict) \
                or len(resources) >= 2000:
            return
        for res in _as_list(module.get("resources")):
            if isinstance(res, dict) and len(resources) < 2000:
                resources.append(res)
        for child in _as_list(module.get("child_modules")):
            walk(child, depth + 1)

    planned = doc.get("planned_values")
    if isinstance(planned, dict):
        walk(planned.get("root_module"), 0)
    if resources:
        return resources
    for change in _as_list(doc.get("resource_changes"))[:2000]:
        if not isinstance(change, dict):
            continue
        body = change.get("change") if isinstance(
            change.get("change"), dict) else {}
        actions = [str(a) for a in _as_list(body.get("actions"))]
        if actions == ["delete"]:
            continue
        after = body.get("after")
        if isinstance(after, dict):
            resources.append({"address": change.get("address"),
                              "type": change.get("type"),
                              "name": change.get("name"),
                              "values": after})
    return resources


def _plan_json_policy(value: Any) -> Optional[Dict[str, Any]]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip().startswith("{"):
        try:
            parsed = json.loads(value[:1_000_000])
        except (json.JSONDecodeError, ValueError):
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _analyze_plan_resource(findings: List[Finding], res: Dict[str, Any],
                           file_path: str = "") -> None:
    rtype = str(res.get("type") or "")
    values = res.get("values")
    if not isinstance(values, dict):
        return
    address = str(res.get("address") or res.get("name") or rtype)
    name = str(values.get("name") or values.get("identifier")
               or values.get("bucket") or address)

    if rtype == "aws_security_group":
        _analyze_aws_security_group(findings, {
            "name": name, "ingress": values.get("ingress"),
            "egress": values.get("egress")}, file_path=file_path)
    elif rtype in ("aws_security_group_rule",
                   "aws_vpc_security_group_ingress_rule",
                   "aws_vpc_security_group_egress_rule"):
        rule = {
            "protocol": values.get("protocol") or values.get("ip_protocol"),
            "from_port": values.get("from_port"),
            "to_port": values.get("to_port"),
            "cidr_blocks": values.get("cidr_blocks")
            or _as_str_list(values.get("cidr_ipv4")),
            "ipv6_cidr_blocks": values.get("ipv6_cidr_blocks")
            or _as_str_list(values.get("cidr_ipv6")),
        }
        is_egress = "egress" in rtype or str(
            values.get("type") or "").lower() == "egress"
        _analyze_aws_security_group(findings, {
            "name": name,
            "ingress": [] if is_egress else [rule],
            "egress": [rule] if is_egress else []}, file_path=file_path)
    elif rtype in ("aws_iam_policy", "aws_iam_role_policy",
                   "aws_iam_user_policy", "aws_iam_group_policy"):
        doc = _plan_json_policy(values.get("policy"))
        if doc:
            _analyze_aws_iam_policy(findings, doc, name, file_path=file_path)
    elif rtype == "aws_iam_role":
        trust = _plan_json_policy(values.get("assume_role_policy"))
        if trust:
            _analyze_aws_trust_policy(findings, trust, name,
                                      file_path=file_path)
        _analyze_aws_principal_policies(findings, {
            "attached_policies": values.get("managed_policy_arns") or [],
            "permission_boundary": values.get("permissions_boundary"),
        }, "role", name, file_path=file_path)
        for inline in _as_list(values.get("inline_policy")):
            if isinstance(inline, dict):
                doc = _plan_json_policy(inline.get("policy"))
                if doc:
                    _analyze_aws_iam_policy(findings, doc, f"role:{name}",
                                            file_path=file_path)
    elif rtype == "aws_s3_bucket":
        _analyze_aws_s3_bucket(findings, {
            "name": name, "acl": values.get("acl"),
            "policy": _plan_json_policy(values.get("policy")),
            "versioning": _bool_value(
                (values.get("versioning") or [{}])[0].get("enabled"))
            if isinstance(values.get("versioning"), list)
            and values.get("versioning") else None,
        }, file_path=file_path)
    elif rtype == "aws_s3_bucket_public_access_block":
        pab = {k: values.get(v) for k, v in (
            ("BlockPublicAcls", "block_public_acls"),
            ("IgnorePublicAcls", "ignore_public_acls"),
            ("BlockPublicPolicy", "block_public_policy"),
            ("RestrictPublicBuckets", "restrict_public_buckets"))}
        disabled = [k for k, v in pab.items() if _bool_value(v) is not True]
        if disabled:
            _cloud_finding(
                findings, provider="aws",
                check_id="aws.s3.public_access_block_disabled",
                severity=Severity.HIGH,
                title=f"Terraform plan S3 Public Access Block incomplete: "
                      f"{name}",
                description=f"Planned bucket '{name}' disables "
                            f"{', '.join(disabled)}.",
                resource=name, evidence=", ".join(disabled),
                remediation="Set all four public access block flags to true.",
                cwe="CWE-276", file_path=file_path)
    elif rtype == "aws_s3_bucket_policy":
        doc = _plan_json_policy(values.get("policy"))
        if doc:
            _analyze_aws_s3_bucket(findings, {
                "name": name, "policy": doc,
                "public_access_block": {
                    "BlockPublicAcls": True, "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": False},
            }, file_path=file_path)
    elif rtype in ("aws_instance", "aws_launch_template"):
        meta_list = values.get("metadata_options")
        meta = meta_list[0] if isinstance(meta_list, list) and meta_list \
            and isinstance(meta_list[0], dict) else {}
        if meta:
            _analyze_aws_metadata_options(
                findings, meta, str(values.get("id") or name),
                file_path=file_path)
        labels = _scan_config_secrets(values.get("user_data") or "")
        if labels:
            _cloud_finding(
                findings, provider="aws",
                check_id="aws.ec2.userdata_secret", severity=Severity.HIGH,
                title=f"Terraform plan user-data embeds secret material: "
                      f"{address}",
                description=f"Planned instance '{address}' user-data "
                            f"contains {', '.join(labels)} (values redacted).",
                resource=address,
                evidence="secret labels: " + ", ".join(labels),
                remediation="Fetch secrets at boot from Secrets Manager/SSM; "
                            "rotate embedded values.",
                cwe="CWE-798", file_path=file_path)
    elif rtype == "aws_lambda_function":
        _analyze_aws_lambda(findings, {
            "name": name, "environment": values.get("environment")},
            file_path=file_path)
    elif rtype == "aws_lambda_permission":
        principal = str(values.get("principal") or "")
        if principal == "*":
            _analyze_aws_lambda(findings, {"name": name, "resource_policy": {
                "Statement": [{"Effect": "Allow", "Principal": "*",
                               "Action": values.get("action")}]}},
                file_path=file_path)
        elif principal.endswith(".amazonaws.com") \
                and not values.get("source_arn") \
                and not values.get("source_account"):
            _analyze_aws_lambda(findings, {"name": name, "resource_policy": {
                "Statement": [{"Effect": "Allow",
                               "Principal": {"Service": principal},
                               "Action": values.get("action")}]}},
                file_path=file_path)
    elif rtype == "aws_db_instance":
        _analyze_aws_rds(findings, {
            "name": name,
            "publicly_accessible": values.get("publicly_accessible"),
            "storage_encrypted": values.get("storage_encrypted"),
            "backup_retention_period": values.get("backup_retention_period"),
        }, file_path=file_path)
    elif rtype == "aws_kms_key":
        _analyze_aws_kms_key(findings, {
            "name": name,
            "enable_key_rotation": values.get("enable_key_rotation"),
            "policy": _plan_json_policy(values.get("policy")),
        }, file_path=file_path)
    elif rtype == "aws_ebs_snapshot":
        _analyze_aws_ebs(findings, {
            "id": address, "encrypted": values.get("encrypted")},
            snapshot=True, file_path=file_path)
    elif rtype == "azurerm_network_security_group":
        _analyze_azure_nsg(findings, {
            "name": name, "security_rules": values.get("security_rule")},
            file_path=file_path)
    elif rtype == "azurerm_network_security_rule":
        _analyze_azure_nsg(findings, {
            "name": name, "security_rules": [values]}, file_path=file_path)
    elif rtype == "azurerm_key_vault":
        _analyze_azure_key_vault(findings, dict(values, name=name),
                                 file_path=file_path)
    elif rtype == "azurerm_storage_account":
        _analyze_azure_storage(findings, {
            "name": name,
            "allowBlobPublicAccess": values.get(
                "allow_nested_items_to_be_public"),
            "supportsHttpsTrafficOnly": values.get(
                "https_traffic_only_enabled"),
            "minimumTlsVersion": values.get("min_tls_version"),
            "allowSharedKeyAccess": values.get("shared_access_key_enabled"),
        }, file_path=file_path)
    elif rtype in ("azurerm_mssql_server", "azurerm_sql_server"):
        _analyze_azure_sql(findings, {
            "name": name,
            "public_network_access_enabled": values.get(
                "public_network_access_enabled"),
            "minimal_tls_version": values.get("minimum_tls_version"),
        }, file_path=file_path)
    elif rtype == "google_compute_firewall":
        rows = _gcp_firewall_rules([{
            "name": name, "direction": values.get("direction"),
            "disabled": values.get("disabled"),
            "priority": values.get("priority"),
            "sourceRanges": values.get("source_ranges"),
            "allowed": [{"IPProtocol": a.get("protocol"),
                         "ports": a.get("ports")}
                        for a in _as_list(values.get("allow"))
                        if isinstance(a, dict)],
            "denied": [{"IPProtocol": a.get("protocol"),
                        "ports": a.get("ports")}
                       for a in _as_list(values.get("deny"))
                       if isinstance(a, dict)],
        }])
        denies = [r for r in rows if r["access"] == "deny"]
        for row in rows:
            if row["access"] == "allow":
                _analyze_world_open_rules(
                    findings, provider="gcp",
                    prefix="gcp.network.firewall_world_open",
                    resource=name, rules=[row] + denies,
                    file_path=file_path)
    elif rtype == "google_storage_bucket":
        versioning = values.get("versioning")
        _analyze_gcp(findings, {"storage_buckets": [{
            "name": name,
            "uniformBucketLevelAccess": {
                "enabled": values.get("uniform_bucket_level_access")},
            "publicAccessPrevention": values.get("public_access_prevention"),
            "versioning": _bool_value(versioning[0].get("enabled"))
            if isinstance(versioning, list) and versioning
            and isinstance(versioning[0], dict) else None,
        }]})
    elif rtype in ("google_project_iam_member", "google_project_iam_binding",
                   "google_storage_bucket_iam_member",
                   "google_storage_bucket_iam_binding",
                   "google_service_account_iam_member",
                   "google_service_account_iam_binding"):
        members = _as_str_list(values.get("members")) or _as_str_list(
            values.get("member"))
        _analyze_gcp_bindings(
            findings,
            {"bindings": [{"role": values.get("role"),
                           "members": members,
                           "condition": (values.get("condition") or [None])[0]
                           if isinstance(values.get("condition"), list)
                           and values.get("condition") else None}]},
            str(values.get("bucket") or values.get("project") or address),
            is_storage="storage_bucket" in rtype, file_path=file_path)
    elif rtype == "google_sql_database_instance":
        settings = values.get("settings")
        _analyze_gcp_sql(findings, {
            "name": name,
            "settings": settings[0] if isinstance(settings, list)
            and settings and isinstance(settings[0], dict) else settings,
        }, file_path=file_path)
    elif rtype == "google_project_iam_custom_role":
        _analyze_gcp_custom_roles(findings, {"custom_roles": [{
            "title": values.get("title") or name,
            "includedPermissions": values.get("permissions")}]})


def _analyze_terraform_plan(findings: List[Finding], doc: Dict[str, Any],
                            file_path: str = "") -> None:
    for res in _iter_plan_resources(doc):
        _analyze_plan_resource(findings, res, file_path=file_path)
    # Plan files carry variable/output values in plaintext; a non-sensitive
    # secret-named value is a leak wherever the plan file travels.
    containers: List[Tuple[str, Any]] = []
    if isinstance(doc.get("variables"), dict):
        containers.append(("variable", doc["variables"]))
    planned = doc.get("planned_values")
    if isinstance(planned, dict) and isinstance(planned.get("outputs"), dict):
        containers.append(("output", planned["outputs"]))
    for kind, container in containers:
        for var_name, entry in list(container.items())[:512]:
            if not isinstance(entry, dict):
                continue
            value = entry.get("value")
            if not isinstance(value, str) or len(value) < 8:
                continue
            if _bool_value(entry.get("sensitive")) is True:
                continue
            secretish = bool(re.search(
                r"(?i)password|passwd|secret|token|api[_-]?key|"
                r"private[_-]?key|credential", str(var_name)))
            if (secretish or _AWS_KEY_ID_RE.search(value)) \
                    and not _is_placeholder_secret(value):
                _cloud_finding(
                    findings, provider="terraform",
                    check_id="cloud.terraform.plan_secret",
                    severity=Severity.HIGH,
                    title=f"Terraform plan {kind} carries a plaintext "
                          f"secret: {var_name}",
                    description=(
                        f"Plan {kind} '{var_name}' is not marked sensitive "
                        "and its value looks like a secret; plan JSON is "
                        "routinely stored in CI artifacts and state "
                        "backends."),
                    resource=str(var_name),
                    evidence=f"{kind}={var_name} value="
                             f"{_redact_value(value)}",
                    remediation="Mark the variable/output sensitive, source "
                                "it from a secrets manager, and treat "
                                "existing plan files as compromised.",
                    cwe="CWE-798", file_path=file_path)


# ---------------------------------------------------------------------------
# Snapshot / IaC parsers (standalone IAM JSON, GCP SA key, CFN, ARM, TF)
# ---------------------------------------------------------------------------

def _iter_cloud_files(root: str, max_files: int = 2000) -> Iterable[Path]:
    base = Path(root)
    if base.is_file():
        if base.suffix.lower() in _CLOUD_FILE_EXTS:
            yield base
        return
    if not base.is_dir():
        return
    count = 0
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for filename in sorted(filenames):
            if count >= max_files:
                dirnames[:] = []
                return
            path = Path(dirpath) / filename
            if path.is_symlink():
                continue
            if path.suffix.lower() not in _CLOUD_FILE_EXTS:
                continue
            count += 1
            yield path


def _analyze_terraform(findings: List[Finding], text: str, file_path: str) -> None:
    # AWS S3 public access block
    for m in re.finditer(r'resource\s+"aws_s3_bucket_public_access_block"\s+"([^"]+)"\s*\{([^}]{0,8192}+)\}', text, re.S):
        res_name, body = m.group(1), m.group(2)
        disabled = [
            k for k in (
                "block_public_acls",
                "ignore_public_acls",
                "block_public_policy",
                "restrict_public_buckets",
            )
            if re.search(rf"\b{k}\s*=\s*false\b", body, re.I)
        ]
        if disabled:
            _cloud_finding(
                findings,
                provider="aws",
                check_id="aws.s3.public_access_block_disabled",
                severity=Severity.HIGH,
                title=f"Terraform S3 Public Access Block disabled: {res_name}",
                description=f"Resource '{res_name}' sets {', '.join(disabled)} to false.",
                resource=res_name,
                evidence=", ".join(f"{k}=false" for k in disabled),
                remediation="Set all four public access block flags to true.",
                cwe="CWE-276",
                file_path=file_path,
            )

    # AWS EC2 / Launch Template metadata_options
    for m in re.finditer(r"metadata_options\s*\{([^}]{0,8192}+)\}", text, re.S):
        body = m.group(1)
        meta: Dict[str, Any] = {}
        tok = re.search(r'http_tokens\s*=\s*"([^"]+)"', body, re.I)
        if tok:
            meta["http_tokens"] = tok.group(1)
        hop = re.search(r"http_put_response_hop_limit\s*=\s*(\d+)", body, re.I)
        if hop:
            meta["http_put_response_hop_limit"] = int(hop.group(1))
        tags = re.search(r'instance_metadata_tags\s*=\s*"([^"]+)"', body, re.I)
        if tags:
            meta["instance_metadata_tags"] = tags.group(1)
        if meta:
            _analyze_aws_metadata_options(findings, meta, Path(file_path).name, file_path=file_path)

    # Azure storage account
    for m in re.finditer(r'resource\s+"azurerm_storage_account"\s+"([^"]+)"\s*\{([^}]{0,8192}+)\}', text, re.S):
        res_name, body = m.group(1), m.group(2)
        acct: Dict[str, Any] = {"name": res_name}
        if re.search(r"\b(?:https_traffic_only_enabled|enable_https_traffic_only)\s*=\s*false\b", body, re.I):
            acct["supportsHttpsTrafficOnly"] = False
        if re.search(r"\b(?:allow_nested_items_to_be_public|allow_blob_public_access)\s*=\s*true\b", body, re.I):
            acct["allowBlobPublicAccess"] = True
        tls = re.search(r'min_tls_version\s*=\s*"([^"]+)"', body, re.I)
        if tls:
            acct["minimumTlsVersion"] = tls.group(1)
        _analyze_azure_storage(findings, acct, file_path=file_path)

    # GCP GKE workload_metadata_config
    for m in re.finditer(r"workload_metadata_config\s*\{([^}]{0,8192}+)\}", text, re.S):
        body = m.group(1)
        mode_m = re.search(r'mode\s*=\s*"([^"]+)"', body, re.I)
        mode = mode_m.group(1).upper() if mode_m else ""
        if mode != "GKE_METADATA":
            _cloud_finding(
                findings,
                provider="gcp",
                check_id="gcp.metadata.gke_concealment_disabled",
                severity=Severity.HIGH,
                title=f"Terraform GKE metadata concealment disabled ({mode or 'unset'})",
                description="GKE node_config does not set workload_metadata_config.mode = \"GKE_METADATA\".",
                resource=Path(file_path).name,
                evidence=f"mode={mode or 'unset'}",
                remediation="Set workload_metadata_config { mode = \"GKE_METADATA\" }.",
                cwe="CWE-918",
                file_path=file_path,
            )

    # GCP Compute legacy endpoints
    if re.search(r'disable-legacy-endpoints["\']?\s*=\s*"?false"?', text, re.I):
        _cloud_finding(
            findings,
            provider="gcp",
            check_id="gcp.metadata.legacy_endpoints_enabled",
            severity=Severity.HIGH,
            title=f"Terraform GCP legacy metadata endpoints enabled: {Path(file_path).name}",
            description="Metadata explicitly sets disable-legacy-endpoints to false.",
            resource=Path(file_path).name,
            evidence='disable-legacy-endpoints = "false"',
            remediation='Set disable-legacy-endpoints = "true".',
            cwe="CWE-918",
            file_path=file_path,
        )

    # GCP GCS IAM bindings granting public access
    for m in re.finditer(r'resource\s+"google_storage_bucket_iam_(?:binding|member)"\s+"([^"]+)"\s*\{([^}]{0,8192}+)\}', text, re.S):
        res_name, body = m.group(1), m.group(2)
        if re.search(r'\b(?:allUsers|allAuthenticatedUsers)\b', body):
            bkt_m = re.search(r'bucket\s*=\s*"([^"]+)"', body)
            role_m = re.search(r'role\s*=\s*"([^"]+)"', body)
            bkt = bkt_m.group(1) if bkt_m else res_name
            role = role_m.group(1) if role_m else "unknown-role"
            _cloud_finding(
                findings,
                provider="gcp",
                check_id="gcp.storage.public_binding",
                severity=Severity.CRITICAL if any(k in role.lower() for k in ("admin", "owner", "editor")) else Severity.HIGH,
                title=f"Terraform GCS bucket public IAM binding ({role}): {bkt}",
                description=f"Resource '{res_name}' grants '{role}' to a public principal.",
                resource=bkt,
                evidence=f"bucket={bkt} role={role}",
                remediation="Remove allUsers/allAuthenticatedUsers from GCS IAM bindings.",
                cwe="CWE-276",
                file_path=file_path,
            )

    _analyze_terraform_depth(findings, text, file_path)


def _tf_blocks(text: str, header_re: "re.Pattern[str]") -> List[Tuple[str, str]]:
    """(name, body) for HCL blocks, brace-matched (nested blocks included)."""
    out: List[Tuple[str, str]] = []
    for m in header_re.finditer(text[:2_000_000]):
        if len(out) >= 512:
            break
        start = text.find("{", m.end() - 1)
        if start < 0:
            continue
        depth = 0
        end = start
        limit = min(len(text), start + 65536)
        while end < limit:
            ch = text[end]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            end += 1
        out.append(((m.group(1) if m.groups() else ""),
                    text[start + 1:end]))
    return out


def _tf_resource_blocks(text: str, rtype: str) -> List[Tuple[str, str]]:
    return _tf_blocks(text, re.compile(
        r'resource\s+"' + re.escape(rtype) + r'"\s+"([^"]+)"\s*\{'))


def _tf_sub_blocks(body: str, block: str) -> List[str]:
    return [b for _name, b in _tf_blocks(
        body, re.compile(r"\b" + re.escape(block) + r"\s*\{"))]


def _tf_string(body: str, key: str) -> Optional[str]:
    m = re.search(r"\b" + re.escape(key) + r'\s*=\s*"([^"]*)"', body)
    return m.group(1) if m else None


def _tf_number(body: str, key: str) -> Optional[int]:
    m = re.search(r"\b" + re.escape(key) + r"\s*=\s*(\d+)", body)
    return int(m.group(1)) if m else None


def _tf_bool(body: str, key: str) -> Optional[bool]:
    m = re.search(r"\b" + re.escape(key) + r"\s*=\s*(true|false)\b",
                  body, re.I)
    return m.group(1).lower() == "true" if m else None


def _tf_string_list(body: str, key: str) -> List[str]:
    m = re.search(r"\b" + re.escape(key) + r"\s*=\s*\[([^\]]{0,4096})\]",
                  body, re.S)
    if not m:
        single = _tf_string(body, key)
        return [single] if single else []
    return re.findall(r'"([^"]*)"', m.group(1))[:64]


def _analyze_terraform_depth(findings: List[Finding], text: str,
                             file_path: str) -> None:
    """HCL resources the regex pass cannot see (nested rule blocks)."""
    for res_name, body in _tf_resource_blocks(text, "aws_security_group"):
        def rules(block: str) -> List[Dict[str, Any]]:
            return [{
                "protocol": _tf_string(b, "protocol") or "tcp",
                "from_port": _tf_number(b, "from_port"),
                "to_port": _tf_number(b, "to_port"),
                "cidr_blocks": _tf_string_list(b, "cidr_blocks"),
                "ipv6_cidr_blocks": _tf_string_list(b, "ipv6_cidr_blocks"),
            } for b in _tf_sub_blocks(body, block)]
        _analyze_aws_security_group(findings, {
            "name": _tf_string(body, "name") or res_name,
            "ingress": rules("ingress"), "egress": rules("egress"),
        }, file_path=file_path)

    for res_name, body in _tf_resource_blocks(
            text, "aws_vpc_security_group_ingress_rule"):
        _analyze_aws_security_group(findings, {
            "name": res_name, "ingress": [{
                "protocol": _tf_string(body, "ip_protocol") or "tcp",
                "from_port": _tf_number(body, "from_port"),
                "to_port": _tf_number(body, "to_port"),
                "cidr_blocks": _tf_string_list(body, "cidr_ipv4"),
                "ipv6_cidr_blocks": _tf_string_list(body, "cidr_ipv6"),
            }]}, file_path=file_path)

    for res_name, body in _tf_resource_blocks(text, "aws_db_instance"):
        _analyze_aws_rds(findings, {
            "name": _tf_string(body, "identifier") or res_name,
            "publicly_accessible": _tf_bool(body, "publicly_accessible"),
            "storage_encrypted": _tf_bool(body, "storage_encrypted"),
            "backup_retention_period": _tf_number(
                body, "backup_retention_period"),
        }, file_path=file_path)

    for res_name, body in _tf_resource_blocks(
            text, "azurerm_network_security_group"):
        rules = [{
            "name": _tf_string(b, "name") or "rule",
            "priority": _tf_number(b, "priority"),
            "direction": _tf_string(b, "direction") or "Inbound",
            "access": _tf_string(b, "access") or "Allow",
            "protocol": _tf_string(b, "protocol") or "*",
            "source_address_prefix": _tf_string(
                b, "source_address_prefix"),
            "source_address_prefixes": _tf_string_list(
                b, "source_address_prefixes"),
            "destination_port_range": _tf_string(
                b, "destination_port_range"),
            "destination_port_ranges": _tf_string_list(
                b, "destination_port_ranges"),
        } for b in _tf_sub_blocks(body, "security_rule")]
        _analyze_azure_nsg(findings, {
            "name": _tf_string(body, "name") or res_name,
            "security_rules": rules}, file_path=file_path)

    for res_name, body in _tf_resource_blocks(text, "azurerm_key_vault"):
        _analyze_azure_key_vault(findings, {
            "name": _tf_string(body, "name") or res_name,
            "purge_protection_enabled": _tf_bool(
                body, "purge_protection_enabled"),
            "soft_delete_enabled": _tf_bool(body, "soft_delete_enabled"),
            "public_network_access_enabled": _tf_bool(
                body, "public_network_access_enabled"),
            "rbac_authorization_enabled": _tf_bool(
                body, "rbac_authorization_enabled"),
        }, file_path=file_path)

    for res_name, body in _tf_resource_blocks(
            text, "google_compute_firewall"):
        gcp = {"firewall_rules": [{
            "name": _tf_string(body, "name") or res_name,
            "direction": _tf_string(body, "direction") or "INGRESS",
            "disabled": _tf_bool(body, "disabled"),
            "priority": _tf_number(body, "priority"),
            "sourceRanges": _tf_string_list(body, "source_ranges"),
            "allowed": [{
                "IPProtocol": _tf_string(b, "protocol") or "all",
                "ports": _tf_string_list(b, "ports"),
            } for b in _tf_sub_blocks(body, "allow")],
            "denied": [{
                "IPProtocol": _tf_string(b, "protocol") or "all",
                "ports": _tf_string_list(b, "ports"),
            } for b in _tf_sub_blocks(body, "deny")],
        }]}
        rows = _gcp_firewall_rules(gcp["firewall_rules"])
        denies = [r for r in rows if r["access"] == "deny"]
        for row in rows:
            if row["access"] == "allow":
                _analyze_world_open_rules(
                    findings, provider="gcp",
                    prefix="gcp.network.firewall_world_open",
                    resource=row["name"], rules=[row] + denies,
                    file_path=file_path)

    # user_data heredoc / string secrets in instance resources
    for m in re.finditer(
            r"user_data\s*=\s*(?:<<-?\s*(\w+)\n(.*?)\n\s*\1|\"([^\"]{0,8192})\")",
            text[:2_000_000], re.S):
        labels = _scan_config_secrets(m.group(2) or m.group(3) or "")
        if labels:
            _cloud_finding(
                findings, provider="aws",
                check_id="aws.ec2.userdata_secret", severity=Severity.HIGH,
                title=f"Terraform user-data embeds secret material: "
                      f"{Path(file_path).name}",
                description="user_data contains "
                            f"{', '.join(labels)} (values redacted); it is "
                            "stored in state and readable via the EC2 API.",
                resource=Path(file_path).name,
                evidence="secret labels: " + ", ".join(labels),
                remediation="Fetch secrets at boot from Secrets Manager/SSM; "
                            "rotate embedded values.",
                cwe="CWE-798", file_path=file_path)
            break


def _analyze_structured_doc(findings: List[Finding], doc: Any, file_path: str) -> None:
    if not isinstance(doc, dict):
        return

    # Wave 29 corpus/differential bundle (app.cloud_diff)
    if any(k in doc for k in _BUNDLE_KEYS):
        _disc, _diff, extra, rest = _split_bundle(doc)
        _merge_bundle_findings(findings, extra)
        if rest:
            _analyze_structured_doc(findings, rest, file_path)
        return

    # Terraform plan JSON (terraform show -json)
    if _is_terraform_plan(doc):
        _analyze_terraform_plan(findings, doc, file_path=file_path)
        return
    if isinstance(doc.get("terraform_plan"), dict):
        _analyze_terraform_plan(findings, doc["terraform_plan"],
                                file_path=file_path)
        return

    # Full structured cloud posture document
    if any(k in doc for k in ("aws", "azure", "gcp")):
        if isinstance(doc.get("aws"), dict):
            _analyze_aws(findings, doc["aws"])
        if isinstance(doc.get("azure"), dict):
            _analyze_azure(findings, doc["azure"])
        if isinstance(doc.get("gcp"), dict):
            _analyze_gcp(findings, doc["gcp"])
        return

    # Standalone GCP service account key file
    if doc.get("type") == "service_account" and "private_key" in doc:
        email = str(doc.get("client_email") or "service-account")
        pk_redacted = _redact_value(str(doc.get("private_key") or ""))
        _cloud_finding(
            findings,
            provider="gcp",
            check_id="gcp.iam.sa_private_key_exposed",
            severity=Severity.CRITICAL,
            title=f"GCP service account private key file present: {email}",
            description=f"Exported GCP service account key for '{email}' found in snapshot; key redacted.",
            resource=email,
            evidence=f"client_email={email} private_key={pk_redacted}",
            remediation="Revoke and delete the exported key; migrate to Workload Identity Federation.",
            cwe="CWE-798",
            file_path=file_path,
        )
        return

    # Standalone AWS IAM policy document
    if "Statement" in doc and ("Version" in doc or isinstance(doc.get("Statement"), list)):
        _analyze_aws_iam_policy(findings, doc, Path(file_path).name, file_path=file_path)
        return

    # Standalone GCP IAM policy document
    if "bindings" in doc and isinstance(doc.get("bindings"), list):
        _analyze_gcp_bindings(findings, doc, Path(file_path).name, file_path=file_path)
        return

    # CloudFormation template
    if "AWSTemplateFormatVersion" in doc or (isinstance(doc.get("Resources"), dict) and any(
        isinstance(v, dict) and str(v.get("Type", "")).startswith("AWS::")
        for v in doc["Resources"].values()
    )):
        for rname, rdef in (doc.get("Resources") or {}).items():
            if not isinstance(rdef, dict):
                continue
            rtype = str(rdef.get("Type") or "")
            props = rdef.get("Properties") if isinstance(rdef.get("Properties"), dict) else {}
            if rtype == "AWS::S3::Bucket":
                _analyze_aws_s3_bucket(
                    findings,
                    {
                        "name": str(props.get("BucketName") or rname),
                        "acl": props.get("AccessControl"),
                        "public_access_block": props.get("PublicAccessBlockConfiguration"),
                        "encryption": props.get("BucketEncryption") is not None,
                    },
                    file_path=file_path,
                )
            elif rtype in ("AWS::EC2::Instance", "AWS::EC2::LaunchTemplate"):
                meta = props.get("MetadataOptions") or {}
                if not meta and isinstance(props.get("LaunchTemplateData"), dict):
                    meta = props["LaunchTemplateData"].get("MetadataOptions") or {}
                if isinstance(meta, dict) and meta:
                    _analyze_aws_metadata_options(findings, meta, str(rname), file_path=file_path)
            elif rtype in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
                pdoc = props.get("PolicyDocument")
                _analyze_aws_iam_policy(findings, pdoc, str(props.get("PolicyName") or rname), file_path=file_path)
            elif rtype == "AWS::EC2::SecurityGroup":
                _analyze_aws_security_group(findings, {
                    "name": str(props.get("GroupName") or rname),
                    "ingress": props.get("SecurityGroupIngress"),
                    "egress": props.get("SecurityGroupEgress"),
                }, file_path=file_path)
            elif rtype == "AWS::IAM::Role":
                _analyze_aws_trust_policy(
                    findings, props.get("AssumeRolePolicyDocument"),
                    str(props.get("RoleName") or rname), file_path=file_path)
                _analyze_aws_principal_policies(findings, {
                    "attached_policies": props.get("ManagedPolicyArns") or [],
                    "permission_boundary": props.get("PermissionsBoundary"),
                }, "role", str(props.get("RoleName") or rname),
                    file_path=file_path)
            elif rtype == "AWS::RDS::DBInstance":
                _analyze_aws_rds(findings, {
                    "name": str(props.get("DBInstanceIdentifier") or rname),
                    "publicly_accessible": props.get("PubliclyAccessible"),
                    "storage_encrypted": props.get("StorageEncrypted"),
                    "backup_retention_period": props.get(
                        "BackupRetentionPeriod"),
                }, file_path=file_path)
        return

    # Azure ARM template
    resources = doc.get("resources")
    if isinstance(resources, list) and any(
        isinstance(r, dict) and "microsoft." in str(r.get("type", "")).lower()
        for r in resources
    ):
        for r in resources:
            if not isinstance(r, dict):
                continue
            rtype = str(r.get("type") or "").lower()
            if rtype == "microsoft.storage/storageaccounts":
                _analyze_azure_storage(findings, r, file_path=file_path)
            elif rtype == "microsoft.network/networksecuritygroups":
                props = r.get("properties") if isinstance(
                    r.get("properties"), dict) else {}
                _analyze_azure_nsg(findings, {
                    "name": r.get("name"),
                    "security_rules": props.get("securityRules"),
                }, file_path=file_path)
            elif rtype == "microsoft.keyvault/vaults":
                _analyze_azure_key_vault(findings, r, file_path=file_path)
        return


def has_cloud_snapshot_files(snapshot_dir: str) -> bool:
    """Return True if *snapshot_dir* contains candidate cloud/IaC config files."""
    if not snapshot_dir:
        return False
    for path in _iter_cloud_files(snapshot_dir, max_files=200):
        suffix = path.suffix.lower()
        if suffix in (".tf", ".tfvars"):
            return True
        try:
            with path.open(encoding="utf-8", errors="ignore") as fh:
                text = fh.read(8192)
        except OSError:
            continue
        markers = (
            '"Statement"',
            "AWSTemplateFormatVersion",
            "Microsoft.Storage/",
            '"service_account"',
            '"bindings"',
            '"aws"',
            '"azure"',
            '"gcp"',
            '"planned_values"',
            '"resource_changes"',
            '"terraform_version"',
            '"terraform_plan"',
            '"cloud_corpus"',
            '"account_snapshots"',
            '"activity_aggregates"',
        )
        if any(m in text for m in markers):
            return True
    return False


# ---------------------------------------------------------------------------
# Wave 29 D4 bundle routing (app.cloud_diff)
# ---------------------------------------------------------------------------

_CORPUS_KEYS = ("cloud_corpus", "account_snapshots",
                "tenant_snapshots", "cloud_accounts")
_AGGREGATE_KEYS = ("activity_aggregates",
                   "cloud_activity_aggregates", "audit_aggregates")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _AGGREGATE_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def _catalog_total() -> int:
    from .check_catalog import list_checks
    return len(list_checks("cloud"))


def discover_cloud_corpus(corpus, *, events=()):
    """Corpus discovery over cloud account snapshots + activity
    aggregates (app.cloud_diff, corpus-seeded offline, provided
    data only, no cloud API called, no credential used)."""
    from .cloud_diff import discover_cloud_corpus as _discover
    return _discover(corpus, events=events)


def analyze_cloud_differential(baseline, current):
    """Snapshot differential between two cloud-account corpora
    (app.cloud_diff)."""
    from .cloud_diff import analyze_cloud_differential as _diff
    return _diff(baseline, current)


def _split_bundle(data):
    """Split a corpus/differential bundle dict from posture data.

    Returns (discovery, differential, extra_findings, rest).
    """
    bundle = dict(data)
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
    aggregates = []
    for key in _AGGREGATE_KEYS:
        if bundle.get(key):
            aggregates = bundle.pop(key)
            break
        bundle.pop(key, None)
    baseline = current = None
    for key in _BASELINE_KEYS:
        if bundle.get(key) is not None:
            baseline = bundle.pop(key)
            break
        bundle.pop(key, None)
    for key in _CURRENT_KEYS:
        if bundle.get(key) is not None:
            current = bundle.pop(key)
            break
        bundle.pop(key, None)
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra: List[Finding] = []
    if corpus is not None or aggregates:
        found, discovery = discover_cloud_corpus(
            corpus if corpus is not None else [],
            events=aggregates if isinstance(aggregates, list)
            else [aggregates])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_cloud_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra, bundle


def _merge_bundle_findings(findings, extra):
    """Additive merge: bundle findings appended, deduplicated by
    (check_id, subject/title) against base findings and each
    other; base findings are never altered or dropped."""
    seen = set()
    for f in findings:
        meta = f.metadata if isinstance(f.metadata, dict) else {}
        seen.add((str(meta.get("check_id", "") or ""),
                  str(meta.get("subject", "") or f.title)))
    for f in extra:
        meta = f.metadata if isinstance(f.metadata, dict) else {}
        key = (str(meta.get("check_id", "") or ""),
               str(meta.get("subject", "") or f.title))
        if key in seen:
            continue
        seen.add(key)
        findings.append(f)


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------

def analyze_cloud_data(ctx: Any, cloud_data: Dict[str, Any]) -> ScanResult:
    """Analyze structured AWS/Azure/GCP posture data offline."""
    _check_kill_switch(ctx)
    started = time.time()
    findings: List[Finding] = []
    data = cloud_data if isinstance(cloud_data, dict) else {}
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    bundle_findings: List[Finding] = []
    if any(k in data for k in _BUNDLE_KEYS):
        discovery, differential, bundle_findings, data = \
            _split_bundle(data)

    providers_checked: List[str] = []
    if _is_terraform_plan(data):
        providers_checked.append("terraform")
        _analyze_terraform_plan(findings, data)
    if isinstance(data.get("terraform_plan"), dict):
        providers_checked.append("terraform")
        _analyze_terraform_plan(findings, data["terraform_plan"])
    if isinstance(data.get("aws"), dict):
        providers_checked.append("aws")
        _analyze_aws(findings, data["aws"])
    if isinstance(data.get("azure"), dict):
        providers_checked.append("azure")
        _analyze_azure(findings, data["azure"])
    if isinstance(data.get("gcp"), dict):
        providers_checked.append("gcp")
        _analyze_gcp(findings, data["gcp"])

    _merge_bundle_findings(findings, bundle_findings)
    _audit(ctx, f"{len(findings)} finding(s) across {providers_checked or ['none']}")
    return ScanResult(
        scanner_name="cloud_posture",
        description="AWS/Azure/GCP IAM, storage exposure, and metadata service posture",
        scan_time=time.time() - started,
        findings=findings,
        metadata={"tier": "observed", "providers": providers_checked,
                  "discovery": discovery,
                  "differential": differential,
                  "summary": {"checks_total": _catalog_total(),
                              "findings": len(findings)}},
    )


def analyze_cloud_snapshot(ctx: Any, snapshot_dir: str) -> ScanResult:
    """Analyze a local directory of cloud configs, IAM policies, and IaC files."""
    _check_kill_switch(ctx)
    started = time.time()
    findings: List[Finding] = []
    files_examined = 0
    skipped_files = 0
    for path in _iter_cloud_files(snapshot_dir):
        _check_kill_switch(ctx)
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                skipped_files += 1
                continue
        except OSError:
            skipped_files += 1
            continue
        files_examined += 1
        rel = str(path.name)
        try:
            rel = str(path.relative_to(Path(snapshot_dir)))
        except ValueError:
            pass
        try:
            if path.suffix.lower() in (".tf", ".tfvars"):
                text = path.read_text(encoding="utf-8", errors="ignore")
                _analyze_terraform(findings, text, rel)
            else:
                doc = _load_structured(path)
                _analyze_structured_doc(findings, doc, rel)
        except (OSError, json.JSONDecodeError, YamlParseError, ValueError,
                RecursionError):
            continue

    _audit(ctx, f"{len(findings)} finding(s) from {files_examined} cloud snapshot file(s)")
    return ScanResult(
        scanner_name="cloud_posture",
        description="AWS/Azure/GCP snapshot & IaC posture analysis",
        scan_time=time.time() - started,
        findings=findings,
        metadata={"tier": "observed", "files_examined": files_examined,
                  "skipped_files": skipped_files,
                  "summary": {"checks_total": _catalog_total(),
                              "findings": len(findings)}},
    )


class CloudScanner:
    """Scanner wrapper: provided posture files / snapshot dirs (offline).

    Same shape as the other specialist lanes; reads ``cloud_paths`` from
    settings.  A directory is treated as a cloud snapshot/IaC tree, a file
    as structured posture JSON/YAML (a top-level ``cloud`` key is unwrapped,
    matching --universal-input).
    """

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "cloud"

    @property
    def description(self) -> str:
        return ("AWS/Azure/GCP posture analysis of provided snapshots "
                "and IaC (observed tier, offline)")

    def scan(self) -> ScanResult:
        started = time.time()
        paths = [str(p) for p in
                 (getattr(self._settings, "cloud_paths", []) or [])]
        live_targets = [str(t) for t in
                        (getattr(self._settings, "live_cloud_targets", [])
                         or []) if str(t or "").strip()]
        if not paths and not live_targets:
            return ScanResult(scanner_name="cloud_posture",
                              description=self.description,
                              scan_time=time.time() - started,
                              metadata={"enabled": False})
        findings: List[Finding] = []
        providers: List[str] = []
        discovery: Dict[str, Any] = {}
        differential: Dict[str, Any] = {}
        sources: List[str] = []
        errors: List[str] = []
        files_examined = 0
        for path in paths:
            p = Path(path)
            try:
                if p.is_dir():
                    result = analyze_cloud_snapshot(None, path)
                    files_examined += int(
                        result.metadata.get("files_examined", 0) or 0)
                elif p.is_file() and p.suffix.lower() in (".tf", ".tfvars"):
                    result = analyze_cloud_snapshot(None, path)
                    files_examined += int(
                        result.metadata.get("files_examined", 0) or 0)
                elif p.is_file():
                    data = load_cloud_input(path)
                    if isinstance(data.get("cloud"), dict):
                        data = data["cloud"]
                    if not any(k in data for k in (
                            "aws", "azure", "gcp", "terraform_plan")
                            + _BUNDLE_KEYS) \
                            and not _is_terraform_plan(data):
                        result = analyze_cloud_snapshot(None, path)
                        files_examined += int(
                            result.metadata.get("files_examined", 0) or 0)
                        findings.extend(result.findings)
                        sources.append(path)
                        continue
                    result = analyze_cloud_data(None, data)
                    files_examined += 1
                    for prov in result.metadata.get("providers", []) or []:
                        if prov not in providers:
                            providers.append(prov)
                    if result.metadata.get("discovery") and \
                            not discovery:
                        discovery = result.metadata["discovery"]
                    if result.metadata.get("differential") and \
                            not differential:
                        differential = result.metadata["differential"]
                else:
                    errors.append(f"{path}: not found")
                    continue
            except Exception as exc:  # one bad input must not kill the lane
                errors.append(f"{path}: {exc}")
                continue
            for _f in result.findings:
                if str((_f.metadata or {}).get("check_id", "")) \
                        .startswith(("cloud.discovery.",
                                     "cloud.diff.")):
                    _merge_bundle_findings(findings, [_f])
                else:
                    findings.append(_f)
            sources.append(path)
        live_meta: Dict[str, Any] = {}
        if live_targets:
            from .live_specialists import (LiveCheckContext,
                                           live_denied_metadata)
            live_ctx = LiveCheckContext.from_settings(self._settings)
            try:
                live_result = analyze_cloud_live(live_targets, ctx=live_ctx)
                findings.extend(live_result.findings)
                live_meta = live_result.metadata.get("live") or {}
            except Exception as exc:  # rails denial recorded, not a crash
                live_meta = live_denied_metadata(
                    "cloud", "live_cloud", live_targets, exc, live_ctx)
        return ScanResult(
            scanner_name="cloud_posture",
            description=self.description,
            scan_time=time.time() - started,
            findings=findings,
            metadata={
                "enabled": True, "tier": "observed",
                "summary": {"files": files_examined,
                            "providers": providers,
                            "checks_total": _catalog_total(),
                            "findings": len(findings)},
                "discovery": discovery,
                "differential": differential,
                "providers": providers, "sources": sources,
                "files_examined": files_examined, "errors": errors,
                "live": live_meta,
            })


# ---------------------------------------------------------------------------
# Authorized live checks (bounded, approval-gated; see live_specialists)
# ---------------------------------------------------------------------------

_CLOUD_LISTING_MARKERS = (
    ("ListBucketResult", "S3-style bucket listing"),
    ("ListAllMyBucketsResult", "S3-style bucket enumeration"),
    ("EnumerationResults", "Azure Blob container listing"),
    ('"storage#objects"', "GCS object listing"),
    ('"storage#buckets"', "GCS bucket listing"),
)
_CLOUD_HEADER_MARKERS = ("x-amz-", "x-goog-", "x-ms-", "x-azure")
_CLOUD_HOST_MARKERS = ("s3.amazonaws.com", ".s3.", "blob.core.windows.net",
                       "storage.googleapis.com", "storage.cloud.google.com")


def analyze_cloud_live(targets, ctx=None, transport=None) -> ScanResult:
    """Anonymous-exposure check of operator-named cloud endpoints.

    One bounded GET per target, no credentials sent.  A 200 with a storage
    listing marker is a public listing; a 200 from a recognisable cloud
    storage endpoint is anonymously readable; 401/403 is recorded as an
    observation, not a finding.  Response bodies are never stored.
    Raises PermissionError/KillSwitchEngaged/ValueError when the rails
    deny the lane (dry-run included); scanners record that as ``denied``.
    """
    from .live_specialists import LiveCheckContext, LiveChecker
    ctx = ctx or LiveCheckContext()
    checker = LiveChecker("cloud", "live_cloud", ctx, transport)
    checker.prepare(list(targets or []), list(targets or []))
    started = time.time()
    findings: List[Finding] = []
    for url in checker.targets:
        resp = checker.get(url)
        if resp is None:
            continue
        text = resp.text
        listing = next((label for marker, label in _CLOUD_LISTING_MARKERS
                        if marker in text), "")
        header_names = [k.lower() for k in (resp.headers or {})]
        cloudish = (
            any(h.startswith(_CLOUD_HEADER_MARKERS) for h in header_names)
            or any(m in url for m in _CLOUD_HOST_MARKERS))
        if resp.status == 200 and listing:
            count = text.count("<Contents>") + text.count("<Blob>")
            findings.append(checker.finding(
                Severity.HIGH, "cloud.live.public_listing",
                f"Cloud storage listing anonymously readable: {url}",
                f"Unauthenticated GET returned a {listing}; anyone can "
                "enumerate the objects in this storage container.",
                url=url, category="cloud",
                evidence=f"status=200 listing={listing} entries>={count} "
                         f"bytes={len(resp.body)}",
                remediation="Block public access / remove anonymous list "
                            "permission on the bucket/container."))
        elif resp.status == 200 and cloudish:
            findings.append(checker.finding(
                Severity.MEDIUM, "cloud.live.anonymous_read",
                f"Cloud endpoint anonymously readable: {url}",
                "Unauthenticated GET succeeded against a recognisable "
                "cloud storage endpoint; verify this object/container is "
                "intended to be public.",
                url=url, category="cloud",
                evidence=f"status=200 bytes={len(resp.body)} "
                         f"content-type={resp.header('Content-Type')[:80]}",
                remediation="Require authentication or signed URLs unless "
                            "public read is intentional."))
        elif resp.status == 200:
            findings.append(checker.finding(
                Severity.LOW, "cloud.live.anonymous_read_generic",
                f"Endpoint anonymously readable: {url}",
                "Unauthenticated GET succeeded; no cloud storage markers "
                "were seen, so this may be intentionally public content.",
                url=url, category="cloud", confidence="POSSIBLE",
                evidence=f"status=200 bytes={len(resp.body)}",
                remediation="Confirm anonymous read is intended."))
    return ScanResult(
        scanner_name="cloud_posture",
        description="Authorized live cloud anonymous-exposure checks "
                    "(read-only GET, observed tier)",
        scan_time=time.time() - started, findings=findings,
        metadata={"tier": "observed", "live": checker.metadata()})
