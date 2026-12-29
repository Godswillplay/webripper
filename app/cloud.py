"""Offline cloud posture analyzer for AWS, Azure, and GCP.

Evaluates operator-provided configuration snapshots, IAM policies, storage
configurations, metadata-service settings, and IaC files (JSON, YAML,
CloudFormation, ARM, Terraform HCL) without making any network or cloud API
calls.  All findings use ``tier="observed"`` and redact sensitive material
(private keys, SAS signatures, access key secrets) before storing evidence.
"""

from __future__ import annotations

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


def _is_wildcard_resource(resources: Sequence[str]) -> bool:
    for r in resources:
        rs = r.strip()
        if rs == "*" or rs.endswith(":*") or rs.endswith("/*") and rs.count(":") <= 2:
            return True
    return False


def _aws_has_strong_trust_condition(condition: Any) -> bool:
    if not isinstance(condition, dict) or not condition:
        return False
    flat = json.dumps(condition).lower()
    return any(key in flat for key in _AWS_STRONG_TRUST_CONDS)


def _aws_has_strong_bucket_condition(condition: Any) -> bool:
    if not isinstance(condition, dict) or not condition:
        return False
    flat = json.dumps(condition).lower()
    return any(key in flat for key in _AWS_STRONG_BUCKET_CONDS)


def _aws_principal_is_wildcard(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for vals in principal.values():
            for v in _as_str_list(vals):
                if v.strip() == "*":
                    return True
    return False


def _analyze_aws_iam_policy(
    findings: List[Finding],
    doc: Any,
    resource_name: str,
    file_path: str = "",
) -> None:
    if not isinstance(doc, dict):
        return
    statements = _as_list(doc.get("Statement"))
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
        broad_res = _is_wildcard_resource(resources)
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
                severity=Severity.HIGH if has_cond else Severity.CRITICAL,
                title=f"AWS IAM wildcard admin policy: {resource_name}",
                description=(
                    f"Statement '{sid}' grants Action '*' on Resource '*'"
                    + (" (with condition)." if has_cond else " without any narrowing condition.")
                ),
                resource=resource_name,
                evidence=f"Effect=Allow Action=* Resource={resources}",
                remediation="Scope actions and resources to the minimum required ARNs.",
                cwe="CWE-269",
                file_path=file_path,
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

            privesc_hits = [a for a in actions if a in _AWS_PRIVESC_ACTIONS]
            if privesc_hits:
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.iam.privilege_escalation",
                    severity=Severity.HIGH,
                    title=f"AWS IAM privilege-escalation action on '*': {resource_name}",
                    description=(
                        f"Statement '{sid}' permits privilege-escalation action(s) "
                        f"{', '.join(sorted(set(privesc_hits)))} on wildcard resource."
                    ),
                    resource=resource_name,
                    evidence=f"Action={privesc_hits} Resource={resources}",
                    remediation="Restrict IAM/STS/PassRole/Lambda permissions to specific target ARNs and conditions.",
                    cwe="CWE-269",
                    file_path=file_path,
                )

            secret_hits = [
                a for a in actions
                if any(a == pat or a.startswith(pat) for pat in _AWS_SECRET_ACTIONS)
            ]
            if secret_hits and not has_cond:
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
) -> None:
    name = str(bucket.get("name") or bucket.get("bucket") or "unnamed-bucket")
    pab = bucket.get("public_access_block") or bucket.get("PublicAccessBlockConfiguration")
    pab_keys = (
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    )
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
            sev = Severity.CRITICAL if "write" in acl_norm else Severity.HIGH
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
                sev = Severity.CRITICAL if perm in ("WRITE", "WRITE_ACP", "FULL_CONTROL") else Severity.HIGH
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

    policy = bucket.get("policy")
    if isinstance(policy, dict):
        for stmt in _as_list(policy.get("Statement")):
            if not isinstance(stmt, dict):
                continue
            if str(stmt.get("Effect", "")).strip().lower() != "allow":
                continue
            if _aws_principal_is_wildcard(stmt.get("Principal")) and not _aws_has_strong_bucket_condition(stmt.get("Condition")):
                actions = [a.lower() for a in _as_str_list(stmt.get("Action"))]
                write_like = any(
                    a in ("*", "s3:*") or "put" in a or "delete" in a or "write" in a
                    for a in actions
                )
                _cloud_finding(
                    findings,
                    provider="aws",
                    check_id="aws.s3.public_policy",
                    severity=Severity.CRITICAL if write_like else Severity.HIGH,
                    title=f"AWS S3 bucket policy allows wildcard principal: {name}",
                    description=(
                        f"Bucket '{name}' policy grants {actions} to Principal '*' without a Condition."
                    ),
                    resource=name,
                    evidence=json.dumps({"Principal": stmt.get("Principal"), "Action": actions}),
                    remediation="Remove wildcard Principal Allow statements or scope with strict source conditions.",
                    cwe="CWE-276",
                    file_path=file_path,
                )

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
                rname = str(role.get("name") or "unnamed-role")
                trust = role.get("trust_policy") or role.get("AssumeRolePolicyDocument")
                _analyze_aws_trust_policy(findings, trust, rname, account_id=account_id)

    for bucket in _as_list(aws.get("s3_buckets")):
        if isinstance(bucket, dict):
            _analyze_aws_s3_bucket(findings, bucket)

    for inst in _as_list(aws.get("ec2_instances")):
        if isinstance(inst, dict):
            iid = str(inst.get("instance_id") or inst.get("id") or "unknown-instance")
            meta = inst.get("metadata_options") or {}
            if isinstance(meta, dict):
                _analyze_aws_metadata_options(findings, meta, iid, is_eks=False)

    for eks in _as_list(aws.get("eks_clusters")):
        if isinstance(eks, dict):
            ename = str(eks.get("name") or "unknown-eks")
            meta = eks.get("node_metadata_options") or eks.get("metadata_options") or {}
            if isinstance(meta, dict):
                _analyze_aws_metadata_options(findings, meta, ename, is_eks=True)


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
                not_actions = _as_str_list(perm.get("notActions"))
                if "*" in actions and broad and not not_actions:
                    _cloud_finding(
                        findings,
                        provider="azure",
                        check_id="azure.rbac.custom_role_wildcard",
                        severity=Severity.CRITICAL,
                        title=f"Azure custom role grants wildcard actions: {rname}",
                        description=f"Custom role '{rname}' grants '*' actions over broad scope(s) {scopes}.",
                        resource=rname,
                        evidence=f"actions={actions} assignableScopes={scopes}",
                        remediation="Replace wildcard actions with explicit operations and narrow assignableScopes.",
                        cwe="CWE-269",
                    )
                dangerous = [a for a in actions if a in _AZURE_DANGEROUS_ACTIONS]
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
            elif not is_storage:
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
            enforced = _bool_value(val.get("enforced")) if isinstance(val, dict) else _bool_value(val)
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


def _analyze_structured_doc(findings: List[Finding], doc: Any, file_path: str) -> None:
    if not isinstance(doc, dict):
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
            if str(r.get("type") or "").lower() == "microsoft.storage/storageaccounts":
                _analyze_azure_storage(findings, r, file_path=file_path)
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
        )
        if any(m in text for m in markers):
            return True
    return False


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------

def analyze_cloud_data(ctx: Any, cloud_data: Dict[str, Any]) -> ScanResult:
    """Analyze structured AWS/Azure/GCP posture data offline."""
    _check_kill_switch(ctx)
    started = time.time()
    findings: List[Finding] = []
    data = cloud_data if isinstance(cloud_data, dict) else {}

    providers_checked: List[str] = []
    if isinstance(data.get("aws"), dict):
        providers_checked.append("aws")
        _analyze_aws(findings, data["aws"])
    if isinstance(data.get("azure"), dict):
        providers_checked.append("azure")
        _analyze_azure(findings, data["azure"])
    if isinstance(data.get("gcp"), dict):
        providers_checked.append("gcp")
        _analyze_gcp(findings, data["gcp"])

    _audit(ctx, f"{len(findings)} finding(s) across {providers_checked or ['none']}")
    return ScanResult(
        scanner_name="cloud_posture",
        description="AWS/Azure/GCP IAM, storage exposure, and metadata service posture",
        scan_time=time.time() - started,
        findings=findings,
        metadata={"tier": "observed", "providers": providers_checked},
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
                  "skipped_files": skipped_files},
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
                elif p.is_file():
                    data = load_cloud_input(path)
                    if isinstance(data.get("cloud"), dict):
                        data = data["cloud"]
                    result = analyze_cloud_data(None, data)
                    files_examined += 1
                    for prov in result.metadata.get("providers", []) or []:
                        if prov not in providers:
                            providers.append(prov)
                else:
                    errors.append(f"{path}: not found")
                    continue
            except Exception as exc:  # one bad input must not kill the lane
                errors.append(f"{path}: {exc}")
                continue
            findings.extend(result.findings)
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
                            "findings": len(findings)},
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
