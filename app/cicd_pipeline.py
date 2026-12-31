"""CI/CD pipeline lane over operator-provided pipeline definitions.

Analyses GitHub Actions workflows, GitLab CI, Jenkinsfiles / Jenkins
security exports, Azure Pipelines definitions, and provided exports
for branch protection, CODEOWNERS and OIDC trust configuration.
Everything is offline analysis of provided data: nothing is fetched,
no pipeline is run, no runner or registry is contacted.

Parsing is bounded and safe: YAML is parsed with the existing
zero-dependency subset parser in ``app.templates.yaml_loader`` (never
an unsafe loader), and line-level detectors run regardless, so a
malformed or anchor-heavy file degrades to recorded errors plus
whatever the line detectors can still see instead of crashing.

Tiering: config facts are ``observed``; injection paths (untrusted
event data reaching a shell, a PR head checked out under
``pull_request_target``, a PR-controlled cache key) are ``simulated``
-- the path is shown from the definition, not executed.  Absence
findings (no signing step, no CODEOWNERS workflow coverage, no
permissions block, no branch protection in the export) are
``POSSIBLE``: a partial export can explain an absence.  Nothing here
is ever VERIFIED from provided definitions alone.  Secret values are
redacted from evidence; secret *references* (``secrets.NAME``) are
kept, since they are the finding.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .forensics import redact_text as _forensics_redact
from .models import Finding, ScanResult, Severity
from .templates.yaml_loader import YamlParseError, load_yaml

MAX_LINES = 100_000
MAX_LINE_CHARS = 8192
MAX_FINDINGS = 1000
MAX_FILE_BYTES = 2_000_000
MAX_FILES = 200
MAX_WALK_DIRS = 5000
MAX_FLATTEN_NODES = 50_000
EVIDENCE_CHARS = 400

CATEGORY = "cicd_pipeline"

# Action owners treated as first-party/well-known for the untrusted-owner
# review prompt.  Anyone else is flagged POSSIBLE for human review --
# not asserted malicious.  This allowlist is a known limit: a large
# legitimate third-party action will be prompted once.
TRUSTED_ACTION_OWNERS = {
    "actions", "github", "docker", "azure", "aws-actions",
    "google-github-actions", "hashicorp", "sigstore", "slsa-framework",
    "anchore", "aquasecurity", "codecov", "ossf", "step-security",
}

CHECK_IDS = (
    "cicd_pipeline.no_pipeline_found",
    "cicd_pipeline.pwn_request",
    "cicd_pipeline.script_injection",
    "cicd_pipeline.unpinned_action_tag",
    "cicd_pipeline.unpinned_action_branch",
    "cicd_pipeline.untrusted_action_owner",
    "cicd_pipeline.secrets_to_untrusted_action",
    "cicd_pipeline.permissions_write_all",
    "cicd_pipeline.permissions_default_permissive",
    "cicd_pipeline.id_token_write_broad",
    "cicd_pipeline.oidc_subject_wildcard",
    "cicd_pipeline.self_hosted_runner_public",
    "cicd_pipeline.secrets_echoed",
    "cicd_pipeline.secrets_in_artifact",
    "cicd_pipeline.secrets_in_cache",
    "cicd_pipeline.cache_poisoning_pr_key",
    "cicd_pipeline.artifact_signing_absent",
    "cicd_pipeline.branch_protection_absent",
    "cicd_pipeline.force_push_allowed",
    "cicd_pipeline.admin_bypass",
    "cicd_pipeline.no_required_reviews",
    "cicd_pipeline.codeowners_workflow_uncovered",
    "cicd_pipeline.gitlab_unprotected_branch",
    "cicd_pipeline.gitlab_unprotected_variables",
    "cicd_pipeline.gitlab_unmasked_variable",
    "cicd_pipeline.gitlab_shared_runner_untagged",
    "cicd_pipeline.allow_failure_security_job",
    "cicd_pipeline.gitlab_remote_include_unpinned",
    "cicd_pipeline.jenkins_script_console",
    "cicd_pipeline.jenkins_agent_jnlp",
    "cicd_pipeline.jenkins_credential_plaintext",
    "cicd_pipeline.jenkins_anonymous_access",
    "cicd_pipeline.azure_service_connection_broad",
    "cicd_pipeline.azure_secret_variable_plain",
    "cicd_pipeline.untrusted_package_index",
    "cicd_pipeline.curl_pipe_shell",
    "cicd_pipeline.docker_privileged_ci",
    "cicd_pipeline.docker_socket_in_ci",
    "cicd_pipeline.persist_credentials_pr",
)

_REMEDIATION = {
    "github": "Pin actions to full commit SHAs, set least-privilege "
              "permissions, pass untrusted event data via env: (never "
              "inline in run:), and never check out PR-head code in a "
              "pull_request_target workflow.",
    "gitlab": "Protect branches and variables, mask secret variables, "
              "tag runners, and do not let security jobs fail silently.",
    "jenkins": "Disable anonymous access and the script console, store "
               "credentials in the credential store (never plaintext in "
               "the Jenkinsfile), and restrict inbound agent ports.",
    "azure": "Scope service connections to specific pipelines/resources "
             "with least privilege and keep secret variables in variable "
             "groups / Key Vault, marked secret.",
    "export": "Require reviews and status checks, block force-pushes, "
              "enforce protection for admins, cover workflow files in "
              "CODEOWNERS, and scope OIDC trust subjects to one repo/"
              "environment.",
    "generic": "Install dependencies only from trusted indexes with "
               "lockfiles/hashes, never pipe a download into a shell, "
               "and do not run privileged containers or mount the "
               "Docker socket in CI.",
}

_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w.-]{0,48}?(?:password|passwd|pwd|secret|token|"
    r"api[_-]?key|credential|private[_-]?key)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"'\]]+)")
# secret references are not values: keep secrets.NAME / credentials('id')
_REF_VALUE_RE = re.compile(
    r"(?i)^(?:\$\{\{\s*secrets\.|credentials\(|\$\(|\$\{|vault:|"
    r"secretref|keyvault|masked|redacted|\[redacted\]|\*\*\*)")


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Redact secret values (not references) and bound length."""
    text = str(value or "")[:65536]

    def _sub(m: "re.Match[str]") -> str:
        if _REF_VALUE_RE.match(m.group(3).strip("\"'")):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}[redacted]"

    text = _SECRET_KV_RE.sub(_sub, text)
    return _forensics_redact(text, max_chars)


# --------------------------------------------------------------------------
# Input normalisation
# --------------------------------------------------------------------------

Line = Tuple[str, int, str]  # (source, line_no, raw text)


def _flatten(data: Any, prefix: str, out: List[str],
             budget: List[int], _depth: int = 0) -> None:
    if budget[0] <= 0 or _depth > 64 or len(out) > MAX_LINES:
        return
    budget[0] -= 1
    if isinstance(data, dict):
        if not data and prefix:
            out.append(f"{prefix} = {{}}")
        for key, val in list(data.items())[:2000]:
            name = f"{prefix}.{key}" if prefix else str(key)
            _flatten(val, name[:512], out, budget, _depth + 1)
    elif isinstance(data, (list, tuple)):
        if not data and prefix:
            out.append(f"{prefix} = []")
        for idx, val in enumerate(list(data)[:2000]):
            _flatten(val, f"{prefix}[{idx}]"[:512], out, budget, _depth + 1)
    elif isinstance(data, str):
        if "\n" in data:
            out.extend(data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES])
        elif prefix:
            out.append(f"{prefix} = {data}")
        else:
            out.append(data)
    elif isinstance(data, bool):
        out.append(f"{prefix} = {str(data).lower()}")
    elif data is None:
        out.append(f"{prefix} = none")
    else:
        out.append(f"{prefix} = {data}")


def _to_lines(data: Any, source: str) -> Tuple[List[Line], List[str], str]:
    """Normalise to bounded lines; also return raw text for parsing."""
    errors: List[str] = []
    raw_text = ""
    raw: List[str] = []
    if isinstance(data, str):
        raw_text = data[:MAX_FILE_BYTES]
        text = raw_text.strip()
        if text[:1] in ("{", "["):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, (dict, list)):
                _flatten(doc, "", raw, [MAX_FLATTEN_NODES])
            else:
                raw = raw_text.splitlines()[:MAX_LINES]
        else:
            raw = raw_text.splitlines()[:MAX_LINES]
    elif isinstance(data, (dict, list, tuple)):
        _flatten(data, "", raw, [MAX_FLATTEN_NODES])
        raw_text = "\n".join(raw)
    else:
        errors.append(f"unsupported cicd_pipeline input: "
                      f"{type(data).__name__}")
        return [], errors, ""
    lines: List[Line] = []
    for idx, line in enumerate(raw[:MAX_LINES], start=1):
        text = str(line)[:MAX_LINE_CHARS].rstrip()
        if text.strip():
            lines.append((source, idx, text))
    return lines, errors, raw_text


def _finding(sev: Severity, platform: str, check: str, title: str,
             description: str, *, evidence: str = "",
             confidence: str = "LIKELY", tier: str = "observed",
             source: str = "", line_no: int = 0) -> Finding:
    check_id = f"cicd_pipeline.{check}"
    metadata: Dict[str, Any] = {
        "tier": tier, "mode_lane": CATEGORY, "check_id": check_id,
        "kind": check_id, "platform": platform, "source": source,
        "line": line_no,
    }
    return Finding(severity=sev, category=CATEGORY, title=title,
                   description=description,
                   evidence=redact_text(evidence),
                   file_path=source, line_number=line_no,
                   confidence=confidence, metadata=metadata, tier=tier,
                   remediation=_REMEDIATION.get(platform,
                                                _REMEDIATION["generic"]))


_SINGLETON_CHECKS = {
    "cicd_pipeline.jenkins_anonymous_access",
    "cicd_pipeline.jenkins_script_console",
    "cicd_pipeline.permissions_default_permissive",
    "cicd_pipeline.artifact_signing_absent",
    "cicd_pipeline.codeowners_workflow_uncovered",
    "cicd_pipeline.gitlab_shared_runner_untagged",
    "cicd_pipeline.branch_protection_absent",
    "cicd_pipeline.self_hosted_runner_public",
}


# Same action@ref repeated across workflows is one issue, not one
# per occurrence (Wave 15 dogfood: gin had 13 unpinned-tag findings
# for 8 distinct actions, actions/checkout@v4 alone four times).
_AGGREGATE_CHECKS = {
    "cicd_pipeline.unpinned_action_tag",
    "cicd_pipeline.unpinned_action_branch",
    "cicd_pipeline.untrusted_action_owner",
}


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    aggregated: Dict[Tuple[Any, str], Finding] = {}
    out: List[Finding] = []
    for f in findings:
        check_id = f.metadata.get("check_id")
        if check_id in _AGGREGATE_CHECKS:
            key = (check_id, f.title)
            kept = aggregated.get(key)
            if kept is not None:
                kept.metadata["occurrences"] = int(
                    kept.metadata.get("occurrences", 1)) + 1
                files = kept.metadata.setdefault(
                    "occurrence_files", [kept.file_path])
                if f.file_path not in files:
                    files.append(f.file_path)
                continue
            f.metadata.setdefault("occurrences", 1)
            aggregated[key] = f
            out.append(f)
            continue
        if check_id in _SINGLETON_CHECKS:
            key = (check_id, f.file_path)
        else:
            key = (check_id, f.file_path, f.evidence,
                   f.line_number, f.metadata.get("subject", ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    for f in aggregated.values():
        occurrences = int(f.metadata.get("occurrences", 1))
        if occurrences > 1:
            f.description += (
                f" ({occurrences} occurrences across "
                f"{len(f.metadata.get('occurrence_files', []))} "
                "file(s); aggregated as one issue.)")
    return out[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Line helpers
# --------------------------------------------------------------------------

def _indent(text: str) -> int:
    return len(text) - len(text.lstrip(" "))


def _strip_comment(text: str) -> str:
    """Drop a trailing # comment (keeps ${{ }} and URLs intact enough)."""
    m = re.search(r"\s#\s", text)
    return text[:m.start()] if m else text


def _run_commands(lines: List[Line]) -> List[Tuple[str, int, str]]:
    """Collect shell command strings from run:/script:/sh steps.

    Handles inline values and block scalars (``run: |``).  Env-mapped
    event data is deliberately not a run command -- that is the safe
    pattern and must not be flagged as script injection.
    """
    cmds: List[Tuple[str, int, str]] = []
    for i, (src, no, raw) in enumerate(lines):
        m = re.match(r"\s*-?\s*(run|script)\s*:\s*(.*)$", raw)
        if m:
            value = m.group(2).strip()
            if value and value not in ("|", "|-", "|+", ">", ">-", ">+"):
                cmds.append((src, no, value))
            else:
                base = _indent(raw)
                for src2, no2, raw2 in lines[i + 1:]:
                    if _indent(raw2) <= base and raw2.strip():
                        break
                    cmds.append((src2, no2, raw2.strip()))
            continue
        m = re.search(r"\bsh\s+['\"](.+?)['\"]\s*$", raw.strip())
        if m:
            cmds.append((src, no, m.group(1)))
    return cmds


def _step_chunk(lines: List[Line], idx: int, span: int = 10) -> str:
    base = _indent(lines[idx][2])
    parts = [lines[idx][2]]
    for src, no, raw in lines[idx + 1:idx + 1 + span]:
        if re.match(r"\s*-\s", raw) and _indent(raw) <= base:
            break
        parts.append(raw)
    return "\n".join(parts)


# --------------------------------------------------------------------------
# Detectors (one document)
# --------------------------------------------------------------------------

_USES_RE = re.compile(r"uses\s*:\s*['\"]?([^\s'\"#]+)")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_TAG_RE = re.compile(r"^v?\d+(?:\.\d+){0,3}(?:[-+].*)?$")
_BRANCH_REFS = {"main", "master", "head", "develop", "trunk", "default"}
_SECRET_PATH_RE = re.compile(
    r"(?i)(?:^|[\s'\"/])\.env\b|credentials|\bid_rsa\b|\bid_ed25519\b|"
    r"\.pem\b|\.aws[/\\]|\.ssh[/\\]|\.kube[/\\]config|"
    r"\.docker[/\\]config\.json|secrets?\.(?:json|ya?ml|txt)\b|"
    r"\.npmrc\b|\.pypirc\b")


def _analyze_document(lines: List[Line], source: str,
                      raw_text: str) -> List[Finding]:
    findings: List[Finding] = []
    if not lines:
        return findings
    doc = "\n".join(t for _, _, t in lines)
    low = doc.lower()
    base_name = os.path.basename(source).lower()

    def add(sev, platform, check, title, desc, **kw):
        findings.append(_finding(sev, platform, check, title, desc,
                                 source=source, **kw))

    is_github = bool(re.search(r"(?m)^\s*-?\s*uses\s*:|runs-on\s*:|"
                               r"github\.event|pull_request", doc)) \
        or "workflows" in source.replace("\\", "/")
    is_gitlab = bool(re.search(r"(?m)^stages\s*:|gitlab", low)) \
        or base_name.startswith(".gitlab-ci")
    is_azure = bool(re.search(r"(?m)vmimage|azure|service[_ ]connection|"
                              r"^pool\s*:", low)) \
        or base_name.startswith("azure-pipelines")
    is_jenkins = bool(re.search(r"pipeline\s*\{|jenkins", low)) \
        or base_name.startswith("jenkinsfile")
    platform = ("github" if is_github else "gitlab" if is_gitlab else
                "azure" if is_azure else "jenkins" if is_jenkins
                else "export")

    triggers_prt = bool(re.search(r"pull_request_target", doc))
    triggers_pr = bool(re.search(r"\bpull_request\b", doc))
    cmds = _run_commands(lines)
    cmd_text = "\n".join(c for _, _, c in cmds)

    # --- pwn-request / persist-credentials -------------------------------
    head_checkout = re.search(
        r"ref\s*:\s*.*(?:pull_request\.head|head\.sha|head\.ref|"
        r"github\.head_ref)", doc)
    if triggers_prt and head_checkout:
        line_no = next((n for _, n, t in lines
                        if "pull_request.head" in t or "head.sha" in t
                        or "head_ref" in t), lines[0][1])
        ev = next((t for _, n, t in lines if n == line_no), "")
        add(Severity.CRITICAL, "github", "pwn_request",
            "pull_request_target checks out PR-head code (pwn-request)",
            "The workflow runs in the base-repo context (secrets and a "
            "write token available) but checks out the PR head, so "
            "untrusted PR code executes with those privileges. Path "
            "shown from the definition, not executed.",
            evidence=ev, tier="simulated", line_no=line_no)
    if triggers_prt and re.search(r"persist-credentials\s*:\s*true", low):
        n, ev = next(((n, t) for _, n, t in lines
                      if "persist-credentials" in t.lower()),
                     (lines[0][1], ""))
        add(Severity.HIGH, "github", "persist_credentials_pr",
            "Checkout persists credentials in pull_request_target workflow",
            "persist-credentials: true leaves the token in .git/config "
            "where later steps (including PR-influenced code) can read it.",
            evidence=ev, line_no=n)

    # --- script injection -------------------------------------------------
    for src, no, cmd in cmds:
        if re.search(r"\$\{\{\s*(?:github\.event\.|inputs\.|"
                     r"github\.head_ref)", cmd):
            add(Severity.HIGH, "github", "script_injection",
                "Untrusted event data interpolated into run: shell",
                "A github.event/inputs expression is substituted into "
                "the shell command before it runs; attacker-controlled "
                "text (issue/PR title, branch name) can break out of "
                "quoting and execute. Pass it via env: instead. Path "
                "shown from the definition, not executed.",
                evidence=cmd, tier="simulated", line_no=no)
        if re.search(r"\$(?:CI_COMMIT_MESSAGE|CI_MERGE_REQUEST_TITLE|"
                     r"CI_COMMIT_BRANCH)\b", cmd) and \
                re.search(r"\b(?:eval|sh\s+-c|bash\s+-c)\b", cmd):
            add(Severity.HIGH, "gitlab", "script_injection",
                "Untrusted CI variable evaluated in shell",
                "A commit/MR-controlled variable reaches eval/sh -c.",
                evidence=cmd, tier="simulated", line_no=no)

    # --- actions pinning / owner / secrets --------------------------------
    for i, (src, no, raw) in enumerate(lines):
        m = _USES_RE.search(raw)
        if not m:
            continue
        spec = _strip_comment(m.group(1)).strip()
        if spec.startswith(("./", "../", "docker://")):
            continue
        if "@" in spec:
            path, ref = spec.rsplit("@", 1)
        else:
            path, ref = spec, ""
        owner = path.split("/")[0].lower() if "/" in path else ""
        if _SHA_RE.match(ref):
            pass  # pinned
        elif _TAG_RE.match(ref):
            add(Severity.MEDIUM, "github", "unpinned_action_tag",
                f"Action pinned to mutable tag ({path}@{ref})",
                "Tags can be moved; a compromised or retagged action "
                "runs with the workflow token. Pin to a full commit SHA.",
                evidence=raw, line_no=no)
        else:
            add(Severity.HIGH, "github", "unpinned_action_branch",
                f"Action pinned to floating ref ({spec})",
                "Branch/missing refs float to whatever the action repo "
                "contains at run time. Pin to a full commit SHA.",
                evidence=raw, line_no=no)
        if owner and owner not in TRUSTED_ACTION_OWNERS:
            add(Severity.MEDIUM, "github", "untrusted_action_owner",
                f"Action from unreviewed owner ({owner})",
                "The action owner is outside the known first-party/"
                "well-known set; review the action and pin it by SHA "
                "before trusting it with the workflow token/secrets.",
                evidence=raw, confidence="POSSIBLE", line_no=no)
            chunk = _step_chunk(lines, i)
            secret_names = set(re.findall(
                r"secrets\.([A-Za-z0-9_]+)", chunk))
            if secret_names:
                # Dogfood (Wave 15, gin goreleaser): the auto-scoped
                # GITHUB_TOKEN alone is the intended credential for
                # a release action, not a user secret handed over;
                # HIGH is reserved for real secrets. Still MEDIUM:
                # unreviewed code runs with that token.
                token_only = secret_names == {"GITHUB_TOKEN"}
                add(Severity.MEDIUM if token_only else Severity.HIGH,
                    "github", "secrets_to_untrusted_action",
                    "Secrets passed to unreviewed-owner action",
                    ("Only the auto-scoped GITHUB_TOKEN is handed "
                     "to an action from an owner outside the known "
                     "set; that code runs with the workflow token, "
                     "so review and SHA-pin it."
                     if token_only else
                     "A secret is handed to an action from an owner "
                     "outside the known set; that code can "
                     "exfiltrate it."),
                    evidence=raw, confidence="POSSIBLE", line_no=no)

    # --- permissions --------------------------------------------------------
    if re.search(r"(?m)^\s*permissions\s*:\s*write-all\b", doc):
        n, ev = next(((n, t) for _, n, t in lines
                      if "write-all" in t), (lines[0][1], ""))
        add(Severity.HIGH, "github", "permissions_write_all",
            "Workflow permissions: write-all",
            "Every token scope is writable; a compromised step can push "
            "code, publish packages and alter releases.",
            evidence=ev, line_no=n)
    has_jobs = bool(re.search(r"(?m)^jobs\s*:", doc))
    has_on = bool(re.search(r"(?m)^['\"]?on['\"]?\s*:", doc))
    if is_github and has_jobs and has_on and \
            not re.search(r"(?m)^\s*permissions\s*:", doc):
        add(Severity.MEDIUM, "github", "permissions_default_permissive",
            "No permissions block in workflow",
            "Without a permissions block the workflow token gets the "
            "repository default, which is permissive in many orgs. "
            "Absence in the provided definition; org defaults may "
            "already restrict it.",
            evidence=lines[0][2], confidence="POSSIBLE",
            line_no=lines[0][1])
    # top-level (indent 0) permissions block containing id-token: write
    for i, (src, no, raw) in enumerate(lines):
        if re.match(r"permissions\s*:\s*$", raw):
            for _, n2, raw2 in lines[i + 1:]:
                if _indent(raw2) == 0:
                    break
                if re.match(r"\s+id-token\s*:\s*write\b", raw2):
                    add(Severity.MEDIUM, "github", "id_token_write_broad",
                        "id-token: write granted at workflow level",
                        "Every job can mint OIDC tokens, widening cloud "
                        "trust to jobs that never deploy. Grant it only "
                        "to the deploying job, ideally behind an "
                        "environment.",
                        evidence=raw2, line_no=n2)
            break

    # --- OIDC trust subject wildcard ---------------------------------------
    for src, no, raw in lines:
        if re.search(r"(?i)\b(?:sub|subject)\b", raw) and "*" in raw and \
                re.search(r"(?i)repo:|token\.actions|oidc|stringlike|\*",
                          raw):
            add(Severity.HIGH, "export", "oidc_subject_wildcard",
                "OIDC trust subject contains a wildcard",
                "A wildcard subject lets workflows outside the intended "
                "repo/environment assume the cloud role. Scope sub to "
                "one repo and environment/ref.",
                evidence=raw, line_no=no)

    # --- self-hosted runner on public / PR-triggered repo -------------------
    public_marker = bool(re.search(
        r"(?i)visibility\s*[:=]\s*public|public\s+repo", doc))
    private_marker = bool(re.search(
        r"(?i)visibility\s*[:=]\s*private|private\s+repo", doc))
    if re.search(r"runs-on\s*:.*self-hosted", doc) and \
            (public_marker or ((triggers_pr or triggers_prt)
                               and not private_marker)):
        n, ev = next(((n, t) for _, n, t in lines
                      if "self-hosted" in t), (lines[0][1], ""))
        add(Severity.HIGH, "github", "self_hosted_runner_public",
            "Self-hosted runner reachable from public/PR workflows",
            "PR code from forks can execute on the self-hosted runner "
            "and persist or reach the internal network. Use ephemeral "
            "isolated runners and never for untrusted PRs.",
            evidence=ev, confidence="LIKELY" if public_marker
            else "POSSIBLE", line_no=n)

    # --- secrets echoed ------------------------------------------------------
    for src, no, cmd in cmds:
        if re.search(r"\b(?:echo|printf|printenv|env|set)\b[^|;&]*"
                     r"(?:\$\{\{\s*secrets\.|"
                     r"\$[A-Za-z_]*(?:TOKEN|SECRET|PASSWORD|API_KEY)\b)",
                     cmd) or re.match(r"\s*(?:printenv|env|set)\s*$", cmd) \
                and "secrets." in doc:
            add(Severity.HIGH, platform, "secrets_echoed",
                "Secret echoed / environment printed in pipeline step",
                "Printing secrets or the full environment puts values "
                "in logs/artifacts where masking may not catch derived "
                "forms.",
                evidence=cmd, line_no=no)

    # --- secrets in artifacts / cache, cache poisoning -----------------------
    for i, (src, no, raw) in enumerate(lines):
        low_line = raw.lower()
        if re.search(r"upload-artifact|archiveartifacts|"
                     r"publish\w*artifact", low_line):
            chunk = _step_chunk(lines, i)
            if _SECRET_PATH_RE.search(chunk):
                add(Severity.HIGH, platform, "secrets_in_artifact",
                    "Secret-bearing path included in uploaded artifact",
                    "The artifact path set includes credential/.env-style "
                    "files; anyone with artifact access gets the secret.",
                    evidence=chunk.splitlines()[0], line_no=no)
        if re.search(r"actions/cache|cache\s*:", low_line):
            chunk = _step_chunk(lines, i)
            path_part = "\n".join(
                ln for ln in chunk.splitlines()
                if re.search(r"(?i)path\s*:|^\s*-\s*[~/.]", ln))
            if _SECRET_PATH_RE.search(path_part):
                add(Severity.HIGH, platform, "secrets_in_cache",
                    "Secret-bearing path stored in CI cache",
                    "Caching credential files lets later (possibly "
                    "PR-triggered) runs restore and read them.",
                    evidence=raw, line_no=no)
            key_match = re.search(r"(?im)^\s*key\s*:\s*(.+)$", chunk)
            if key_match and re.search(
                    r"github\.head_ref|pull_request|github\.event|"
                    r"head_ref", key_match.group(1)):
                add(Severity.HIGH, "github", "cache_poisoning_pr_key",
                    "Cache key controlled by PR data",
                    "A PR-controlled cache key lets an attacker seed or "
                    "collide cache entries restored by trusted runs. "
                    "Key caches on lockfile hashes only. Path shown "
                    "from the definition, not executed.",
                    evidence=key_match.group(0).strip(),
                    tier="simulated", line_no=no)

    # --- release signing absence ----------------------------------------------
    releaseish = bool(re.search(
        r"(?i)release|publish", doc)) and bool(re.search(
            r"upload-artifact|gh\s+release|publish", low))
    signed = bool(re.search(
        r"(?i)cosign|sigstore|attest|slsa|provenance|sign-blob|"
        r"notation\s+sign|gpg\s+--detach-sign", doc))
    if is_github and releaseish and not signed:
        add(Severity.MEDIUM, "github", "artifact_signing_absent",
            "Release workflow with no signing/attestation step",
            "No cosign/SLSA/attestation step is present in the provided "
            "release workflow, so consumers cannot verify artifact "
            "origin. A separate signing workflow may exist.",
            evidence=lines[0][2], confidence="POSSIBLE",
            line_no=lines[0][1])

    # --- branch protection / CODEOWNERS exports --------------------------------
    for src, no, raw in lines:
        ll = raw.lower()
        if re.search(r"branch[_ ]protection.*protected\s*=\s*false|"
                     r"branch[_ ]protection\s*[:=]\s*(?:none|disabled|off)|"
                     r"\"protected\"\s*:\s*false", ll) or \
                (re.search(r"(?m)^protected\s*:\s*false", raw)
                 and "branch" in low):
            add(Severity.HIGH, "export", "branch_protection_absent",
                "Branch protection absent/disabled in provided export",
                "The provided export shows the branch is not protected; "
                "a partial export may explain the absence.",
                evidence=raw, confidence="POSSIBLE", line_no=no)
        if re.search(r"allow[_ ]force[_ ]push\w*(?:\.enabled)?\s*[:=]\s*"
                     r"(?:true|enabled|yes)\b", ll):
            add(Severity.HIGH, "export", "force_push_allowed",
                "Force-pushes allowed on protected branch",
                "Force-push can rewrite reviewed history and drop "
                "commits/checks.", evidence=raw, line_no=no)
        if re.search(r"enforce[_ ]admins(?:\.enabled)?\s*[:=]\s*false|"
                     r"admin\w*\s+can\s+bypass|bypass\w*\s*[:=]\s*true.*admin",
                     ll):
            add(Severity.MEDIUM, "export", "admin_bypass",
                "Admins can bypass branch protection",
                "enforce_admins is off, so admins can push past required "
                "reviews/checks.", evidence=raw, line_no=no)
        if re.search(r"required[_ ]pull[_ ]request[_ ]reviews\s*[:=]\s*"
                     r"(?:none|null|\{\})|"
                     r"required[_ ]approving[_ ]review[_ ]count\s*[:=]\s*0\b|"
                     r"required[_ ]reviews\s*[:=]\s*(?:none|disabled|0)\b",
                     ll):
            add(Severity.HIGH, "export", "no_required_reviews",
                "No required pull-request reviews",
                "Changes can merge without review according to the "
                "provided export.", evidence=raw,
                confidence="POSSIBLE", line_no=no)

    owner_lines = [t for _, _, t in lines
                   if re.match(r"\s*\S+\s+@[\w./-]+", t)
                   and not t.lstrip().startswith("#")]
    is_codeowners = base_name == "codeowners" or "# codeowners" in low \
        or len(owner_lines) >= 2
    if is_codeowners and owner_lines:
        def _covers_workflows(line: str) -> bool:
            pattern = line.split()[0] if line.split() else ""
            return pattern in ("*", "/*") or pattern.startswith(
                (".github/", "/.github/", "**/.github/",
                 ".github/workflows/", "/.github/workflows/"))

        covered = any(_covers_workflows(t) for t in owner_lines)
        if not covered:
            add(Severity.MEDIUM, "export",
                "codeowners_workflow_uncovered",
                "CODEOWNERS does not cover workflow files",
                "No CODEOWNERS pattern covers .github/workflows/, so "
                "pipeline changes may merge without platform review. "
                "A partial file may explain the absence.",
                evidence=owner_lines[0], confidence="POSSIBLE",
                line_no=lines[0][1])

    # --- GitLab ------------------------------------------------------------------
    for src, no, raw in lines:
        ll = raw.lower()
        if re.search(r"protected[_ ]branches\s*[:=]\s*(?:\[\]|none)|"
                     r"default[_ ]branch.*not[_ ]protected|"
                     r"protected[_ ]branch\s*[:=]\s*(?:none|disabled)",
                     ll):
            add(Severity.HIGH, "gitlab", "gitlab_unprotected_branch",
                "GitLab default branch not protected",
                "Without a protected branch, anyone with push access can "
                "push/force-push to the default branch.",
                evidence=raw, confidence="POSSIBLE", line_no=no)
        if "variable" in ll and re.search(r"protected\s*[:=]\s*false", ll):
            add(Severity.HIGH, "gitlab", "gitlab_unprotected_variables",
                "GitLab CI variable not protected",
                "Unprotected variables are exposed to pipelines on "
                "unprotected branches/MRs.",
                evidence=raw, line_no=no)
        if "variable" in ll and re.search(r"masked\s*[:=]\s*false", ll):
            add(Severity.MEDIUM, "gitlab", "gitlab_unmasked_variable",
                "GitLab CI variable not masked",
                "Unmasked secret variables can appear in job logs.",
                evidence=raw, line_no=no)
        if re.search(r"remote\s*:\s*['\"]?https?://", raw) and \
                re.search(r"include", low):
            add(Severity.MEDIUM, "gitlab", "gitlab_remote_include_unpinned",
                "GitLab CI includes a remote template by URL",
                "Remote includes execute whatever the URL serves at "
                "pipeline time; vendor or pin the template.",
                evidence=raw, line_no=no)
    shared_marker = bool(re.search(
        r"(?i)shared\s+runners?\s+(?:enabled|allowed)|"
        r"shared\s*[:=]\s*true.*runner|runner.*shared\s*[:=]\s*true", doc))
    if is_gitlab and shared_marker and \
            (not re.search(r"(?m)^\s*tags\s*:", doc)
             or re.search(r"(?i)untagged", doc)):
        add(Severity.MEDIUM, "gitlab", "gitlab_shared_runner_untagged",
            "Shared GitLab runner with untagged jobs",
            "Untagged jobs can land on shared runners alongside other "
            "projects; tag jobs and prefer project-specific runners "
            "for sensitive work.",
            evidence=lines[0][2], confidence="POSSIBLE",
            line_no=lines[0][1])
    for i, (src, no, raw) in enumerate(lines):
        if re.search(r"allow_failure\s*:\s*true|continueOnError\s*:\s*true",
                     raw):
            context = "\n".join(t for _, _, t in lines[max(0, i - 8):i + 1])
            if re.search(r"(?i)sast|security|secret[_ -]?scan|"
                         r"dependency[_ -]?scan|vulnerab|container[_ -]?scan",
                         context):
                add(Severity.HIGH, "gitlab", "allow_failure_security_job",
                    "Security job allowed to fail silently",
                    "allow_failure/continueOnError on a security job "
                    "means findings never block a merge.",
                    evidence=raw, line_no=no)

    # --- Jenkins -------------------------------------------------------------------
    for src, no, raw in lines:
        ll = raw.lower()
        if re.search(r"script[_ ]console\s*[:=]?\s*(?:enabled|accessible|"
                     r"anonymous|true)|/script\b.*anonymous", ll):
            add(Severity.CRITICAL, "jenkins", "jenkins_script_console",
                "Jenkins script console enabled/accessible",
                "The script console is remote code execution as the "
                "controller user; restrict it to admins or disable it.",
                evidence=raw, line_no=no)
        if re.search(r"\bjnlp\w*\b", ll) and re.search(
                r"port|open|fixed|enabled|protocol", ll):
            add(Severity.MEDIUM, "jenkins", "jenkins_agent_jnlp",
                "Jenkins inbound (JNLP) agent port exposed",
                "A fixed/open inbound-agent port is an unauthenticated "
                "attack surface; use WebSocket agents or restrict the "
                "port to known agents.",
                evidence=raw, line_no=no)
        if re.search(r"anyone\s+can\s+do\s+anything|"
                     r"anonymous[_ ](?:read|build|admin)\s*[:=]\s*true|"
                     r"authorization.*anonymous.*(?:admin|build)", ll):
            add(Severity.CRITICAL, "jenkins", "jenkins_anonymous_access",
                "Jenkins anonymous / anyone-can-do-anything access",
                "Anonymous users can read/build/administer according to "
                "the provided export.",
                evidence=raw, line_no=no)
        m = re.search(
            r"(?i)\b([A-Za-z_]*(?:PASSWORD|TOKEN|SECRET|API_KEY)"
            r"[A-Za-z_]*)\s*=\s*['\"]([^'\"]+)['\"]", raw)
        if m and is_jenkins and not _REF_VALUE_RE.match(m.group(2)):
            add(Severity.HIGH, "jenkins", "jenkins_credential_plaintext",
                "Plaintext credential in Jenkinsfile",
                "A credential value is hard-coded in the pipeline "
                "definition; move it to the Jenkins credential store "
                "and rotate it (value redacted).",
                evidence=f"{m.group(1)} = [redacted]", line_no=no)

    # --- Azure -----------------------------------------------------------------------
    for src, no, raw in lines:
        ll = raw.lower()
        if re.search(r"grant[_ ]access[_ ]to[_ ]all[_ ]pipelines\s*[:=]\s*"
                     r"(?:true|yes|enabled)|"
                     r"service[_ ]connection.*(?:all\s+pipelines|"
                     r"subscription.*\bowner\b)", ll):
            add(Severity.HIGH, "azure", "azure_service_connection_broad",
                "Azure service connection broadly granted",
                "The service connection is available to all pipelines "
                "and/or scoped at subscription Owner level; scope it "
                "to specific pipelines and resources.",
                evidence=raw, line_no=no)
    for i, (src, no, raw) in enumerate(lines):
        m = re.match(r"\s*-\s*name\s*:\s*(\S+)\s*$", raw)
        if m and re.search(r"(?i)password|secret|token|api[_-]?key",
                           m.group(1)):
            for _, n2, raw2 in lines[i + 1:i + 4]:
                vm = re.match(r"\s*value\s*:\s*(.+)$", raw2)
                if vm and not _REF_VALUE_RE.match(
                        vm.group(1).strip("\"'")) and \
                        not vm.group(1).strip().startswith("$("):
                    add(Severity.HIGH, "azure",
                        "azure_secret_variable_plain",
                        "Secret pipeline variable stored as plain value",
                        "A secret-named variable has a literal value in "
                        "the definition instead of a secret variable "
                        "group/Key Vault reference (value redacted).",
                        evidence=f"name: {m.group(1)} value: [redacted]",
                        line_no=n2)
                    break

    # --- generic shell / supply-chain in CI -------------------------------------------
    for src, no, cmd in cmds:
        if re.search(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?"
                     r"(?:sh|bash|zsh|python3?|perl|ruby)\b", cmd) or \
                re.search(r"\b(?:bash|sh)\s+<\(\s*curl\b", cmd):
            add(Severity.HIGH, platform, "curl_pipe_shell",
                "Download piped directly into a shell in CI",
                "curl|sh executes unreviewed remote code with CI "
                "credentials present; download, verify a checksum/"
                "signature, then run.",
                evidence=cmd, line_no=no)
        idx = re.search(
            r"--(?:extra-)?index-url[= ]\s*(\S+)|--trusted-host[= ]\s*(\S+)|"
            r"--registry[= ]\s*(\S+)|npm\s+config\s+set\s+registry\s+(\S+)",
            cmd)
        if idx:
            url = next(g for g in idx.groups() if g)
            host = re.sub(r"^https?://", "", url).split("/")[0].lower()
            trusted = {"pypi.org", "files.pythonhosted.org",
                       "registry.npmjs.org", "registry.yarnpkg.com"}
            if host not in trusted:
                add(Severity.HIGH, platform, "untrusted_package_index",
                    "Dependencies installed from untrusted index",
                    "A non-default package index (or trusted-host "
                    "bypass) enables dependency-confusion/substitution "
                    "in CI.",
                    evidence=cmd, line_no=no)
        if re.search(r"docker\s+run\b[^|;&]*--privileged\b", cmd):
            add(Severity.HIGH, platform, "docker_privileged_ci",
                "Privileged container run in CI",
                "--privileged removes container isolation; PR code can "
                "escape to the runner host.",
                evidence=cmd, line_no=no)
        if "/var/run/docker.sock" in cmd:
            add(Severity.HIGH, platform, "docker_socket_in_ci",
                "Docker socket mounted in CI",
                "Access to the Docker socket is root-equivalent on the "
                "runner host.",
                evidence=cmd, line_no=no)
    if re.search(r"(?m)^\s*privileged\s*:\s*true\b", doc) and \
            re.search(r"(?i)docker|container|services\s*:", doc):
        n, ev = next(((n, t) for _, n, t in lines
                      if re.match(r"\s*privileged\s*:\s*true", t)),
                     (lines[0][1], ""))
        add(Severity.HIGH, platform, "docker_privileged_ci",
            "Privileged container/service in CI definition",
            "privileged: true removes container isolation on the runner.",
            evidence=ev, line_no=n)
    if "/var/run/docker.sock" in doc and \
            not any("/var/run/docker.sock" in c for _, _, c in cmds):
        n, ev = next(((n, t) for _, n, t in lines
                      if "docker.sock" in t), (lines[0][1], ""))
        add(Severity.HIGH, platform, "docker_socket_in_ci",
            "Docker socket mounted in CI definition",
            "Access to the Docker socket is root-equivalent on the "
            "runner host.", evidence=ev, line_no=n)

    return _dedupe(findings)


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class CicdPipelineAnalysis:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "discovery": self.discovery,
            "differential": self.differential,
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": str(getattr(f.confidence, "value",
                                           f.confidence)),
                 "tier": f.tier, "metadata": f.metadata}
                for f in self.findings],
        }

    def to_scan_result(self, scanner_name: str = "cicd_pipeline"
                       ) -> ScanResult:
        return ScanResult(
            scanner_name=scanner_name,
            description="CI/CD pipeline analysis of provided GitHub "
                        "Actions/GitLab/Jenkins/Azure definitions and "
                        "branch-protection/CODEOWNERS/OIDC exports "
                        "(offline; observed/simulated tiers)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "discovery": self.discovery,
                      "differential": self.differential})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _catalog_ids() -> List[str]:
    from .cicd_pipeline_diff import CHECK_IDS as _diff_ids
    return list(CHECK_IDS) + list(_diff_ids)


def _finalize(findings: List[Finding], sources: List[str],
              errors: List[str], files: int,
              discovery: Optional[Dict[str, Any]] = None,
              differential: Optional[Dict[str, Any]] = None,
              ) -> CicdPipelineAnalysis:
    unique = _dedupe(findings)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("check_id")),
                               f.file_path, f.line_number))
    unique = unique[:MAX_FINDINGS]
    summary = {
        "files": files,
        "status": "ran" if (files or discovery or differential)
        else "no-input",
        "sources": list(sources),
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_check_id": dict(Counter(
            str(f.metadata.get("check_id")) for f in unique)),
        "by_platform": dict(Counter(
            str(f.metadata.get("platform")) for f in unique)),
        "by_tier": dict(Counter(f.tier for f in unique)),
        "checks_catalog": _catalog_ids(),
        "checks_total": len(_catalog_ids()),
    }
    return CicdPipelineAnalysis(
        findings=unique, summary=summary, errors=errors,
        sources=sources, discovery=discovery or {},
        differential=differential or {})


def _yaml_errors(raw_text: str, source: str) -> List[str]:
    """Validate YAML-ish definitions with the safe subset parser.

    Only attempted for documents that look like YAML pipeline
    definitions; Jenkins Groovy / CODEOWNERS / JSON exports are not
    YAML and must not produce spurious parse errors.  Anchors/aliases
    and other constructs outside the subset surface here as recorded
    errors while line detectors still run.
    """
    if not raw_text.strip() or raw_text.strip()[:1] in ("{", "["):
        return []
    if re.search(r"pipeline\s*\{", raw_text):
        return []
    looks_yaml = bool(re.search(
        r"(?m)^(?:on|jobs|stages|trigger|pool|steps|name|permissions|"
        r"include|variables)\s*:", raw_text)) or \
        source.lower().endswith((".yml", ".yaml"))
    if not looks_yaml:
        return []
    try:
        load_yaml(raw_text[:MAX_FILE_BYTES])
    except (YamlParseError, RecursionError) as exc:
        return [redact_text(f"{source}: YAML parse: {exc}", 300)]
    return []



_RELEASE_ARTIFACT_MARKERS = (
    "PKG-INFO", "package.json", "Cargo.toml", "go.mod",
    "composer.json", "pom.xml",
)


def _looks_like_release_artifact(paths: Sequence[str]) -> bool:
    """Release artifacts never ship .github/workflows.

    Dogfood: Django/Scrapy sdists (PKG-INFO at root) and the axios
    npm tarball (package.json, no .git) drew MEDIUM no-pipeline,
    implying no CI gate -- the artifact simply does not contain
    the repo's pipeline definitions. Wave 15: same for a tokio
    crate (Cargo.toml) and an activerecord gem (data.tar.gz has
    no manifest at all: lib/ + MIT-LICENSE + README.rdoc, no .git).
    A source snapshot without .git cannot prove the project lacks
    CI, so that shape is INFO no-input, never MEDIUM.
    """
    for raw in list(paths or [])[:3]:
        path = str(raw)
        if not os.path.isdir(path):
            continue
        if os.path.isdir(os.path.join(path, ".git")):
            continue
        try:
            names = os.listdir(path)
        except OSError:
            continue
        if any(name in _RELEASE_ARTIFACT_MARKERS
               or name.endswith(".gemspec") for name in names):
            return True
        has_license = any(
            name.upper().startswith(("LICENSE", "LICENCE"))
            or name.upper().endswith("-LICENSE") for name in names)
        has_readme = any(name.upper().startswith("README")
                         for name in names)
        has_lib = os.path.isdir(os.path.join(path, "lib")) or \
            os.path.isdir(os.path.join(path, "src"))
        if has_license and has_readme and has_lib:
            return True
    return False


def _no_pipeline_finding(source: str,
                         release_artifact: bool = False) -> Finding:
    """Zero recognised pipeline files is a finding, never clean.

    Dogfood: a repo with no CI at all reported files=0, grade A,
    indistinguishable from "CI audited and clean".  Absence of a
    pipeline means no test/security gate on push; a partial export
    can also explain it, hence POSSIBLE.
    """
    if release_artifact:
        return _finding(
            Severity.INFO, "generic", "no_pipeline_found",
            "No CI/CD pipeline definition in provided release "
            "artifact",
            "The provided input looks like a release artifact "
            "(package manifest or lib/+LICENSE+README shape, no .git), "
            "which does not ship the repository's pipeline "
            "definitions, so nothing was audited. This is a no-input "
            "result, not evidence the project lacks CI; provide the "
            "repository or its pipeline definitions to audit them.",
            evidence="files=0 (release artifact input)",
            confidence="POSSIBLE", tier="observed", source=source,
            line_no=0)
    return _finding(
        Severity.MEDIUM, "generic", "no_pipeline_found",
        "No CI/CD pipeline definition found in provided input",
        "No recognised pipeline definition (GitHub Actions workflow, "
        ".gitlab-ci.yml, Jenkinsfile, azure-pipelines.yml, CODEOWNERS, "
        "branch-protection or OIDC-trust export) was present in the "
        "provided input, so nothing was audited: this is a no-input "
        "result, not a clean one. If the project truly has no CI, "
        "there is no test/security gate on push; if it does, provide "
        "the pipeline definitions.",
        evidence="files=0 (no recognised pipeline definitions)",
        confidence="POSSIBLE", tier="observed", source=source,
        line_no=0)


_CORPUS_KEYS = ("pipeline_corpus", "pipelines",
                "pipeline_snapshots", "repo_corpus")
_EVENT_KEYS = ("run_events", "pipeline_run_events",
               "run_aggregates", "run_event_aggregates")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _EVENT_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def discover_cicd_corpus(corpus, *, events=()):
    """Corpus discovery over pipeline snapshots + run events
    (app.cicd_pipeline_diff, corpus-seeded offline, nothing
    executed or contacted)."""
    from .cicd_pipeline_diff import discover_cicd_corpus as _discover
    return _discover(corpus, events=events)


def analyze_cicd_differential(baseline, current):
    """Snapshot differential between two pipeline corpora
    (app.cicd_pipeline_diff)."""
    from .cicd_pipeline_diff import \
        analyze_cicd_differential as _diff
    return _diff(baseline, current)


def _split_bundle(data):
    """Split a corpus/differential bundle dict from definition data.

    Returns (discovery, differential, extra_findings, rest) where
    ``rest`` is the remaining definition/export data.
    """
    bundle = dict(data)
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
    events = []
    for key in _EVENT_KEYS:
        if bundle.get(key):
            events = bundle.pop(key)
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
    if corpus is not None or events:
        found, discovery = discover_cicd_corpus(
            corpus if corpus is not None else [],
            events=events if isinstance(events, list) else [events])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_cicd_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra, bundle


def analyze_cicd_pipeline(data: Any, source: str = ""
                          ) -> CicdPipelineAnalysis:
    """Analyse one provided pipeline definition / export.

    Accepted: raw YAML/text (GitHub/GitLab/Azure/Jenkins/CODEOWNERS),
    a JSON string (branch-protection / OIDC / GitLab exports), or a
    dict/list export (flattened to ``path.key = value`` lines).  A
    dict may also carry ``pipeline_corpus``/``pipelines`` (pipeline
    snapshots) plus ``run_events`` aggregates for Wave 20 corpus
    discovery, and ``baseline_snapshot`` + ``current_snapshot`` for
    the snapshot differential; those keys are analysed by
    app.cicd_pipeline_diff and excluded from the definition
    analysis.
    """
    src = source or "provided"
    if isinstance(data, str) and not data.strip():
        return _finalize([_no_pipeline_finding(src)], [src], [],
                         files=0)
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra_findings: List[Finding] = []
    if isinstance(data, str):
        try:
            parsed = json.loads(data)
        except (ValueError, TypeError, RecursionError):
            parsed = None
        if isinstance(parsed, dict) and any(
                k in parsed for k in _CORPUS_KEYS + _BASELINE_KEYS):
            data = parsed
    bundle_only = False
    if isinstance(data, dict) and any(
            k in data for k in _BUNDLE_KEYS):
        discovery, differential, extra_findings, data = \
            _split_bundle(data)
        if not data:
            data = None
            bundle_only = True
    if bundle_only:
        return _finalize(extra_findings, [src], [], files=1,
                         discovery=discovery,
                         differential=differential)
    lines, errors, raw_text = _to_lines(data, src)
    errors = errors + _yaml_errors(raw_text, src)
    findings = _analyze_document(lines, src, raw_text) if lines else []
    if not lines and not extra_findings \
            and not discovery and not differential:
        findings = [_no_pipeline_finding(src)]
    return _finalize(findings + extra_findings, [src], errors,
                     files=1 if lines else 0,
                     discovery=discovery,
                     differential=differential)


_RECOGNISED_BASENAMES = ("codeowners", ".gitlab-ci.yml", ".gitlab-ci.yaml",
                         "gitlab-ci.yml", "gitlab-ci.yaml")
_PRUNE_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__",
               ".tox", "vendor", "target", "dist", "build"}


def _recognised(path: str) -> bool:
    name = os.path.basename(path).lower()
    parts = [p.lower() for p in path.replace("\\", "/").split("/")]
    if ".github" in parts and "workflows" in parts and \
            name.endswith((".yml", ".yaml")):
        return True
    if name in _RECOGNISED_BASENAMES:
        return True
    if name.startswith("jenkinsfile"):
        return True
    if name.startswith("azure-pipelines") and \
            name.endswith((".yml", ".yaml")):
        return True
    if "branch-protection" in name or "branch_protection" in name:
        return True
    if "codeowners" in name:
        return True
    if "oidc" in name and "trust" in name:
        return True
    if name.endswith(".gitlab-ci.yml") or name.endswith(".gitlab-ci.yaml"):
        return True
    return False


def analyze_cicd_pipeline_paths(paths: Sequence[str]
                                ) -> CicdPipelineAnalysis:
    """Analyse provided files/directories (bounded walk).

    Directories are walked for recognised pipeline files only
    (``.github/workflows/*.yml``, ``.gitlab-ci.yml``, ``Jenkinsfile``,
    ``azure-pipelines.yml``, CODEOWNERS, branch-protection and
    OIDC-trust exports); an explicitly named file is always analysed.
    Unreadable/missing paths are recorded in ``errors``.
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
                    d for d in dirs
                    if d not in _PRUNE_DIRS
                    and (not d.startswith(".") or d == ".github")
                    and not os.path.islink(os.path.join(root, d)))
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    full = os.path.join(root, name)
                    if _recognised(full) and not os.path.islink(full):
                        files.append(full)
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append(path)
        else:
            errors.append(f"{path}: not found")

    findings: List[Finding] = []
    sources: List[str] = []
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    analysed = 0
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
        sources.append(path)
        analysed += 1
        # Explicit JSON bundle files route to corpus discovery /
        # differential inside analyze_cicd_pipeline.
        result = analyze_cicd_pipeline(text, source=path)
        findings.extend(result.findings)
        errors.extend(result.errors)
        discovery = result.discovery or discovery
        differential = result.differential or differential
    if analysed == 0:
        findings.append(_no_pipeline_finding(
            ", ".join(str(p) for p in list(paths or [])[:3])
            or "provided",
            release_artifact=_looks_like_release_artifact(paths)))
    return _finalize(findings, sources, errors, files=analysed,
                     discovery=discovery,
                     differential=differential)


class CicdPipelineScanner:
    """Scanner wrapper (same shape as the physical lane)."""

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "cicd_pipeline"

    @property
    def description(self) -> str:
        return ("CI/CD pipeline analysis of provided GitHub Actions/"
                "GitLab/Jenkins/Azure definitions and protection/"
                "CODEOWNERS/OIDC exports (offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "cicd_pipeline_paths", [])
                     or [])
        if not paths:
            result = ScanResult(scanner_name="cicd_pipeline",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_cicd_pipeline_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
