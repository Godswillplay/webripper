"""SaaS posture lane over operator-provided admin exports.

Analyses provided Microsoft 365, Google Workspace, Salesforce,
GitHub-organization and Slack admin exports (dicts, JSON, or
YAML/CSV/text exports).  Everything is offline analysis of provided
data: no tenant is contacted, no admin API is called, no setting is
changed.

Scope split: ``identity_sso`` owns authentication (IdP, SAML/OIDC,
MFA/CA policy); this lane owns app data/sharing posture -- sharing
defaults, guest access, marketplace apps and OAuth grants, audit/DLP/
retention posture, admin-role sprawl, inactive accounts, GitHub-org
settings (including its 2FA-enforcement switch, per plan), Salesforce
connected apps / guest permissions / sharing rules, and Slack-admin
settings.  Mail-forwarding rules are *flagged only* here; mail-flow
analysis belongs to the email lane.  Wave 21 adds offline corpus
discovery + snapshot differential over tenant snapshots and
sharing/consent activity aggregates (``app.saas_posture_diff``);
MFA/SSO there are tenant enforcement switches in the export, not
IdP policy analysis.

Tiering: config facts are ``observed`` and never ``VERIFIED`` from
provided exports alone.  Direct facts (anyone-with-link on, a broad
OAuth scope, 2FA enforcement off) cap at ``LIKELY``; absence findings
(no DLP, no audit alerts, no retention/legal-hold policy) are
``POSSIBLE`` -- a partial export can explain an absence -- and only
fire on an explicitly empty policy list or a comprehensive tenant
export that covers several posture areas without mentioning them.
Secrets are redacted and email addresses masked in evidence (domain
kept, local part masked).  Ingest is bounded in files, bytes, lines,
flatten nodes and findings, and malformed input degrades to recorded
errors instead of crashing.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _forensics_redact
from .models import Finding, ScanResult, Severity

MAX_LINES = 100_000
MAX_LINE_CHARS = 8192
MAX_FINDINGS = 1000
MAX_PER_CHECK = 100
MAX_FILE_BYTES = 2_000_000
MAX_FILES = 200
MAX_WALK_DIRS = 5000
MAX_FLATTEN_NODES = 50_000
EVIDENCE_CHARS = 400

CATEGORY = "saas_posture"
TIER = "observed"

# check name -> (severity, title, description, remediation)
_CATALOG: Dict[str, Tuple[Severity, str, str, str]] = {}


def _check(name: str, sev: Severity, title: str, desc: str,
           remediation: str) -> None:
    _CATALOG[name] = (sev, title, desc, remediation)


_check("sharing_anyone_with_link", Severity.HIGH,
       "Anyone-with-the-link sharing enabled/default",
       "Link sharing lets anyone holding the URL read (or edit) content "
       "with no sign-in; links leak via forwarding, logs and referrers.",
       "Default links to people-in-organization or specific people; "
       "disable anyone-with-link or scope it to approved sites with "
       "expiry and view-only access.")
_check("external_sharing_unrestricted", Severity.HIGH,
       "External sharing unrestricted (any domain)",
       "Content can be shared to any external domain, so a single "
       "mistake or compromised account can exfiltrate to an "
       "attacker-controlled tenant.",
       "Restrict external sharing to an allowlist of partner domains "
       "and require guest sign-in.")
_check("sharing_consumer_domain_allowed", Severity.MEDIUM,
       "Consumer email domain in sharing allowlist",
       "A consumer domain (gmail.com etc.) in the sharing allowlist "
       "effectively allows sharing to anyone, since anyone can register "
       "an address there.",
       "Remove consumer domains from the allowlist; allow specific "
       "partner domains only.")
_check("anonymous_access_enabled", Severity.HIGH,
       "Anonymous access enabled",
       "Anonymous (unauthenticated) access is enabled in the provided "
       "export, exposing content/sites without any identity check.",
       "Disable anonymous access; require authenticated, authorized "
       "users or guests.")
_check("guest_access_unrestricted", Severity.HIGH,
       "Guest access unrestricted",
       "Guests can reach content/channels without domain or approval "
       "restrictions according to the provided export.",
       "Restrict guests to allowlisted domains, approved channels/"
       "sites, and time-bound access with periodic review.")
_check("guest_invite_anyone", Severity.MEDIUM,
       "Any user can invite guests",
       "Every member can bring external guests into the tenant/"
       "workspace, bypassing admin review of external access.",
       "Limit guest invitations to admins or approved inviters, with "
       "domain allowlists.")
_check("public_invite_link", Severity.HIGH,
       "Public workspace/tenant invite link",
       "Anyone with the invite link can join; links leak and former "
       "members retain them.",
       "Disable public invite links; invite named users or restrict "
       "joining to verified domains with admin approval.")
_check("marketplace_app_install_unrestricted", Severity.HIGH,
       "Users can install marketplace/third-party apps unrestricted",
       "Unrestricted app installation lets users grant third-party "
       "apps access to tenant data without admin review (consent "
       "phishing / shadow SaaS).",
       "Require admin approval for marketplace/third-party apps and "
       "allowlist reviewed apps and scopes.")
_check("oauth_grant_broad_scope", Severity.HIGH,
       "OAuth grant with broad scope",
       "A granted OAuth scope gives broad read/write access to mail, "
       "files, directory or repos; a compromised or malicious app "
       "inherits that reach. Inventory entry from the provided export.",
       "Revoke or narrow broad grants to least-privilege scopes; "
       "prefer app-only access scoped to specific resources/sites.")
_check("oauth_app_unverified", Severity.MEDIUM,
       "OAuth app from unverified publisher",
       "A granted app's publisher is unverified, so the operator has "
       "no assurance who controls the app holding tenant data access.",
       "Review unverified-publisher grants; revoke unless the app and "
       "its scopes are explicitly approved.")
_check("oauth_grant_stale", Severity.MEDIUM,
       "Stale/unused OAuth grant",
       "An OAuth grant has not been used for a long period but still "
       "holds access; stale grants are forgotten attack surface.",
       "Revoke grants unused for 90+ days and re-review app access "
       "periodically.")
_check("domain_wide_delegation_broad", Severity.CRITICAL,
       "Domain-wide delegation with broad scopes",
       "A service account/client with domain-wide delegation and broad "
       "Drive/Gmail/Admin scopes can impersonate any user; compromise "
       "is tenant-wide.",
       "Remove broad domain-wide delegation; scope clients to the "
       "narrowest API scopes and specific service accounts.")
_check("audit_log_disabled", Severity.HIGH,
       "Audit logging disabled",
       "Audit logging is off in the provided export, so admin actions, "
       "sharing changes and data access leave no tenant-side record.",
       "Enable unified audit logging for all workloads and protect "
       "the logs from tenant-admin tampering (export/SIEM).")
_check("audit_log_retention_short", Severity.MEDIUM,
       "Audit log retention short (<180 days)",
       "Short audit retention means incidents discovered late cannot "
       "be investigated; many investigations need a year or more.",
       "Retain audit logs at least 365 days (export to SIEM/storage "
       "if the plan caps native retention).")
_check("audit_alerts_absent", Severity.MEDIUM,
       "No audit alerts configured (absence)",
       "No audit alert policies appear in the provided export; "
       "high-risk admin/sharing events may go unnoticed. A partial "
       "export may explain the absence.",
       "Configure alerts for admin-role grants, mass download/sharing, "
       "forwarding-rule creation and app consent.")
_check("dlp_absent", Severity.MEDIUM,
       "No DLP policies (absence)",
       "No data-loss-prevention policies appear in the provided "
       "export, so sensitive-data sharing is unmonitored. A partial "
       "export may explain the absence.",
       "Deploy DLP policies for regulated/sensitive data with "
       "enforcement (block/warn) on external sharing.")
_check("dlp_not_enforced", Severity.MEDIUM,
       "DLP present but not enforced",
       "DLP is disabled or in monitor/audit/test mode, so violations "
       "are at best recorded, not prevented.",
       "Move DLP policies to enforcement (block or warn with "
       "justification) after tuning false positives.")
_check("retention_policy_absent", Severity.MEDIUM,
       "No retention policies (absence)",
       "No retention policies appear in the provided export; data may "
       "be deleted too early (legal/regulatory risk) or kept forever "
       "(breach exposure). A partial export may explain the absence.",
       "Define retention policies per data class/workload aligned "
       "with legal and regulatory requirements.")
_check("legal_hold_absent", Severity.LOW,
       "No legal hold in place (absence)",
       "No legal holds appear in the provided export. That is only a "
       "problem if litigation/regulatory duties apply, and a partial "
       "export may explain the absence.",
       "Confirm with legal whether holds are required; if so, place "
       "and verify holds on the relevant custodians/data.")
_check("admin_role_sprawl", Severity.HIGH,
       "Admin role sprawl (too many global/super admins)",
       "Many standing global/super-admin accounts multiply the blast "
       "radius of any single compromise and weaken accountability.",
       "Reduce standing global admins to a small break-glass set; "
       "use scoped roles and just-in-time elevation for the rest.")
_check("privileged_role_permanent", Severity.MEDIUM,
       "Privileged role permanently assigned (no just-in-time)",
       "Privileged roles are permanently active instead of eligible/"
       "just-in-time, so a compromised account is immediately "
       "fully privileged.",
       "Make privileged assignments eligible with approval, MFA and "
       "time bounds (PIM/JIT); keep only break-glass accounts active.")
_check("inactive_accounts_enabled", Severity.MEDIUM,
       "Enabled accounts inactive for 90+ days",
       "Enabled but long-inactive accounts are unmonitored credential "
       "targets and often belong to departed staff/contractors.",
       "Disable or delete accounts inactive 90+ days; automate "
       "joiner/mover/leaver deprovisioning.")
_check("forwarding_rule_external", Severity.HIGH,
       "Mailbox forwarding rule to external address (flag only)",
       "A forwarding rule sends mail outside the organization. "
       "Flagged here for review; mail-flow analysis is owned by the "
       "email lane. Classic persistence/exfiltration pattern after "
       "account compromise.",
       "Verify the rule with the mailbox owner; remove unauthorized "
       "external forwarding and alert on rule creation.")
_check("auto_forward_external_allowed", Severity.MEDIUM,
       "Automatic forwarding to external recipients allowed",
       "Tenant settings allow auto-forwarding mail externally, "
       "enabling silent exfiltration via inbox rules.",
       "Block automatic external forwarding tenant-wide; allow "
       "exceptions only by policy for named mailboxes.")
_check("github_2fa_not_enforced", Severity.HIGH,
       "GitHub organization does not enforce 2FA",
       "Organization members are not required to use two-factor "
       "authentication, so a phished/reused password is enough to "
       "reach private repos.",
       "Require 2FA for all organization members and outside "
       "collaborators; prefer passkeys/security keys.")
_check("github_outside_collaborators", Severity.MEDIUM,
       "GitHub outside collaborators with write access / at scale",
       "Outside collaborators hold write (or higher) access, or exist "
       "at a scale that is hard to review; access often outlives the "
       "engagement.",
       "Review outside collaborators, downgrade to read where "
       "possible, time-bound access, and remove stale collaborators.")
_check("github_deploy_key_write", Severity.MEDIUM,
       "GitHub deploy key with write access",
       "A writable deploy key can push code if the host holding it is "
       "compromised; deploy keys are long-lived and rarely rotated.",
       "Make deploy keys read-only; prefer short-lived tokens/"
       "OIDC for CI pushes and rotate keys.")
_check("github_actions_permissions_write", Severity.HIGH,
       "GitHub Actions default token permissions are write",
       "Workflows get a write-capable GITHUB_TOKEN by default (and/or "
       "Actions can approve PR reviews), so a compromised step can "
       "push code or approve its own changes.",
       "Set default workflow permissions to read, grant write per-job, "
       "and disable Actions approving pull-request reviews.")
_check("github_actions_allow_all", Severity.MEDIUM,
       "GitHub Actions allowed from anywhere (all actions)",
       "Any marketplace/third-party action may run in workflows, "
       "widening supply-chain exposure to unreviewed code.",
       "Allow only selected/local and verified-creator actions; pin "
       "actions to full commit SHAs.")
_check("salesforce_connected_app_broad", Severity.HIGH,
       "Salesforce connected app broadly authorized",
       "A connected app can be self-authorized by all users, holds "
       "full-scope access, and/or relaxes IP restrictions, giving it "
       "broad API access to org data.",
       "Set connected apps to admin-approved users only, narrow OAuth "
       "scopes, and enforce IP restrictions.")
_check("salesforce_guest_permissions_broad", Severity.HIGH,
       "Salesforce guest user permissions broad",
       "The unauthenticated guest user profile has broad object/data "
       "permissions (or public access), exposing org data to anyone.",
       "Strip guest profile permissions to the minimum public objects/"
       "fields; disable public access where not required.")
_check("salesforce_sharing_public", Severity.HIGH,
       "Salesforce sharing/org-wide defaults public",
       "Org-wide defaults or sharing rules expose records publicly "
       "(or read/write to all), bypassing record-level access intent.",
       "Set org-wide defaults to private and share via roles/groups/"
       "criteria rules with least privilege.")
_check("slack_connect_unrestricted", Severity.MEDIUM,
       "Slack Connect / external channels unrestricted",
       "Members can create external (Slack Connect) channels without "
       "approval, opening an unmonitored data-sharing path.",
       "Require admin approval for external channels and allowlist "
       "partner organizations/domains.")
_check("data_export_unrestricted", Severity.MEDIUM,
       "Data export/download unrestricted for all users",
       "All users/members can export or bulk-download workspace/"
       "tenant data, easing insider or compromised-account "
       "exfiltration.",
       "Restrict bulk export (Takeout/workspace export) to admins "
       "with approval and audit alerting.")
_check("app_token_no_expiry", Severity.MEDIUM,
       "App token with no expiry",
       "An app/bot token never expires; a leaked token stays valid "
       "until manually revoked and is rarely rotated.",
       "Set token expiry/rotation for apps and bots; prefer "
       "short-lived OAuth tokens.")

CHECK_IDS = tuple(f"saas_posture.{name}" for name in _CATALOG)

_CONSUMER_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
    "aol.com", "icloud.com", "proton.me", "protonmail.com", "gmx.com",
    "mail.com", "yandex.com", "qq.com", "163.com",
}

_SINGLETON_CHECKS = {
    "saas_posture.audit_alerts_absent", "saas_posture.dlp_absent",
    "saas_posture.retention_policy_absent",
    "saas_posture.legal_hold_absent",
    "saas_posture.admin_role_sprawl",
    "saas_posture.inactive_accounts_enabled",
    "saas_posture.auto_forward_external_allowed",
    "saas_posture.github_2fa_not_enforced",
    "saas_posture.github_actions_permissions_write",
    "saas_posture.github_actions_allow_all",
    "saas_posture.github_outside_collaborators",
    "saas_posture.audit_log_disabled",
    "saas_posture.audit_log_retention_short",
}


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Redact secret values, mask emails (domain kept), bound length."""
    return _forensics_redact(str(value or "")[:65536], max_chars)


# --------------------------------------------------------------------------
# Input normalisation
# --------------------------------------------------------------------------

@dataclass
class _Rec:
    source: str
    line_no: int
    raw: str
    path: str = ""      # dotted context path, lower-case
    value: str = ""     # lower-case, stripped of quotes/brackets

    @property
    def key(self) -> str:
        last = self.path.rsplit(".", 1)[-1] if self.path else ""
        return re.sub(r"\[\d+\]$", "", last)

    @property
    def prefix(self) -> str:
        return self.path.rsplit(".", 1)[0] if "." in self.path else ""

    @property
    def full(self) -> str:
        return f"{self.path} {self.value}"


def _flatten(data: Any, prefix: str, out: List[str],
             budget: List[int], seen: Set[int], depth: int = 0) -> None:
    if budget[0] <= 0 or depth > 64 or len(out) > MAX_LINES:
        return
    budget[0] -= 1
    if isinstance(data, (dict, list, tuple)):
        if id(data) in seen:
            if prefix:
                out.append(f"{prefix} = [circular]")
            return
        seen = seen | {id(data)}
    if isinstance(data, dict):
        if not data and prefix:
            out.append(f"{prefix} = {{}}")
        for key, val in list(data.items())[:2000]:
            name = f"{prefix}.{key}" if prefix else str(key)
            _flatten(val, name[:512], out, budget, seen, depth + 1)
    elif isinstance(data, (list, tuple)):
        if not data and prefix:
            out.append(f"{prefix} = []")
        for idx, val in enumerate(list(data)[:2000]):
            _flatten(val, f"{prefix}[{idx}]"[:512], out, budget, seen,
                     depth + 1)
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


_FLAT_RE = re.compile(r"^([\w.\[\]-]+) = (.*)$")
_YAML_KV_RE = re.compile(
    r"^(\s*)(?:-\s+)?([A-Za-z0-9_.\- ]{1,80}?)\s*:\s*(.*)$")
_EQ_RE = re.compile(r"^([\w.\[\]-]+)\s*=\s*(.*)$")


def _clean_value(value: str) -> str:
    return value.strip().strip("\"'").strip().lower()


def _records_from_flat(raw_lines: List[str], source: str) -> List[_Rec]:
    recs: List[_Rec] = []
    for idx, line in enumerate(raw_lines[:MAX_LINES], start=1):
        text = str(line)[:MAX_LINE_CHARS].rstrip()
        if not text.strip():
            continue
        m = _FLAT_RE.match(text.strip())
        if m:
            recs.append(_Rec(source, idx, text, m.group(1).lower(),
                             _clean_value(m.group(2))))
        else:
            recs.append(_Rec(source, idx, text, "", _clean_value(text)))
    return recs


def _records_from_text(raw_text: str, source: str) -> List[_Rec]:
    """YAML-ish / key=value / CSV / prose lines with indent context."""
    recs: List[_Rec] = []
    stack: List[Tuple[int, str]] = []  # (indent, key)
    for idx, line in enumerate(
            raw_text[:MAX_FILE_BYTES].splitlines()[:MAX_LINES], start=1):
        text = line[:MAX_LINE_CHARS].rstrip()
        if not text.strip() or text.lstrip().startswith("#"):
            continue
        m = _YAML_KV_RE.match(text)
        if m and not text.lstrip().startswith(("http://", "https://")):
            indent = len(m.group(1)) + (2 if text.strip().startswith("- ")
                                        else 0)
            key = re.sub(r"\s+", "_", m.group(2).strip().lower())
            value = m.group(3).strip()
            while stack and stack[-1][0] >= indent:
                stack.pop()
            path = ".".join([k for _, k in stack] + [key])
            recs.append(_Rec(source, idx, text, path, _clean_value(value)))
            if not value:
                stack.append((indent, key))
            continue
        stripped = text.strip()
        m = _EQ_RE.match(stripped)
        if m:
            recs.append(_Rec(source, idx, text, m.group(1).lower(),
                             _clean_value(m.group(2))))
            continue
        if stripped.startswith("- ") and stack:
            path = ".".join(k for _, k in stack)
            recs.append(_Rec(source, idx, text, path,
                             _clean_value(stripped[2:])))
            continue
        recs.append(_Rec(source, idx, text, "", _clean_value(stripped)))
    return recs


def _to_records(data: Any, source: str
                ) -> Tuple[List[_Rec], List[str]]:
    errors: List[str] = []
    if isinstance(data, str):
        text = data[:MAX_FILE_BYTES]
        stripped = text.strip()
        if stripped[:1] in ("{", "["):
            try:
                doc = json.loads(stripped)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, (dict, list)):
                raw: List[str] = []
                _flatten(doc, "", raw, [MAX_FLATTEN_NODES], set())
                return _records_from_flat(raw, source), errors
        return _records_from_text(text, source), errors
    if isinstance(data, (dict, list, tuple)):
        raw = []
        _flatten(data, "", raw, [MAX_FLATTEN_NODES], set())
        return _records_from_flat(raw, source), errors
    errors.append(f"unsupported saas_posture input: {type(data).__name__}")
    return [], errors


# --------------------------------------------------------------------------
# Value helpers
# --------------------------------------------------------------------------

_TRUE = {"true", "yes", "enabled", "on", "allowed", "allow", "1",
         "unrestricted", "anyone", "public", "open"}
_FALSE = {"false", "no", "disabled", "off", "none", "blocked", "deny",
          "denied", "0", "restricted", "private", "not_required",
          "not required"}


def _truthy(value: str) -> bool:
    return value in _TRUE


def _falsy(value: str) -> bool:
    return value in _FALSE


def _num(value: str) -> Optional[float]:
    m = re.search(r"-?\d+(?:\.\d+)?", value or "")
    return float(m.group(0)) if m else None


_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})\b")

_BROAD_SCOPE_RES = (
    re.compile(r"readwrite\.all|directory\.readwrite|mail\.readwrite|"
               r"files\.readwrite|sites\.readwrite|group\.readwrite|"
               r"user\.readwrite|calendars\.readwrite\.all"),
    re.compile(r"\b(?:files|sites|mail|users|groups|directory)\.read\.all\b|"
               r"\bmail\.read\b|auth/drive\.readonly|auth/gmail\.readonly|"
               r"^admin\.[\w.:-]+$"),
    re.compile(r"full_access|fullaccess|^full$|^\*$"),
    re.compile(r"auth/drive$|auth/gmail$|gmail\.modify|"
               r"auth/admin\.directory|admin\.directory\.|"
               r"auth/calendar$|auth/contacts$"),
    re.compile(r"^repo$|^admin:org$|^write:org$|^delete_repo$|"
               r"^workflow$|^admin:repo_hook$|^admin$|^administrator$"),
)


def _broad_scope(value: str) -> bool:
    scope = value.strip().strip(",;")
    return any(r.search(scope) for r in _BROAD_SCOPE_RES)


def _detect_platforms(recs: List[_Rec], source: str) -> List[str]:
    doc = " ".join(r.full for r in recs) + " " + source.lower()
    platforms = []
    if re.search(r"microsoft ?365|microsoft365|m365|sharepoint|onedrive|"
                 r"exchange online|\bteams\b", doc):
        platforms.append("microsoft365")
    if re.search(r"google[_ ]workspace|google drive|drive_sharing|"
                 r"\bgmail\b|domain_wide_delegation", doc):
        platforms.append("google_workspace")
    if re.search(r"salesforce|org_wide_defaults|guest_user_profile", doc):
        platforms.append("salesforce")
    if re.search(r"github", doc):
        platforms.append("github_org")
    if re.search(r"slack", doc):
        platforms.append("slack")
    return platforms


def _finding(name: str, platform: str, evidence: str, source: str,
             line_no: int = 0, confidence: str = "LIKELY",
             detail: str = "") -> Finding:
    sev, title, desc, remediation = _CATALOG[name]
    check_id = f"saas_posture.{name}"
    if detail:
        desc = f"{desc} {detail}"
    metadata: Dict[str, Any] = {
        "tier": TIER, "mode_lane": CATEGORY, "check_id": check_id,
        "kind": check_id, "platform": platform, "source": source,
        "line": line_no,
    }
    return Finding(severity=sev, category=CATEGORY, title=title,
                   description=desc, evidence=redact_text(evidence),
                   file_path=source, line_number=line_no,
                   confidence=confidence, metadata=metadata, tier=TIER,
                   remediation=remediation)


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen: Set[Tuple[Any, ...]] = set()
    per_check: Counter = Counter()
    out: List[Finding] = []
    for f in findings:
        check_id = str(f.metadata.get("check_id"))
        if check_id in _SINGLETON_CHECKS:
            key = (check_id, f.file_path)
        else:
            key = (check_id, f.file_path, f.evidence,
                   f.metadata.get("subject", ""))
        if key in seen or per_check[check_id] >= MAX_PER_CHECK:
            continue
        seen.add(key)
        per_check[check_id] += 1
        out.append(f)
    return out[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Detectors (one document)
# --------------------------------------------------------------------------

def _analyze_document(recs: List[_Rec], source: str) -> List[Finding]:
    findings: List[Finding] = []
    if not recs:
        return findings
    platforms = _detect_platforms(recs, source)
    default_platform = platforms[0] if len(platforms) == 1 else (
        "multiple" if platforms else "generic")

    def add(name: str, rec: Optional[_Rec] = None, *,
            evidence: str = "", confidence: str = "LIKELY",
            detail: str = "", platform: str = "") -> None:
        if not platform:
            if name.startswith("github_"):
                platform = "github_org"
            elif name.startswith("salesforce_"):
                platform = "salesforce"
            elif name.startswith("slack_"):
                platform = "slack"
            else:
                platform = default_platform
        findings.append(_finding(
            name, platform,
            evidence or (rec.raw if rec else ""),
            source, rec.line_no if rec else 0, confidence, detail))

    # Internal domains (for forwarding comparison) + reference date.
    internal_domains: Set[str] = set()
    ref_date: Optional[date] = None
    for r in recs:
        if r.key in ("primary_domain", "tenant_domain",
                     "organization_domain", "org_domain",
                     "verified_domain") and "." in r.value:
            internal_domains.add(r.value.strip())
        if r.key in ("exported_at", "generated_at", "as_of",
                     "export_date"):
            m = re.search(r"(\d{4})-(\d{2})-(\d{2})", r.value)
            if m:
                try:
                    ref_date = date(int(m.group(1)), int(m.group(2)),
                                    int(m.group(3)))
                except ValueError:
                    pass
    if ref_date is None:
        ref_date = datetime.now(timezone.utc).date()

    # Enabled/disabled by object prefix (users[3].enabled etc.).
    enabled_by_prefix: Dict[str, bool] = {}
    for r in recs:
        if r.key in ("enabled", "is_enabled", "active", "account_enabled",
                     "suspended"):
            val = _truthy(r.value)
            if r.key == "suspended":
                val = not val
            if _truthy(r.value) or _falsy(r.value):
                enabled_by_prefix[r.prefix] = val
        if r.key in ("status", "account_status", "user_status"):
            if r.value in ("disabled", "suspended", "deactivated",
                           "inactive", "archived"):
                enabled_by_prefix[r.prefix] = False
            elif r.value in ("enabled", "active"):
                enabled_by_prefix[r.prefix] = True

    def is_enabled(rec: _Rec) -> bool:
        return enabled_by_prefix.get(rec.prefix, True)

    admin_role_lines = 0
    inactive: List[_Rec] = []
    outside_write: List[_Rec] = []
    outside_prefixes: Set[str] = set()
    presence = {"audit_alerts": False, "dlp": False,
                "retention": False, "legal_hold": False}
    explicit_absent: Set[str] = set()

    for r in recs:
        p, k, v = r.path, r.key, r.value
        raw_low = r.raw.lower()

        # --- presence tracking for absence checks ---------------------
        empty = v in ("[]", "{}", "none", "empty", "")
        if re.search(r"audit_alert|alert_polic", p) and not empty:
            presence["audit_alerts"] = True
        if "dlp" in p and not empty:
            presence["dlp"] = True
        if re.search(r"retention_polic", p) and not empty:
            presence["retention"] = True
        if "legal_hold" in p and not empty and not _falsy(v):
            presence["legal_hold"] = True
        if empty and v in ("[]", "{}", "none", "empty"):
            if k in ("dlp_policies", "dlp_policy", "dlp"):
                explicit_absent.add("dlp_absent")
            if k in ("audit_alerts", "alert_policies", "audit_alert"):
                explicit_absent.add("audit_alerts_absent")
            if k in ("retention_policies", "retention_policy"):
                explicit_absent.add("retention_policy_absent")
            if k in ("legal_holds", "legal_hold"):
                explicit_absent.add("legal_hold_absent")

        # --- sharing defaults ------------------------------------------
        if (k in ("anyone_with_link_enabled", "anyone_with_the_link",
                  "anyone_link_enabled", "allow_anyone_with_link")
                and _truthy(v)) or (
                k in ("default_link_type", "sharing_link_type",
                      "link_type", "default_sharing_link",
                      "link_sharing", "default_link_scope")
                and re.search(r"anyone(?![\w ]*(?:organization|domain|"
                              r"company))|anonymous|public", v)) or (
                "anyone with the link" in raw_low and not re.search(
                    r"disabled|not allowed|restricted|blocked|off\b",
                    raw_low) and not p):
            add("sharing_anyone_with_link", r)
        if (re.search(r"external_(?:file_)?sharing|sharing_external|"
                      r"external_sharing_policy", k)
                and re.search(r"any_?domain|anyone(?![\w ]*(?:organization|"
                              r"domain|company))|unrestricted|"
                              r"all_?domains|public|everyone", v)) or (
                k in ("allowed_domains", "external_sharing_domains",
                      "sharing_domains", "allowlisted_domains")
                and v.strip("[]\"' ") in ("*", "all", "any")):
            add("external_sharing_unrestricted", r)
        if k in ("allowed_domains", "external_sharing_domains",
                 "sharing_domains", "allowlisted_domains",
                 "allowed_external_domains") \
                and any(d in v for d in _CONSUMER_DOMAINS):
            add("sharing_consumer_domain_allowed", r)
        if re.search(r"anonymous_(?:access|sharing|link)", k) \
                and _truthy(v):
            add("anonymous_access_enabled", r)
        if re.search(r"allow_anonymous", k) and _truthy(v) and \
                re.search(r"sharepoint|salesforce|site|sharing", p):
            add("anonymous_access_enabled", r)

        # --- guests / invites -------------------------------------------
        if (re.search(r"guest_access|external_guest_access", k)
                and re.search(r"unrestricted|any_?domain|"
                              r"anyone(?![\w ]*(?:organization|domain))|"
                              r"all_?channels|public", v)) or (
                k in ("guests_can_access_all_channels",
                      "guests_can_see_all", "guest_access_all")
                and _truthy(v)):
            add("guest_access_unrestricted", r)
        if (re.search(r"anyone_can_invite_guests|"
                      r"all_(?:users|members)_can_invite", k)
                and _truthy(v)) or (
                k in ("guest_invite_policy", "guest_invitation_policy",
                      "who_can_invite_guests")
                and re.search(r"any_?user|anyone|everyone|all_members",
                              v)):
            add("guest_invite_anyone", r)
        if (re.search(r"invite_link|public_invite", k)
                and v in ("public", "enabled", "true", "anyone", "open",
                          "public_link", "anyone_with_link")) or (
                k in ("anyone_can_join", "anyone_can_join_via_link",
                      "public_join_enabled") and _truthy(v)):
            add("public_invite_link", r)

        # --- marketplace apps / OAuth grants ------------------------------
        if (re.search(r"users_can_install|can_install_(?:marketplace_)?"
                      r"apps|allow_user_app_install", k)
                and _truthy(v)) or (
                k in ("third_party_app_access", "marketplace_access",
                      "app_install_policy", "third_party_apps",
                      "marketplace_app_policy")
                and re.search(r"unrestricted|anyone(?![\w ]*organization)|"
                              r"all_users|allow_all(?![\w]*approved)", v)) or (
                k == "app_approval_required" and _falsy(v)):
            add("marketplace_app_install_unrestricted", r)

        in_dwd = bool(re.search(r"domain_wide_delegation|"
                                r"\bdwd\b", p))
        in_sf_connected = "connected_app" in p and (
            "salesforce" in platforms or "salesforce" in p)
        if re.search(r"scope", k) or k in ("scopes", "oauth_scopes",
                                           "permissions_granted"):
            if in_dwd:
                if _broad_scope(v) or re.search(
                        r"auth/(?:drive|gmail|admin|calendar|contacts)"
                        r"(?![\w.-]*readonly)", v):
                    add("domain_wide_delegation_broad", r)
            elif not in_sf_connected and _broad_scope(v):
                add("oauth_grant_broad_scope", r)
        if in_dwd and k in ("domain_wide_delegation_enabled",
                            "dwd_enabled") and _truthy(v):
            pass  # delegation alone is not a finding; scopes decide
        if (re.search(r"verified_publisher|publisher_verified|"
                      r"app_verified|is_verified", k)
                and _falsy(v)
                and re.search(r"app|oauth|grant|marketplace", p)) or (
                k in ("unverified_app", "unverified_publisher")
                and _truthy(v)):
            add("oauth_app_unverified", r)
        if re.search(r"last_used_days_ago|unused_days|"
                     r"days_since_last_use|last_used_days", k):
            days = _num(v)
            if days is not None and days > 180 and re.search(
                    r"app|oauth|grant", p):
                add("oauth_grant_stale", r)
        if k in ("never_used", "grant_never_used") and _truthy(v) \
                and re.search(r"app|oauth|grant", p):
            add("oauth_grant_stale", r)

        # --- audit / DLP / retention --------------------------------------
        if "audit" in p and (
                (k in ("enabled", "audit_log_enabled",
                       "unified_audit_log_enabled", "audit_logging",
                       "audit_logs_enabled") and _falsy(v)) or
                (k in ("audit_log", "audit_logging", "unified_audit_log")
                 and re.search(r"disabled|off|false", v))):
            add("audit_log_disabled", r)
        if "audit" in p and "retention" in k:
            days = _num(v)
            if days is not None and 0 <= days < 180:
                add("audit_log_retention_short", r)
        if k in ("audit_alerts_enabled", "alerts_enabled") \
                and _falsy(v) and "audit" in p:
            explicit_absent.add("audit_alerts_absent")
        if "dlp" in p and (
                (k in ("mode", "enforcement", "dlp_mode", "policy_mode")
                 and re.search(r"monitor|audit_only|test|disabled|"
                               r"off|simulate", v)) or
                (k in ("enabled", "dlp_enabled") and _falsy(v))):
            add("dlp_not_enforced", r)
            presence["dlp"] = True
        if k in ("legal_hold_enabled", "legal_holds_enabled") \
                and _falsy(v):
            explicit_absent.add("legal_hold_absent")
        if k in ("retention_enabled", "retention_policies_enabled") \
                and _falsy(v):
            explicit_absent.add("retention_policy_absent")

        # --- admin sprawl / privileged roles -------------------------------
        if re.search(r"(?:global_admin|super_admin|workspace_admin|"
                     r"org_admin|organization_admin|"
                     r"system_administrator|admin)_count$", k):
            count = _num(v)
            if count is not None and count > 5:
                add("admin_role_sprawl", r,
                    detail=f"Export reports {int(count)} admins.")
        if k in ("role", "roles", "admin_role") and v in (
                "global_admin", "global administrator", "super_admin",
                "super admin", "system_administrator",
                "system administrator", "workspace_owner",
                "org_owner", "organization_admin", "administrator"):
            admin_role_lines += 1
        if (k in ("assignment_type", "role_assignment_type")
                and v == "permanent"
                and re.search(r"privileged|admin|role", p)) or (
                k in ("permanent_admin_assignment",
                      "permanent_privileged_access") and _truthy(v)) or (
                k in ("just_in_time_access", "jit_access",
                      "pim_enabled", "eligible_assignment")
                and _falsy(v)
                and re.search(r"privileged|admin|role", p)):
            add("privileged_role_permanent", r)

        # --- inactive accounts ---------------------------------------------
        if re.search(r"last_login_days_ago|last_activity_days_ago|"
                     r"inactive_days|days_since_last_login|"
                     r"last_sign_in_days_ago", k):
            days = _num(v)
            if days is not None and days > 90 and is_enabled(r):
                inactive.append(r)
        if k in ("last_login", "last_activity", "last_sign_in",
                 "last_login_at", "last_active_at"):
            m = re.search(r"(\d{4})-(\d{2})-(\d{2})", v)
            if m and is_enabled(r):
                try:
                    when = date(int(m.group(1)), int(m.group(2)),
                                int(m.group(3)))
                except ValueError:
                    when = None
                if when and (ref_date - when).days > 180:
                    inactive.append(r)

        # --- forwarding (flag only) -----------------------------------------
        if re.search(r"forward", p) and k in (
                "forward_to", "forwarding_address", "destination",
                "recipient", "forwarding_recipient", "target_address",
                "external_forwarding_address"):
            m = _EMAIL_RE.search(r.raw)
            if m:
                domain = m.group(2).lower()
                external = (
                    domain in _CONSUMER_DOMAINS
                    or "external" in k
                    or (bool(internal_domains)
                        and domain not in internal_domains))
                if external:
                    add("forwarding_rule_external", r)
        if k in ("forwards_to_external", "forward_to_external",
                 "external_forwarding_rule") and _truthy(v):
            add("forwarding_rule_external", r)
        if re.search(r"auto_?forward", k) and (
                re.search(r"allowed|enabled|true", v)
                and not _falsy(v)) and (
                "external" in (p + k) or "exchange" in p
                or "mail" in p):
            add("auto_forward_external_allowed", r)

        # --- GitHub org -------------------------------------------------------
        if re.search(r"two_factor|2fa", k) and (
                _falsy(v) or v in ("not_required", "optional")):
            add("github_2fa_not_enforced", r)
        if "outside_collaborator" in p:
            if r.prefix and "[" in r.prefix:
                outside_prefixes.add(r.prefix)
            if k in ("permission", "permissions", "access", "role") \
                    and v in ("write", "admin", "maintain", "push"):
                outside_write.append(r)
            if k in ("outside_collaborator_count",
                     "outside_collaborators_count"):
                count = _num(v)
                if count is not None and count > 0:
                    outside_write.append(r)
        if "deploy_key" in p and (
                (k == "read_only" and _falsy(v))
                or (k in ("permission", "access") and v == "write")
                or (k == "writable" and _truthy(v))):
            add("github_deploy_key_write", r)
        if (k in ("default_workflow_permissions",
                  "workflow_permissions", "actions_permissions",
                  "default_token_permissions")
                and re.search(r"write", v)) or (
                re.search(r"can_approve_pull_request|"
                          r"actions_can_approve", k) and _truthy(v)) or (
                "actions" in p and "permission" in p
                and k in ("contents", "pull_requests", "packages",
                          "actions", "id_token") and v == "write"):
            add("github_actions_permissions_write", r)
        if (k in ("allowed_actions", "actions_allowed",
                  "github_actions_policy", "actions_policy")
                and v in ("all", "any", "unrestricted", "all_actions",
                          "any_action")) or (
                k == "allow_all_actions" and _truthy(v)):
            add("github_actions_allow_all", r)

        # --- Salesforce ---------------------------------------------------------
        if in_sf_connected and (
                (k in ("permitted_users", "permitted_user_policy")
                 and re.search(r"all_self_authorized|self_authorized|"
                               r"all_users|everyone", v)) or
                (k in ("ip_relaxation", "ip_restrictions")
                 and re.search(r"relax|bypass|none|disabled", v)) or
                (re.search(r"scope", k)
                 and re.search(r"^full$|full_access", v)) or
                (k == "admin_approved" and _falsy(v))):
            add("salesforce_connected_app_broad", r)
        if re.search(r"guest_user|guest_profile|guest_permissions", p) \
                and (
                (k in ("permissions", "permission", "object_permissions",
                       "system_permissions")
                 and re.search(r"viewalldata|modifyalldata|"
                               r"view_all_data|modify_all_data|"
                               r"manage_users|author_apex|"
                               r"customize_application", v)) or
                (k in ("public_access_enabled", "public_access")
                 and _truthy(v))):
            add("salesforce_guest_permissions_broad", r)
        if re.search(r"org_wide_default|sharing_rule|"
                     r"default_external_access|default_internal_access|"
                     r"sharing_settings|owd", p) and re.search(
                r"public", v):
            add("salesforce_sharing_public", r)

        # --- Slack / export / tokens ----------------------------------------------
        if re.search(r"slack_connect|external_channel", p) and (
                re.search(r"unrestricted|anyone|no_approval", v)
                and k != "approval_required" or
                (k == "approval_required" and _falsy(v))):
            add("slack_connect_unrestricted", r)
        if (re.search(r"data_export|workspace_export|export_policy|"
                      r"takeout|bulk_download", p + k)
                and re.search(r"all_members|anyone|unrestricted|"
                              r"all_users|everyone", v)) or (
                k in ("users_can_export_data", "users_can_export",
                      "members_can_export", "allow_data_export")
                and _truthy(v)):
            add("data_export_unrestricted", r)
        if (k in ("token_expiry", "token_expiration", "expiry",
                  "token_lifetime")
                and v in ("never", "none", "no_expiry", "unlimited",
                          "never_expires")
                and re.search(r"app|token|bot", p + k)) or (
                k in ("tokens_never_expire", "token_never_expires")
                and _truthy(v)):
            add("app_token_no_expiry", r)

    # --- aggregates ---------------------------------------------------------
    if admin_role_lines >= 6:
        add("admin_role_sprawl",
            evidence=f"{admin_role_lines} standing global/super-admin "
                     f"role assignments in export",
            detail=f"{admin_role_lines} admin role assignments seen.")
    if inactive:
        add("inactive_accounts_enabled", inactive[0],
            detail=f"{len(inactive)} enabled account(s) inactive "
                   f"90+ days in the provided export.")
    if outside_write or len(outside_prefixes) >= 10:
        rec = outside_write[0] if outside_write else recs[0]
        add("github_outside_collaborators", rec,
            confidence="LIKELY" if outside_write else "POSSIBLE",
            detail=f"{len(outside_prefixes)} outside collaborator(s) "
                   f"in export." if outside_prefixes else "")

    # --- absence findings -----------------------------------------------------
    areas = set()
    doc_paths = " ".join(r.path for r in recs)
    for area, pattern in (
            ("sharing", r"sharing|link"), ("guests", r"guest"),
            ("users", r"user|admin"), ("apps", r"oauth|app|marketplace"),
            ("audit", r"audit"), ("mail", r"forward|mailbox|exchange"),
            ("github", r"github|actions|deploy_key"),
            ("salesforce", r"salesforce|org_wide|connected_app"),
            ("slack", r"slack"), ("dlp", r"dlp"),
            ("retention", r"retention|legal_hold")):
        if re.search(pattern, doc_paths):
            areas.add(area)
    comprehensive = bool(platforms) and len(areas) >= 5 \
        and len(recs) >= 20

    absence_map = {
        "audit_alerts_absent": presence["audit_alerts"],
        "dlp_absent": presence["dlp"],
        "retention_policy_absent": presence["retention"],
        "legal_hold_absent": presence["legal_hold"],
    }
    for name, present in absence_map.items():
        if present:
            continue
        if name in explicit_absent:
            add(name, evidence=f"{name.replace('_absent', '')}: "
                               f"explicitly empty/absent in export",
                confidence="POSSIBLE")
        elif comprehensive:
            add(name, evidence="comprehensive tenant export with no "
                               f"{name.replace('_absent', '').replace('_', ' ')} "
                               "mention",
                confidence="POSSIBLE")

    return _dedupe(findings)


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class SaasPostureAnalysis:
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

    def to_scan_result(self, scanner_name: str = "saas_posture"
                       ) -> ScanResult:
        return ScanResult(
            scanner_name=scanner_name,
            description="SaaS posture analysis of provided Microsoft "
                        "365/Google Workspace/Salesforce/GitHub-org/"
                        "Slack admin exports (offline; observed tier)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "discovery": self.discovery,
                      "differential": self.differential})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _catalog_ids() -> List[str]:
    from .saas_posture_diff import CHECK_IDS as _diff_ids
    return list(CHECK_IDS) + list(_diff_ids)


def _finalize(findings: List[Finding], sources: List[str],
              errors: List[str], files: int,
              discovery: Optional[Dict[str, Any]] = None,
              differential: Optional[Dict[str, Any]] = None,
              ) -> SaasPostureAnalysis:
    unique = _dedupe(findings)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("check_id")),
                               f.file_path, f.line_number))
    unique = unique[:MAX_FINDINGS]
    summary = {
        "files": files,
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
    return SaasPostureAnalysis(
        findings=unique, summary=summary, errors=errors,
        sources=sources, discovery=discovery or {},
        differential=differential or {})


_CORPUS_KEYS = ("tenant_corpus", "saas_tenants",
                "tenant_snapshots", "workspace_corpus",
                "saas_corpus", "org_corpus")
_EVENT_KEYS = ("activity_events", "saas_activity_events",
               "sharing_events", "consent_events",
               "activity_aggregates", "saas_events")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _EVENT_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def discover_saas_corpus(corpus, *, events=()):
    """Corpus discovery over tenant snapshots + activity aggregates
    (app.saas_posture_diff, corpus-seeded offline, nothing
    contacted or changed)."""
    from .saas_posture_diff import discover_saas_corpus as _discover
    return _discover(corpus, events=events)


def analyze_saas_differential(baseline, current):
    """Snapshot differential between two tenant corpora
    (app.saas_posture_diff)."""
    from .saas_posture_diff import \
        analyze_saas_differential as _diff
    return _diff(baseline, current)


def _split_bundle(data):
    """Split a corpus/differential bundle dict from export data.

    Returns (discovery, differential, extra_findings, rest) where
    ``rest`` is the remaining admin-export data.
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
        found, discovery = discover_saas_corpus(
            corpus if corpus is not None else [],
            events=events if isinstance(events, list) else [events])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_saas_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra, bundle


def analyze_saas_posture(data: Any, source: str = ""
                         ) -> SaasPostureAnalysis:
    """Analyse one provided SaaS admin export.

    Accepted: a dict/list export (M365/Google Workspace/Salesforce/
    GitHub-org/Slack admin settings, users, apps/grants, policies),
    a JSON string of the same, or YAML/CSV/text export content.  A
    dict may also carry ``tenant_corpus``/``saas_tenants`` (tenant
    snapshots) plus ``activity_events`` aggregates for Wave 21
    corpus discovery, and ``baseline_snapshot`` +
    ``current_snapshot`` for the snapshot differential; those keys
    are analysed by app.saas_posture_diff and excluded from the
    export analysis.
    """
    src = source or "provided"
    if isinstance(data, str) and not data.strip():
        return _finalize([], [src], [], files=0)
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
    recs, errors = _to_records(data, src)
    findings = _analyze_document(recs, src) if recs else []
    return _finalize(findings + extra_findings, [src], errors,
                     files=1 if recs else 0,
                     discovery=discovery,
                     differential=differential)


_RECOGNISED_MARKERS = (
    "saas", "m365", "microsoft365", "microsoft-365", "sharepoint",
    "onedrive", "google-workspace", "google_workspace",
    "workspace-admin", "salesforce", "github-org", "github_org",
    "github-organization", "slack", "tenant", "admin-export",
    "admin_export", "posture",
)
_RECOGNISED_EXTS = (".json", ".yaml", ".yml", ".txt", ".csv", ".md")
_PRUNE_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__",
               ".tox", "vendor", "target", "dist", "build"}


def _recognised(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name.endswith(_RECOGNISED_EXTS) and any(
        marker in name for marker in _RECOGNISED_MARKERS)


def analyze_saas_posture_paths(paths: Sequence[str]
                               ) -> SaasPostureAnalysis:
    """Analyse provided files/directories (bounded walk).

    Directories are walked for recognised SaaS admin-export files
    only (names mentioning saas/m365/sharepoint/google-workspace/
    salesforce/github-org/slack/tenant/admin-export/posture with a
    .json/.yaml/.yml/.txt/.csv/.md extension); an explicitly named
    file is always analysed.  Unreadable/missing paths are recorded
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
                    d for d in dirs
                    if d not in _PRUNE_DIRS
                    and not d.startswith(".")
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
        # differential inside analyze_saas_posture.
        result = analyze_saas_posture(text, source=path)
        findings.extend(result.findings)
        errors.extend(result.errors)
        discovery = result.discovery or discovery
        differential = result.differential or differential
    return _finalize(findings, sources, errors, files=analysed,
                     discovery=discovery,
                     differential=differential)


class SaasPostureScanner:
    """Scanner wrapper (same shape as the cicd_pipeline lane)."""

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "saas_posture"

    @property
    def description(self) -> str:
        return ("SaaS posture analysis of provided Microsoft 365/"
                "Google Workspace/Salesforce/GitHub-org/Slack admin "
                "exports (offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "saas_posture_paths", [])
                     or [])
        if not paths:
            result = ScanResult(scanner_name="saas_posture",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_saas_posture_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
