"""Host / endpoint hardening lane over operator-provided exports.

Everything here analyses exports the operator already has -- osquery /
Fleet JSON, GPO / Intune / Jamf policy JSON or text, systemd-analyze,
auditd, sshd_config, sudoers and sysctl text, Windows baseline /
registry / service / scheduled-task listings, EDR policy JSON
(Defender / CrowdStrike / SentinelOne, generic shapes) and macOS
posture output.  Nothing is probed: no host is contacted and no
credential is tried.

Tier discipline: export facts are ``observed``; privilege-escalation
paths inferred from provided facts (writable binary + privileged
service/task/cron target, unquoted service path, passwordless sudo to
ALL, writable sudo PATH) are ``simulated``.  Nothing is ever VERIFIED
from provided data alone.  Absence findings (no EDR in a fleet export,
no auditd in a Linux host export) are raised only when the document is
recognisably that kind of export, at confidence ``POSSIBLE`` -- a
partial export can explain the absence.  Evidence is redacted and
length-bounded; inputs are bounded in files, bytes, lines and findings.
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

MAX_LINES = 200_000
MAX_LINE_CHARS = 8192
MAX_FINDINGS = 1000
MAX_PER_CHECK = 25
MAX_FILE_BYTES = 5_000_000
MAX_FILES = 200
MAX_FLATTEN_NODES = 50_000
EVIDENCE_CHARS = 400

CATEGORY = "host_endpoint"

# check_id -> (severity, kind, cwe, title, remediation)
_CHECKS: Dict[str, Tuple[Severity, str, str, str, str]] = {}


def _check(slug, sev, cwe, title, remediation):
    _CHECKS[f"host_endpoint.{slug}"] = (sev, slug, cwe, title, remediation)


_check("lsass_ppl_disabled", Severity.HIGH, "CWE-693",
       "LSASS Protected Process Light (RunAsPPL) disabled",
       "Enable LSASS PPL (RunAsPPL=1/2) via policy and reboot; validate "
       "no unsigned plug-ins break.")
_check("credential_guard_disabled", Severity.HIGH, "CWE-693",
       "Windows Credential Guard disabled",
       "Enable Credential Guard (LsaCfgFlags=1) with VBS/HVCI where the "
       "hardware supports it.")
_check("wdigest_plaintext_credentials", Severity.HIGH, "CWE-522",
       "WDigest plaintext credential caching enabled",
       "Set UseLogonCredential=0 so WDigest does not cache plaintext "
       "passwords in LSASS memory.")
_check("cached_logons_high", Severity.MEDIUM, "CWE-522",
       "High cached-logon count",
       "Reduce CachedLogonsCount to the baseline (<=4, ideally 1-2 on "
       "fixed workstations).")
_check("sam_restrictions_weak", Severity.MEDIUM, "CWE-862",
       "Remote SAM access not restricted",
       "Set RestrictRemoteSAM to an admin-only SDDL so remote SAM "
       "enumeration is denied to standard users.")
_check("asr_rules_disabled", Severity.HIGH, "CWE-693",
       "Attack Surface Reduction rules disabled",
       "Enable ASR rules in block mode (staged via audit with a dated "
       "rollout plan).")
_check("asr_audit_only", Severity.MEDIUM, "CWE-693",
       "ASR rules in audit-only mode",
       "Move ASR rules from audit to block mode; audit-only logs attacks "
       "without stopping them.")
_check("firewall_disabled", Severity.HIGH, "CWE-693",
       "Host firewall disabled",
       "Enable the host firewall on every profile and manage it by policy.")
_check("firewall_default_allow", Severity.HIGH, "CWE-693",
       "Host firewall default policy allows traffic",
       "Set default inbound (and ideally outbound) policy to block; allow "
       "only explicit rules.")
_check("firewall_inbound_any", Severity.HIGH, "CWE-862",
       "Firewall allows inbound from anywhere",
       "Scope inbound allow rules to specific ports and source networks; "
       "remove any/any rules.")
_check("smbv1_enabled", Severity.HIGH, "CWE-477",
       "SMBv1 enabled",
       "Disable/remove SMBv1 (EnableSMB1Protocol=False) everywhere.")
_check("smb_signing_not_required", Severity.MEDIUM, "CWE-347",
       "SMB signing not required",
       "Require SMB signing (RequireSecuritySignature=True) on clients "
       "and servers.")
_check("rdp_exposed", Severity.MEDIUM, "CWE-862",
       "RDP enabled / exposed",
       "Disable RDP where unused; otherwise restrict source networks, "
       "require NLA and MFA via a gateway.")
_check("rdp_nla_disabled", Severity.HIGH, "CWE-862",
       "RDP Network Level Authentication disabled",
       "Require NLA (UserAuthentication=1) so unauthenticated users "
       "cannot reach the logon session.")
_check("winrm_http_listener", Severity.MEDIUM, "CWE-319",
       "WinRM HTTP listener",
       "Remove the WinRM HTTP listener; use HTTPS (5986) with a proper "
       "certificate.")
_check("winrm_unencrypted_traffic", Severity.HIGH, "CWE-319",
       "WinRM unencrypted traffic allowed",
       "Set AllowUnencryptedTraffic=false for WinRM client and service.")
_check("patch_stale_kev", Severity.HIGH, "CWE-1104",
       "Patch state stale / known-exploited CVE unpatched",
       "Patch missing known-exploited (KEV) items first and bring the "
       "host inside the patch SLA.")
_check("local_admins_excess", Severity.MEDIUM, "CWE-250",
       "Excess local administrators",
       "Reduce local admins to break-glass plus managed support accounts; "
       "use LAPS/JIT elevation.")
_check("local_admin_stale", Severity.MEDIUM, "CWE-250",
       "Stale local administrator account",
       "Remove or disable stale local admin accounts and rotate their "
       "credentials.")
_check("unquoted_service_path", Severity.HIGH, "CWE-428",
       "Unquoted service path with spaces",
       "Quote the service ImagePath (or remove spaces) so Windows cannot "
       "resolve an attacker-planted binary first.")
_check("writable_service_binary_privileged", Severity.CRITICAL, "CWE-732",
       "Writable service binary run by a privileged account",
       "Remove write access for non-admins on the service binary and its "
       "directory; run the service least-privilege.")
_check("writable_scheduled_task_target", Severity.HIGH, "CWE-732",
       "Writable scheduled-task target run privileged",
       "Remove write access for non-admins on the task target and its "
       "directory.")
_check("writable_cron_target", Severity.HIGH, "CWE-732",
       "Writable cron target run privileged",
       "Remove world/group write access on cron scripts and their "
       "directories (root-owned, 0755 or stricter).")
_check("sudo_nopasswd_all", Severity.HIGH, "CWE-250",
       "Passwordless sudo to ALL commands",
       "Replace NOPASSWD: ALL with scoped commands and require "
       "authentication for full sudo.")
_check("sudo_writable_path", Severity.HIGH, "CWE-426",
       "Sudo secure_path contains a writable directory",
       "Remove user-writable directories (e.g. /tmp, home dirs) from "
       "sudo secure_path.")
_check("sshd_root_login", Severity.HIGH, "CWE-250",
       "SSH direct root login allowed",
       "Set PermitRootLogin to no or prohibit-password and use named "
       "accounts with sudo.")
_check("sshd_password_auth", Severity.MEDIUM, "CWE-521",
       "SSH password authentication enabled",
       "Disable PasswordAuthentication; require key-based auth (ideally "
       "with MFA/certificates).")
_check("sshd_tcp_forwarding", Severity.MEDIUM, "CWE-923",
       "SSH TCP forwarding allowed",
       "Set AllowTcpForwarding no (and GatewayPorts no) unless a "
       "documented jump-host role needs it.")
_check("sshd_agent_forwarding", Severity.LOW, "CWE-923",
       "SSH agent forwarding allowed",
       "Set AllowAgentForwarding no; forwarded agents can be abused from "
       "a compromised server.")
_check("sysctl_kptr_restrict", Severity.LOW, "CWE-200",
       "kernel.kptr_restrict not enabled",
       "Set kernel.kptr_restrict=2 to hide kernel pointers from "
       "unprivileged users.")
_check("sysctl_dmesg_restrict", Severity.LOW, "CWE-200",
       "kernel.dmesg_restrict not enabled",
       "Set kernel.dmesg_restrict=1 to restrict kernel log access.")
_check("sysctl_unprivileged_bpf", Severity.MEDIUM, "CWE-693",
       "Unprivileged eBPF allowed",
       "Set kernel.unprivileged_bpf_disabled=1 (or 2) unless a workload "
       "requires unprivileged BPF.")
_check("sysctl_unprivileged_userns", Severity.MEDIUM, "CWE-693",
       "Unprivileged user namespaces allowed",
       "Disable unprivileged user namespaces "
       "(kernel.unprivileged_userns_clone=0 / user.max_user_namespaces=0) "
       "where containers do not need them.")
_check("sysctl_ip_forward", Severity.MEDIUM, "CWE-923",
       "IP forwarding enabled on a non-router host",
       "Set net.ipv4.ip_forward=0 unless the host is a designated router.")
_check("kernel_lockdown_off", Severity.MEDIUM, "CWE-693",
       "Kernel lockdown mode off",
       "Boot with lockdown=integrity/confidentiality (Secure Boot chain) "
       "on production hosts.")
_check("module_signing_off", Severity.MEDIUM, "CWE-347",
       "Kernel module signing not enforced",
       "Enforce module signatures (module.sig_enforce=1 / "
       "CONFIG_MODULE_SIG_FORCE).")
_check("auditd_absent", Severity.MEDIUM, "CWE-778",
       "auditd absent / not running",
       "Install and enable auditd with a baseline ruleset and forward "
       "logs off-host.")
_check("auditd_rules_gaps", Severity.MEDIUM, "CWE-778",
       "auditd rules missing / coverage gaps",
       "Load a baseline audit ruleset (identity files, execve, privilege "
       "use, module loading) and make it immutable (-e 2).")
_check("macos_sip_disabled", Severity.HIGH, "CWE-693",
       "macOS System Integrity Protection disabled",
       "Re-enable SIP (csrutil enable) and investigate why it was off.")
_check("macos_gatekeeper_disabled", Severity.MEDIUM, "CWE-693",
       "macOS Gatekeeper disabled",
       "Re-enable Gatekeeper assessments (spctl --master-enable) via MDM.")
_check("macos_tcc_broad_grants", Severity.HIGH, "CWE-862",
       "Broad macOS TCC grants",
       "Scope TCC grants (Full Disk Access, Accessibility, Screen "
       "Recording) to named, documented apps via MDM PPPC profiles.")
_check("edr_tamper_protection_off", Severity.HIGH, "CWE-693",
       "EDR tamper protection disabled",
       "Enable EDR tamper protection in the console policy for all "
       "device groups.")
_check("edr_sensor_unhealthy", Severity.MEDIUM, "CWE-778",
       "EDR sensor unhealthy / offline",
       "Repair or reinstall the sensor and alert on unhealthy state.")
_check("edr_sensor_stale", Severity.MEDIUM, "CWE-778",
       "EDR sensor stale (not seen / definitions old)",
       "Bring the sensor back online, update definitions/engine, and "
       "alert on last-seen age.")
_check("edr_broad_exclusions", Severity.HIGH, "CWE-693",
       "Broad EDR exclusion",
       "Narrow exclusions to specific paths/processes with a documented "
       "justification, owner and expiry.")
_check("edr_absent_fleet", Severity.HIGH, "CWE-693",
       "No EDR present in provided fleet export",
       "Deploy the EDR sensor to every fleet device and verify coverage "
       "in the console.")
_check("systemd_exposure_high", Severity.MEDIUM, "CWE-693",
       "systemd service exposure UNSAFE",
       "Apply systemd sandboxing (ProtectSystem, PrivateDevices, "
       "NoNewPrivileges, capability bounding) to lower exposure.")

_PRIVESC = {
    "host_endpoint.unquoted_service_path",
    "host_endpoint.writable_service_binary_privileged",
    "host_endpoint.writable_scheduled_task_target",
    "host_endpoint.writable_cron_target",
    "host_endpoint.sudo_nopasswd_all",
    "host_endpoint.sudo_writable_path",
}

# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------

_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:password|passwd|pwd|passphrase|secret|"
    r"token|api[_-]?key|private[_-]?key)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}")
_RECOVERY_KEY_RE = re.compile(r"\b(?:\d{6}-){7}\d{6}\b")


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    text = str(value or "")[:65536]
    text = _RECOVERY_KEY_RE.sub("[redacted-recovery-key]", text)
    text = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)} [redacted]", text)
    return _forensics_redact(text, max_chars)


# --------------------------------------------------------------------------
# Input normalisation
# --------------------------------------------------------------------------

Line = Tuple[str, int, str]


def _flatten(data: Any, prefix: str, out: List[str], budget: List[int],
             depth: int = 0) -> None:
    if budget[0] <= 0 or depth > 64 or len(out) > MAX_LINES:
        return
    budget[0] -= 1
    if isinstance(data, dict):
        for key, val in list(data.items())[:2000]:
            name = f"{prefix}.{key}" if prefix else str(key)
            _flatten(val, name[:512], out, budget, depth + 1)
    elif isinstance(data, (list, tuple)):
        for idx, val in enumerate(list(data)[:2000]):
            _flatten(val, f"{prefix}[{idx}]"[:512], out, budget, depth + 1)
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


def _to_lines(data: Any, source: str) -> Tuple[List[Line], List[str]]:
    errors: List[str] = []
    raw: List[str] = []
    if isinstance(data, str):
        text = data[:MAX_FILE_BYTES].strip()
        doc = None
        if text[:1] in ("{", "["):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                doc = None
        if isinstance(doc, (dict, list)):
            _flatten(doc, "", raw, [MAX_FLATTEN_NODES])
        else:
            raw = data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES]
    elif isinstance(data, (dict, list, tuple)):
        _flatten(data, "", raw, [MAX_FLATTEN_NODES])
    else:
        errors.append(f"unsupported host_endpoint input: {type(data).__name__}")
        return [], errors
    lines: List[Line] = []
    for idx, line in enumerate(raw[:MAX_LINES], start=1):
        text = str(line)[:MAX_LINE_CHARS].rstrip()
        if text.strip():
            lines.append((source, idx, text))
    return lines, errors


def _finding(check_id: str, evidence: str, *, source: str = "",
             line_no: int = 0, confidence: str = "LIKELY",
             severity: Optional[Severity] = None, **meta: Any) -> Finding:
    sev, kind, cwe, title, remediation = _CHECKS[check_id]
    tier = "simulated" if check_id in _PRIVESC else "observed"
    metadata: Dict[str, Any] = {
        "check_id": check_id, "kind": kind, "cwe": cwe, "tier": tier,
        "mode_lane": CATEGORY, "source": source, "line": line_no,
    }
    metadata.update(meta)
    return Finding(
        severity=severity or sev, category=CATEGORY, title=title,
        description=title + " -- observed in the provided export"
        + ("; the escalation path is inferred from provided facts, "
           "not exercised." if tier == "simulated" else "."),
        evidence=redact_text(evidence), file_path=source,
        line_number=line_no, confidence=confidence, metadata=metadata,
        tier=tier, remediation=remediation)


# --------------------------------------------------------------------------
# Line helpers
# --------------------------------------------------------------------------



def _key_value_is(low: str, key: str, value: str) -> bool:
    """key <sep> value, sep in = : is/was, or bare whitespace (sshd/sysctl)."""
    return bool(re.search(
        rf"(?:{key})\s*(?:[:=]|is|was)?\s*(?:{value})\b", low))


def _num_after(low: str, key: str) -> Optional[float]:
    m = re.search(rf"(?:{key})\D{{0,24}}?(\d+(?:\.\d+)?)", low)
    return float(m.groups()[-1]) if m and m.groups()[-1] else None


def _groups(lines: List[Line]) -> Dict[str, Dict[str, Tuple[str, Line]]]:
    """Group flattened ``path[i].field = value`` lines by their prefix."""
    groups: Dict[str, Dict[str, Tuple[str, Line]]] = {}
    for src, no, text in lines:
        m = re.match(r"^([\w.\[\]-]+)\.([\w-]+)\s*=\s*(.*)$", text)
        if m:
            groups.setdefault(m.group(1).lower(), {})[m.group(2).lower()] = (
                m.group(3).strip(), (src, no, text))
    return groups


_PRIVILEGED = re.compile(
    r"(?i)\b(local\s?system|nt authority\\system|system|root|"
    r"administrator|domain admins)\b")
_WRITABLE_BY_LOW = re.compile(
    r"(?i)\b(everyone|users|builtin\\users|authenticated users|"
    r"world[- ]writable|all users|domain users)\b")


def _writable(fields: Dict[str, Tuple[str, Line]], *names: str) -> bool:
    for name in names:
        if name in fields:
            val = fields[name][0]
            if _WRITABLE_BY_LOW.search(val) or val.lower() in (
                    "true", "yes", "writable", "world-writable", "777"):
                return True
    return False


# --------------------------------------------------------------------------
# Detectors
# --------------------------------------------------------------------------

def _line_checks(lines: List[Line], doc: str) -> List[Finding]:
    out: List[Finding] = []
    router = bool(re.search(
        r"(?i)(host\s+)?role\s*[:=]\s*(router|gateway|firewall)\b|"
        r"designated\s+(router|gateway)", doc))
    asr_block = bool(re.search(r"(?i)asr[^.\n]*mode\s*[:=]\s*block|"
                               r"attack surface reduction[^.\n]*\bblock\b", doc))

    for src, no, line in lines:
        low = line.lower()

        def add(check_id, conf="LIKELY", sev=None, **meta):
            out.append(_finding(check_id, line, source=src, line_no=no,
                                confidence=conf, severity=sev, **meta))

        # --- credential protections -------------------------------------
        if _key_value_is(low, r"runasppl(?:boot)?", r"0") or re.search(
                r"lsass[^.\n]*(?:ppl|protected process)[^.\n]*"
                r"(?:disabled|off|not enabled)", low):
            add("host_endpoint.lsass_ppl_disabled")
        if _key_value_is(low, r"lsacfgflags", r"0") or re.search(
                r"credential[ _]?guard[^.\n]*"
                r"(?:disabled|off|not running|not enabled)", low):
            add("host_endpoint.credential_guard_disabled")
        if _key_value_is(low, r"uselogoncredential", r"1") or re.search(
                r"wdigest[^.\n]*(?:plaintext|plain text)[^.\n]*"
                r"(?:enabled|on|allowed|true)", low):
            add("host_endpoint.wdigest_plaintext_credentials")
        n = _num_after(low, r"cachedlogonscount|cached[ _]logons?(?:[ _]count)?")
        if n is not None and n > 4:
            add("host_endpoint.cached_logons_high", cached_logons=int(n))
        if re.search(r"restrictremsam|restrictremotesam", low) and re.search(
                r"[:=]\s*(\(empty\)|empty|none|not set|unset|\"\")\s*$|"
                r"unrestricted|everyone|anonymous", low) or re.search(
                r"sam restrictions?[^.\n]*(?:disabled|off|none)|"
                r"remote sam[^.\n]*(?:everyone|anonymous|unrestricted)", low):
            add("host_endpoint.sam_restrictions_weak")

        # --- ASR ---------------------------------------------------------
        if re.search(r"(?:asr|attack surface reduction)[^.\n]*"
                     r"(?:rules?\s*)?(?:mode\s*[:=]\s*)?"
                     r"(?:disabled|off|none)\b", low) or \
                _key_value_is(low, r"attacksurfacereductionrules[ _]?actions?", r"0"):
            add("host_endpoint.asr_rules_disabled")
        elif re.search(r"(?:asr|attack surface reduction)[^.\n]*audit", low) \
                and not asr_block and not re.search(r"\d+\s+block", low):
            add("host_endpoint.asr_audit_only")
        elif _key_value_is(low, r"attacksurfacereductionrules[ _]?actions?", r"2"):
            add("host_endpoint.asr_audit_only")

        # --- firewall ----------------------------------------------------
        if re.search(r"firewall[^.\n]*(?:state|profile|status)?\s*[:=]?\s*"
                     r"(?:off|disabled)\b", low) or \
                _key_value_is(low, r"enablefirewall", r"(?:0|false)"):
            add("host_endpoint.firewall_disabled")
        if re.search(r"(?:firewall\s+)?default\s+(?:inbound\s+|outbound\s+)?"
                     r"(?:policy|action)\s*[:=]?\s*(?:allow|accept)", low):
            add("host_endpoint.firewall_default_allow")
        if re.search(r"allow[^.\n]*inbound|inbound[^.\n]*allow", low) and \
                re.search(r"0\.0\.0\.0/0|::/0|\bany\s+(?:protocol|port|source|address)\b|"
                          r"any/any|all\s+ports", low):
            add("host_endpoint.firewall_inbound_any")

        # --- SMB / RDP / WinRM ------------------------------------------
        if _key_value_is(low, r"enablesmb1protocol|smbv?1(?:protocol)?",
                         r"(?:true|enabled|on|yes|1)") and \
                not re.search(r"smbv?1[^.\n]*(?:disabled|off)", low):
            add("host_endpoint.smbv1_enabled")
        if _key_value_is(low, r"requiresecuritysignature", r"(?:false|0|no)") \
                or re.search(r"smb signing[^.\n]*"
                             r"(?:not required|disabled|off|optional)", low):
            add("host_endpoint.smb_signing_not_required")
        if _key_value_is(low, r"fdenytsconnections", r"0") or re.search(
                r"\b(?:rdp|remote desktop)\b[^.\n]*"
                r"\b(?:enabled|on|listening|reachable)\b", low):
            sev = Severity.HIGH if re.search(
                r"0\.0\.0\.0/0|internet|public|anywhere", low) else None
            add("host_endpoint.rdp_exposed", sev=sev)
        if _key_value_is(low, r"userauthentication", r"0") and re.search(
                r"rdp|remote desktop|nla|network level", low) \
                or re.search(r"(?:nla|network level authentication)[^.\n]*"
                             r"(?:disabled|off|not required|false)", low):
            add("host_endpoint.rdp_nla_disabled")
        if re.search(r"winrm[^.\n]*(?:transport\s*[:=]\s*http(?!s)|"
                     r"http://[^\s]*5985|http listener)", low):
            add("host_endpoint.winrm_http_listener")
        if _key_value_is(low, r"allowunencrypted(?:traffic)?",
                         r"(?:true|yes|1|enabled)") and \
                re.search(r"winrm|allowunencrypted", low):
            add("host_endpoint.winrm_unencrypted_traffic")

        # --- patch / admins ---------------------------------------------
        if re.search(r"kev[^.\n]*(?:missing|unpatched|not patched)|"
                     r"(?:missing|unpatched)[^.\n]*kev", low) and \
                re.search(r"cve-\d{4}-\d+", low):
            add("host_endpoint.patch_stale_kev")
        n = _num_after(low, r"days[ _]since[ _](?:last[ _])?patch|"
                             r"patch[ _]age[ _]days|last[ _]patch[ _]days[ _]ago")
        if n is not None and n > 45:
            add("host_endpoint.patch_stale_kev",
                sev=Severity.HIGH if n > 90 else Severity.MEDIUM,
                patch_age_days=int(n))
        n = _num_after(low, r"local[ _]?admin(?:istrator)?s?[ _]count|"
                             r"admin[ _]count")
        if n is not None and n > 5:
            add("host_endpoint.local_admins_excess", admin_count=int(n))
        m = re.search(r"local administrators?\s*[:=]\s*(.+)$", low)
        if m and len([x for x in m.group(1).split(",") if x.strip()]) > 5:
            add("host_endpoint.local_admins_excess")
        if re.search(r"stale[^.\n]*admin|admin[^.\n]*stale", low):
            add("host_endpoint.local_admin_stale")
        elif re.search(r"admin", low):
            n = _num_after(low, r"last[ _]logon[ _]days|days[ _]since[ _]logon")
            if n is not None and n > 90:
                add("host_endpoint.local_admin_stale")

        # --- service / task / cron (text forms) --------------------------
        m = re.search(r"imagepath\s*[:=]\s*([a-z]:\\[^\n]+?)(?:\s*\(unquoted\))?\s*$",
                      line, re.I)
        if m:
            path = m.group(1).strip()
            if " " in path and not path.startswith('"'):
                add("host_endpoint.unquoted_service_path")
        if re.search(r"service", low) and re.search(
                r"binary[^.\n]*writable|writable[^.\n]*binary", low) and \
                _PRIVILEGED.search(line) and _WRITABLE_BY_LOW.search(line):
            add("host_endpoint.writable_service_binary_privileged")
        if re.search(r"scheduled task|task scheduler", low) and \
                re.search(r"writable", low) and _PRIVILEGED.search(line):
            add("host_endpoint.writable_scheduled_task_target")
        if re.search(r"\bcron\b|crontab", low) and re.search(
                r"world[- ]writable|\b777\b|writable by (?:everyone|all|users)",
                low):
            add("host_endpoint.writable_cron_target")

        # --- sudo / sshd --------------------------------------------------
        if re.search(r"nopasswd\s*:\s*(?:all\b|\(all\))", low) or \
                re.search(r"nopasswd\s*:\s*/(?:usr/)?s?bin/(?:bash|sh|su)\b", low):
            add("host_endpoint.sudo_nopasswd_all")
        if re.search(r"secure_path|sudo[^.\n]*\bpath\b", low) and re.search(
                r"/tmp\b|/var/tmp\b|/home/|world[- ]writable|writable", low):
            add("host_endpoint.sudo_writable_path")
        if re.search(r"permitrootlogin\s*[:=]?\s*(?:yes|true)\b", low):
            add("host_endpoint.sshd_root_login")
        if re.search(r"passwordauthentication\s*[:=]?\s*(?:yes|true)\b", low):
            add("host_endpoint.sshd_password_auth")
        if re.search(r"(?:allowtcpforwarding|gatewayports)\s*[:=]?\s*"
                     r"(?:yes|true|clientspecified)\b", low):
            add("host_endpoint.sshd_tcp_forwarding")
        if re.search(r"allowagentforwarding\s*[:=]?\s*(?:yes|true)\b", low):
            add("host_endpoint.sshd_agent_forwarding")

        # --- sysctl / kernel ---------------------------------------------
        if _key_value_is(low, r"kernel\.kptr_restrict", r"0"):
            add("host_endpoint.sysctl_kptr_restrict")
        if _key_value_is(low, r"kernel\.dmesg_restrict", r"0"):
            add("host_endpoint.sysctl_dmesg_restrict")
        if _key_value_is(low, r"kernel\.unprivileged_bpf_disabled", r"0") or \
                _key_value_is(low, r"unprivileged[ _]bpf", r"(?:enabled|allowed|true)"):
            add("host_endpoint.sysctl_unprivileged_bpf")
        if _key_value_is(low, r"kernel\.unprivileged_userns_clone", r"1"):
            add("host_endpoint.sysctl_unprivileged_userns")
        n = _num_after(low, r"user\.max_user_namespaces")
        if n is not None and n > 0 and "unprivileged" in doc:
            add("host_endpoint.sysctl_unprivileged_userns")
        if _key_value_is(low, r"net\.ipv[46]\.ip_forward|ip_forward", r"1") \
                and not router:
            add("host_endpoint.sysctl_ip_forward")
        if re.search(r"lockdown\s*(?:mode\s*)?[:=]?\s*(?:none|disabled|off)\b",
                     low) and re.search(r"kernel|lockdown", low):
            add("host_endpoint.kernel_lockdown_off")
        if _key_value_is(low, r"module\.sig_enforce", r"0") or re.search(
                r"module signing[^.\n]*(?:disabled|off|not enforced)|"
                r"config_module_sig_force is not set", low):
            add("host_endpoint.module_signing_off")

        # --- auditd --------------------------------------------------------
        if re.search(r"auditd[^.\n]*(?:inactive|not installed|disabled|"
                     r"stopped|absent|not running|off)\b", low):
            add("host_endpoint.auditd_absent")
        if re.search(r"auditctl\s+-l\s*:\s*no rules|audit rules?\s*[:=]\s*"
                     r"(?:none|empty|missing)|audit[^.\n]*rules?[^.\n]*"
                     r"(?:missing|gaps?|absent)|no audit rules", low):
            add("host_endpoint.auditd_rules_gaps")

        # --- macOS ---------------------------------------------------------
        if re.search(r"system integrity protection[^.\n]*disabled|"
                     r"\bsip\b[^.\n]*(?:disabled|off)\b", low):
            add("host_endpoint.macos_sip_disabled")
        if re.search(r"gatekeeper[^.\n]*(?:disabled|off)\b|"
                     r"assessments disabled", low):
            add("host_endpoint.macos_gatekeeper_disabled")
        if re.search(r"tcc|full disk access|accessibility|screen recording",
                     low) and re.search(
                r"granted to (?:all|every|\*)|all applications|"
                r"all apps|every app|broad", low):
            add("host_endpoint.macos_tcc_broad_grants")

        # --- EDR -----------------------------------------------------------
        if re.search(r"tamper[ _]?protection[^.\n]*"
                     r"(?:disabled|off|false|not enabled)", low) or \
                _key_value_is(low, r"tamper[ _]?protection[ _]?enabled",
                              r"(?:false|0|no)"):
            add("host_endpoint.edr_tamper_protection_off")
        if re.search(r"(?:edr|sensor|agent|defender|crowdstrike|sentinelone)"
                     r"[^.\n]*(?:status|state|health)?\s*[:=]?\s*"
                     r"(?:unhealthy|offline|degraded|not running|stopped|error)\b",
                     low):
            add("host_endpoint.edr_sensor_unhealthy")
        n = _num_after(low, r"(?:sensor|edr|agent)[^.\n]{0,30}?"
                             r"last[ _]seen[ _]days|last[ _]seen[ _]days|"
                             r"signature[ _]age[ _]days|definition[ _]age[ _]days")
        if n is not None and n > 7 and re.search(
                r"sensor|edr|agent|signature|definition", low):
            add("host_endpoint.edr_sensor_stale", stale_days=int(n))
        if re.search(r"(?:edr|defender|antivirus|exclusion)[^.\n]*"
                     r"exclusions?\s*[:=]\s*(?:[a-z]:\\?\s*(?:\(|$|;)|/\s*(?:\(|$|;)|"
                     r"\*\.(?:exe|dll|ps1|bat)|all (?:files|processes))", low):
            add("host_endpoint.edr_broad_exclusions")

        # --- systemd -------------------------------------------------------
        m = re.search(r"exposure[^.\n]*?(unsafe|(\d+(?:\.\d+)?))", low)
        if re.search(r"systemd|exposure", low) and m and (
                m.group(1) == "unsafe" or
                (m.group(2) and float(m.group(2)) >= 9.0)):
            add("host_endpoint.systemd_exposure_high")
    return out


def _group_checks(lines: List[Line]) -> List[Finding]:
    out: List[Finding] = []
    groups = _groups(lines)

    # local_admins[i] = name (scalar list)
    admins = [t for _, _, t in lines
              if re.match(r"(?i)^[\w.]*local[ _]?admins?\[\d+\]\s*=", t)]
    if len(admins) > 5:
        src, no, text = next(l for l in lines if l[2] == admins[0])
        out.append(_finding("host_endpoint.local_admins_excess",
                            f"{len(admins)} local admins listed; first: {text}",
                            source=src, line_no=no, admin_count=len(admins)))

    for prefix, fields in groups.items():
        def ev(*names):
            parts = [fields[n][1][2] for n in names if n in fields]
            first = next((fields[n][1] for n in names if n in fields),
                         ("provided", 0, prefix))
            return "; ".join(parts) or prefix, first

        run_as = fields.get("run_as", fields.get("runas",
                     fields.get("account", fields.get("user", ("", None)))))[0]
        state = fields.get("state", fields.get("status", ("", None)))[0].lower()
        privileged = bool(_PRIVILEGED.search(run_as or ""))
        disabled = state in ("disabled", "stopped", "inactive")

        if re.search(r"service", prefix):
            image = fields.get("image_path", fields.get("imagepath",
                        fields.get("binary_path", ("", None))))[0]
            if image and " " in image and not image.strip().startswith('"') \
                    and re.search(r"[a-z]:\\", image, re.I):
                evidence, (src, no, _) = ev("image_path", "imagepath",
                                            "binary_path", "name")
                out.append(_finding("host_endpoint.unquoted_service_path",
                                    evidence, source=src, line_no=no))
            if privileged and not disabled and _writable(
                    fields, "binary_writable_by", "writable_by",
                    "binary_writable", "writable"):
                evidence, (src, no, _) = ev(
                    "name", "run_as", "runas", "binary_path",
                    "binary_writable_by", "writable_by", "binary_writable")
                out.append(_finding(
                    "host_endpoint.writable_service_binary_privileged",
                    evidence, source=src, line_no=no))
        if re.search(r"task", prefix) and privileged and not disabled and \
                _writable(fields, "target_writable_by", "writable_by",
                          "target_writable", "writable"):
            evidence, (src, no, _) = ev("name", "run_as", "target",
                                        "target_writable_by", "writable_by")
            out.append(_finding(
                "host_endpoint.writable_scheduled_task_target",
                evidence, source=src, line_no=no))
        if re.search(r"cron", prefix) and _writable(
                fields, "target_writable_by", "writable_by", "writable"):
            evidence, (src, no, _) = ev("name", "target", "writable_by",
                                        "target_writable_by")
            out.append(_finding("host_endpoint.writable_cron_target",
                                evidence, source=src, line_no=no))
        if re.search(r"exclusion", prefix):
            path = fields.get("path", fields.get("value",
                   fields.get("exclusion", ("", None))))[0].strip()
            broad = bool(re.match(
                r"(?i)^(?:[a-z]:\\?$|/$|\*$|\*\.(?:exe|dll|ps1|bat|scr)$|"
                r"[a-z]:\\\*|/\*|all\b|.*\\\*$|.*/\*$)", path))
            if broad:
                evidence, (src, no, _) = ev("path", "value", "type")
                out.append(_finding("host_endpoint.edr_broad_exclusions",
                                    evidence, source=src, line_no=no))
        if re.search(r"admin", prefix):
            for name in ("last_logon_days", "days_since_logon"):
                if name in fields:
                    try:
                        if float(fields[name][0]) > 90:
                            evidence, (src, no, _) = ev("name", name)
                            out.append(_finding(
                                "host_endpoint.local_admin_stale",
                                evidence, source=src, line_no=no))
                    except ValueError:
                        pass
    return out


def _doc_checks(lines: List[Line], doc: str) -> List[Finding]:
    out: List[Finding] = []
    first = lines[0] if lines else ("provided", 0, "")

    # KEV correlation: provided KEV list vs provided missing-patch list.
    kev_lines = [t for _, _, t in lines if "kev" in t.lower()]
    missing = set()
    for _, _, t in lines:
        if re.search(r"(?i)missing|unpatched|not patched", t):
            missing.update(re.findall(r"cve-\d{4}-\d+", t.lower()))
    kev_set = set()
    for t in kev_lines:
        if not re.search(r"(?i)missing|unpatched", t):
            kev_set.update(re.findall(r"cve-\d{4}-\d+", t.lower()))
    overlap = sorted(kev_set & missing)
    if overlap:
        out.append(_finding(
            "host_endpoint.patch_stale_kev",
            "provided KEV list overlaps missing patches: "
            + ", ".join(overlap[:10]),
            source=first[0], line_no=first[1], kev_cves=overlap[:20]))

    # EDR absent: only on a recognisable fleet export.
    fleet = bool(re.search(
        r"fleet[ _]?export\s*[:=]\s*(?:true|yes)|"
        r"(?:intune|jamf|fleet|osquery)[^.\n]*(?:device|host|fleet)[^.\n]*"
        r"(?:inventory|export|list)|device inventory|fleet inventory", doc))
    device_groups = {p for p in _groups(lines)
                     if re.search(r"(?:devices?|hosts?|endpoints?)\[\d+\]$", p)}
    if len(device_groups) >= 2 and re.search(
            r"hostname|device|host", doc):
        fleet = fleet or bool(re.search(r"fleet|intune|jamf|inventory|"
                                        r"devices|hosts", doc))
    edr_mentioned = bool(re.search(
        r"defender|crowdstrike|sentinelone|\bedr\b|sensor|antivirus|"
        r"endpoint protection|carbon black|cylance|tanium", doc))
    edr_explicit_absent = bool(re.search(
        r"edr[ _]?(?:installed|present)\s*[:=]\s*(?:false|no|0)|"
        r"\bedr\b\s*[:=]\s*(?:none|absent|not installed)", doc))
    if edr_explicit_absent:
        out.append(_finding("host_endpoint.edr_absent_fleet",
                            "export states EDR not installed/present",
                            source=first[0], line_no=first[1]))
    elif fleet and not edr_mentioned:
        out.append(_finding(
            "host_endpoint.edr_absent_fleet",
            "recognisable fleet/device export contains no EDR/sensor "
            "field; a partial export may explain the absence",
            source=first[0], line_no=first[1], confidence="POSSIBLE"))

    # auditd absent: only on a recognisable Linux host export.
    linux_markers = sum(bool(re.search(p, doc)) for p in (
        r"kernel\.\w+\s*[:=]", r"permitrootlogin|passwordauthentication|sshd",
        r"systemd", r"sudoers|secure_path|nopasswd", r"linux host"))
    if linux_markers >= 2 and not re.search(r"auditd|auditctl|audit rules",
                                            doc):
        out.append(_finding(
            "host_endpoint.auditd_absent",
            "recognisable Linux host export contains no auditd/audit "
            "field; a partial export may explain the absence",
            source=first[0], line_no=first[1], confidence="POSSIBLE"))
    # auditctl listing present but no actual rules anywhere.
    if re.search(r"auditctl\s+-l", doc) and not re.search(
            r"^\s*-[wa]\s|audit rules?\s*[:=]\s*-", doc, re.M) and \
            not any(f.metadata["check_id"].endswith("auditd_rules_gaps")
                    for f in out):
        # Only when the listing itself shows nothing else; explicit
        # "No rules" is already a line finding.
        if not re.search(r"no rules", doc):
            out.append(_finding(
                "host_endpoint.auditd_rules_gaps",
                "auditctl -l output provided with no audit rules in export",
                source=first[0], line_no=first[1], confidence="POSSIBLE"))
    return out


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class HostEndpointAnalysis:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary, "sources": list(self.sources),
            "errors": list(self.errors),
            "discovery": self.discovery,
            "differential": self.differential,
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "remediation": f.remediation, "metadata": f.metadata}
                for f in self.findings],
        }

    def to_scan_result(self, scanner_name: str = "host_endpoint") -> ScanResult:
        return ScanResult(
            scanner_name=scanner_name,
            description="Host/endpoint hardening analysis of provided "
                        "osquery/Fleet, GPO/Intune/Jamf, systemd/auditd/"
                        "sshd/sudoers/sysctl, Windows baseline and EDR "
                        "exports (observed/simulated tier, offline)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "discovery": self.discovery,
                      "differential": self.differential})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _finalize(findings: List[Finding], lines: List[Line],
              sources: List[str], errors: List[str],
              discovery: Optional[Dict[str, Any]] = None,
              differential: Optional[Dict[str, Any]] = None
              ) -> HostEndpointAnalysis:
    seen = set()
    per_check: Counter = Counter()
    unique: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("check_id"), f.file_path, f.evidence)
        if key in seen or per_check[f.metadata.get("check_id")] >= MAX_PER_CHECK:
            continue
        seen.add(key)
        per_check[f.metadata.get("check_id")] += 1
        unique.append(f)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("check_id"))))
    unique = unique[:MAX_FINDINGS]
    summary = {
        "lines": len(lines),
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_check": dict(Counter(str(f.metadata.get("check_id"))
                                 for f in unique)),
        "by_kind": dict(Counter(str(f.metadata.get("kind")) for f in unique)),
        "by_tier": dict(Counter(f.tier for f in unique)),
        "sources": list(sources),
        "tier": "observed/simulated",
    }
    return HostEndpointAnalysis(findings=unique, summary=summary,
                                errors=errors, sources=sources,
                                discovery=discovery or {},
                                differential=differential or {})


def _analyze_lines(lines: List[Line], sources: List[str],
                   errors: List[str]) -> HostEndpointAnalysis:
    doc = "\n".join(t for _, _, t in lines).lower()
    findings = (_line_checks(lines, doc) + _group_checks(lines) +
                _doc_checks(lines, doc))
    return _finalize(findings, lines, sources, errors)


_CORPUS_KEYS = ("fleet_corpus", "device_corpus", "host_corpus",
                "fleets", "fleet_snapshots", "corpus")
_EVENT_KEYS = ("device_events", "host_events", "auth_events",
               "logon_events", "endpoint_events",
               "auth_event_aggregates")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")


def discover_host_corpus(corpus, *, events=()):
    """Corpus discovery over fleet snapshots + auth events
    (app.host_endpoint_diff, corpus-seeded offline, nothing probed)."""
    from .host_endpoint_diff import discover_host_corpus as _discover
    return _discover(corpus, events=events)


def analyze_host_differential(baseline, current):
    """Snapshot differential between two fleet corpora
    (app.host_endpoint_diff)."""
    from .host_endpoint_diff import analyze_host_differential as _diff
    return _diff(baseline, current)


def analyze_host_endpoint(data: Any, source: str = "") -> HostEndpointAnalysis:
    """Analyse one provided host/endpoint export (text, JSON string,
    or dict/list config; nested keys flatten to ``path.key = value``).

    A dict may also carry ``fleet_corpus``/``fleets`` (fleet
    snapshots) plus ``auth_events`` aggregates for Wave 18 corpus
    discovery, and ``baseline_snapshot`` + ``current_snapshot`` for
    the snapshot differential; those keys are analysed by
    app.host_endpoint_diff and excluded from the line-level export
    analysis.
    """
    name = source or "provided"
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
    if isinstance(data, dict) and any(
            k in data for k in _CORPUS_KEYS + _EVENT_KEYS
            + _BASELINE_KEYS + _CURRENT_KEYS):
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
        if corpus is not None or events:
            found, discovery = discover_host_corpus(
                corpus if corpus is not None else [],
                events=events if isinstance(events, list)
                else [events])
            extra_findings.extend(found)
        if baseline is not None and current is not None:
            found, differential = analyze_host_differential(
                baseline, current)
            extra_findings.extend(found)
        data = bundle
    lines, errors = _to_lines(data, name)
    if extra_findings or discovery or differential:
        doc = "\n".join(t for _, _, t in lines).lower()
        findings = (_line_checks(lines, doc) + _group_checks(lines) +
                    _doc_checks(lines, doc) + extra_findings)
        return _finalize(findings, lines, [name], errors,
                         discovery=discovery,
                         differential=differential)
    return _analyze_lines(lines, [name], errors)


def analyze_host_endpoint_paths(
        paths: Sequence[Any]) -> HostEndpointAnalysis:
    """Analyse provided files/directories of host/endpoint exports.

    Bounded: at most MAX_FILES files, MAX_FILE_BYTES each.  Unreadable
    paths are recorded in ``errors`` rather than raising.
    """
    files: List[str] = []
    errors: List[str] = []
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    files.append(os.path.join(root, name))
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append(path)
        else:
            errors.append(f"{path}: not found")
    lines: List[Line] = []
    sources: List[str] = []
    extra_findings: List[Finding] = []
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    for path in files[:MAX_FILES]:
        name = os.path.basename(path)
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                errors.append(f"{name}: skipped, exceeds size cap")
                continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append(f"{name}: {exc.strerror or exc}")
            continue
        sources.append(name)
        parsed = None
        if text.lstrip()[:1] == "{":
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                parsed = None
        if isinstance(parsed, dict) and any(
                k in parsed for k in _CORPUS_KEYS + _EVENT_KEYS
                + _BASELINE_KEYS + _CURRENT_KEYS):
            bundle_result = analyze_host_endpoint(parsed, source=name)
            extra_findings.extend(bundle_result.findings)
            discovery = bundle_result.discovery or discovery
            differential = bundle_result.differential or differential
            continue
        file_lines, _ = _to_lines(text, name)
        lines.extend(file_lines)
        if len(lines) > MAX_LINES:
            lines = lines[:MAX_LINES]
            break
    if extra_findings or discovery or differential:
        doc = "\n".join(t for _, _, t in lines).lower()
        findings = (_line_checks(lines, doc) + _group_checks(lines) +
                    _doc_checks(lines, doc) + extra_findings)
        result = _finalize(findings, lines, sources, errors,
                           discovery=discovery,
                           differential=differential)
    else:
        result = _analyze_lines(lines, sources, errors)
    result.summary["files"] = len(files[:MAX_FILES])
    return result


class HostEndpointScanner:
    """Scanner wrapper (same shape as the physical/forensics lanes)."""

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "host_endpoint"

    @property
    def description(self) -> str:
        return ("Host/endpoint hardening analysis of provided osquery/"
                "Fleet, GPO/Intune/Jamf, systemd/auditd/sshd/sudoers/"
                "sysctl, Windows baseline and EDR exports "
                "(observed/simulated tier, offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "host_endpoint_paths", [])
                     or [])
        if not paths:
            result = ScanResult(scanner_name="host_endpoint",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_host_endpoint_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
