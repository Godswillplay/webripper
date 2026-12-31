"""Host/endpoint corpus discovery + snapshot differential (Wave 18 D4).

Single-export analysis (``app.host_endpoint``) scores one host export
in isolation.  Dedicated endpoint-posture tools also answer two
cross-fleet questions, offline, from data the operator already holds
(fleet/device snapshot exports from Intune/Jamf/Fleet/osquery/EDR
consoles, plus logon/auth-event aggregates):

* **Discovery** -- given a corpus of fleet snapshots plus auth-event
  aggregates, discover the device/policy/credential graph inside it:
  critical hosts with no/unhealthy EDR, unmanaged devices in
  sensitive segments, end-of-life operating systems still active,
  critical hosts missing known-exploited patches, local-admin
  credential fingerprints shared across hosts or between prod and
  non-prod, dormant local admins, terminated owners of active
  devices, ownerless critical hosts, duplicate device identities,
  policy-drift outliers (the one host in a policy group with a
  protection off while peers have it on), broad EDR exclusions on
  critical hosts or fleet-wide, any/any firewall rules and
  internet-exposed remote access on critical hosts, cleartext
  management protocols, disk-encryption / platform-protection /
  credential-protection / audit-logging gaps on sensitive hosts,
  writable privileged service binaries, and auth events succeeding
  from unknown hosts, for disabled/terminated accounts, or at two
  sites too close together in time.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: new local admins on critical hosts, disabled
  accounts re-enabled, EDR/firewall/disk-encryption/credential-/
  platform-protection/audit posture weakening, remote access newly
  exposed, cleartext/SMBv1 enabled, new KEV-missing patches, broad
  exclusions added, fleet policy weakening, new shared local-admin
  credentials, devices becoming unmanaged/ownerless, new
  privilege-escalation service paths, newly end-of-life hosts, and
  new shadow-host auth events.  Identical snapshots and
  improvements produce no findings (twin controls).

Nothing is contacted, probed or tried; credential values are never
read (only operator-supplied fingerprints, shown truncated).
Findings are static observations (``tier="observed"``; inferred
privilege-escalation paths ``tier="simulated"``), never VERIFIED --
auth-event aggregates are provided data, not a live probe by this
lane.  Discovery is corpus-seeded offline by design: it finds
relationships inside supplied snapshots/events, it does not scan a
network or a directory, and a device absent from the supplied
corpus is invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

HOST_INTEL_VERSION = "2026-12-31.1"
MAX_FLEETS = 200
MAX_DEVICES = 20000
MAX_EVENTS = 20000

CHECK_IDS: Tuple[str, ...] = (
    "host_endpoint.discovery.edr_absent_critical_host",
    "host_endpoint.discovery.edr_unhealthy_or_stale_critical_host",
    "host_endpoint.discovery.unmanaged_device_sensitive_segment",
    "host_endpoint.discovery.eol_os_active_host",
    "host_endpoint.discovery.critical_host_kev_or_patch_stale",
    "host_endpoint.discovery.local_admin_credential_shared_across_hosts",
    "host_endpoint.discovery.local_admin_credential_shared_prod_nonprod",
    "host_endpoint.discovery.dormant_local_admin_critical_host",
    "host_endpoint.discovery.terminated_owner_active_device",
    "host_endpoint.discovery.orphaned_critical_host",
    "host_endpoint.discovery.duplicate_device_identity",
    "host_endpoint.discovery.policy_drift_outlier",
    "host_endpoint.discovery.broad_edr_exclusion_critical_or_fleetwide",
    "host_endpoint.discovery.firewall_any_inbound_critical_host",
    "host_endpoint.discovery.remote_access_internet_exposed_critical_host",
    "host_endpoint.discovery.cleartext_management_protocol_exposed",
    "host_endpoint.discovery.disk_encryption_off_sensitive_host",
    "host_endpoint.discovery.platform_protection_disabled_critical_host",
    "host_endpoint.discovery.credential_protection_off_tier0_host",
    "host_endpoint.discovery.audit_logging_absent_critical_host",
    "host_endpoint.discovery.privileged_service_writable_binary",
    "host_endpoint.discovery.auth_event_unknown_host_success",
    "host_endpoint.discovery.auth_event_disabled_account_success",
    "host_endpoint.discovery.auth_event_impossible_site_travel",
    "host_endpoint.diff.new_local_admin_critical_host",
    "host_endpoint.diff.disabled_account_reenabled",
    "host_endpoint.diff.edr_removed_or_tamper_disabled",
    "host_endpoint.diff.firewall_weakened",
    "host_endpoint.diff.disk_encryption_disabled",
    "host_endpoint.diff.credential_protection_weakened",
    "host_endpoint.diff.remote_access_newly_exposed",
    "host_endpoint.diff.cleartext_or_smbv1_enabled",
    "host_endpoint.diff.new_kev_missing_critical_host",
    "host_endpoint.diff.broad_exclusion_added",
    "host_endpoint.diff.audit_logging_disabled",
    "host_endpoint.diff.platform_protection_disabled",
    "host_endpoint.diff.fleet_policy_weakened",
    "host_endpoint.diff.new_shared_local_admin_credential",
    "host_endpoint.diff.device_became_unmanaged_or_ownerless",
    "host_endpoint.diff.privileged_service_path_added",
    "host_endpoint.diff.eol_os_newly_active",
    "host_endpoint.diff.new_shadow_host_event",
)

# Own intel: end-of-life OS families (as of the intel version date;
# explicit support_status=eol in the export also counts), roles and
# segments that make a host sensitive/critical, cleartext management
# protocols/ports, broad-exclusion shapes, and first-party system
# host prefixes whose auth events are expected even when a device
# registry export omits them.
_EOL_PATTERNS = (
    r"windows\s*(?:xp|vista|7|8(?:\.1)?)\b",
    r"windows\s*10\b",
    r"windows\s*server\s*(?:2003|2008|2012)\b",
    r"macos\s*(?:10[.\s]\d+|11|12)\b",
    r"os\s*x\s*10\b",
    r"ubuntu\s*(?:14\.04|16\.04|18\.04)\b",
    r"centos\s*(?:6|7|8)\b",
    r"rhel\s*7\b|red\s*hat[^\n]*\b7\b",
    r"debian\s*(?:8|9|10)\b",
    r"esxi\s*6[.\s][57]\b",
)
_CRITICAL_ROLES = {
    "domaincontroller", "dc", "tier0", "server", "database",
    "dbserver", "prodserver", "production", "hypervisor",
    "backupserver", "jumpserver", "bastion", "pki", "ca",
}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "branch", "staging", "qa"}
_PROD = {"prod", "production", "critical", "tier0"}
_SENSITIVE_SEGMENTS = {
    "restricted", "production", "prod", "server", "servers",
    "datacenter", "datacentre", "tier0", "sensitive", "secure",
}
_INACTIVE = {"decommissioned", "retired", "disabled", "quarantined",
             "isolated", "wiped", "disposed", "inactive"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_CLEARTEXT_SERVICES = {
    "telnet", "ftp", "tftp", "winrmhttp", "httpmanagement",
    "snmpv1", "snmpv2c", "ldap", "rsh", "rexec", "vnc",
}
_CLEARTEXT_PORTS = {21, 23, 69, 161, 514, 5985}
_REMOTE_SERVICES = {
    "rdp", "remotedesktop", "winrm", "ssh", "vnc", "telnet",
    "smb", "rpc",
}
_INTERNET_EXPOSURE = {"internet", "public", "anywhere", "any",
                      "0.0.0.0/0", "::/0", "external", "world"}
_PRIVILEGED_ACCOUNTS = re.compile(
    r"(?i)\b(local\s?system|nt authority\\system|system|root|"
    r"administrator|domain admins)\b")
_WRITABLE_BY_LOW = re.compile(
    r"(?i)\b(everyone|users|builtin\\users|authenticated users|"
    r"world[- ]writable|all users|domain users)\b")
KNOWN_SYSTEM_HOST_PREFIXES = (
    "system-", "system_", "svc-", "service-", "monitoring-",
    "backup-proxy", "scanner-",
)


def _known_system_host(host: str) -> bool:
    low = host.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SYSTEM_HOST_PREFIXES)


def _mask(value: str) -> str:
    text = str(value or "")
    return text[:8] + "…" if len(text) > 8 else text


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", subject: str = "",
             tier: str = "observed") -> Finding:
    return Finding(
        severity=sev, category="host_endpoint", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="LIKELY",
        tier=tier,
        metadata={"check_id": check_id,
                  "kind": check_id.split(".", 2)[-1],
                  "lane": "host_endpoint",
                  "mode_lane": "host_endpoint",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": tier, "static_only": True,
                  "subject": subject,
                  **({"cwe": cwe} if cwe else {})})


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "",
            tier: str = "observed") -> None:
        check_id = f"host_endpoint.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, subject=subject,
            tier=tier))


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _dicts(value: Any) -> List[Dict[str, Any]]:
    return [v for v in _as_list(value) if isinstance(v, dict)]


def _first(entry: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in entry and entry[key] not in (None, ""):
            return entry[key]
    return None


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "yes", "on", "enabled", "1", "present",
                   "installed", "active", "healthy"):
            return True
        if low in ("false", "no", "off", "disabled", "0", "absent",
                   "not_installed", "not installed", "none",
                   "unhealthy", "offline"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        match = re.search(r"-?\d+(?:\.\d+)?", value)
        if match:
            return float(match.group(0))
    return None


def _norm_token(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _str_set(value: Any) -> Set[str]:
    if isinstance(value, str):
        value = re.split(r"[\s,;]+", value.strip())
    return {str(v).strip() for v in _as_list(value) if str(v).strip()}


def _merged(raw: Dict[str, Any], *sections: str) -> Dict[str, Any]:
    """Flat view: section dicts under flat keys (flat wins)."""
    out: Dict[str, Any] = {}
    for section in sections:
        if isinstance(raw.get(section), dict):
            out.update(raw[section])
    for key, value in raw.items():
        if not isinstance(value, (dict, list)):
            out[key] = value
    return out


def _flag(src: Dict[str, Any], *keys: str) -> Optional[bool]:
    return _bool(_first(src, *keys))


def _is_eol_os(os_name: str, src: Dict[str, Any]) -> bool:
    support = _norm_token(_first(src, "support_status", "os_support",
                                 "lifecycle"))
    if support in ("eol", "endoflife", "unsupported", "endofsupport"):
        return True
    if _bool(_first(src, "os_eol", "eol")) is True:
        return True
    low = os_name.lower()
    return any(re.search(p, low) for p in _EOL_PATTERNS)


def _broad_exclusion(path: str) -> bool:
    p = path.strip().lower()
    return bool(re.match(
        r"^(?:[a-z]:\\?$|/$|\*$|\*\.(?:exe|dll|ps1|bat|scr)$|"
        r"[a-z]:\\\*|/\*|all\b|.*\\\*$|.*/\*$)", p))


def _normalise_admin(entry: Any) -> Optional[Dict[str, Any]]:
    if isinstance(entry, str):
        return {"name": entry.strip(), "key": entry.strip().lower(),
                "active": True, "status": "active",
                "last_logon_days": None, "never_used": False,
                "break_glass": False, "fingerprint": ""}
    if not isinstance(entry, dict):
        return None
    name = str(_first(entry, "name", "account", "username", "user")
               or "").strip()
    if not name:
        return None
    status = str(_first(entry, "status", "account_status")
                 or "active").strip().lower()
    active = status in ("active", "enabled", "valid") and \
        _bool(_first(entry, "active", "enabled")) is not False
    return {
        "name": name, "key": name.lower(), "active": active,
        "status": status,
        "last_logon_days": _num(_first(
            entry, "last_logon_days", "days_since_logon",
            "last_logon_days_ago", "idle_days")),
        "never_used": _bool(_first(entry, "never_used",
                                   "never_logged_on")) is True,
        "break_glass": _bool(_first(entry, "break_glass",
                                    "emergency",
                                    "is_break_glass")) is True,
        "fingerprint": str(_first(
            entry, "credential_fingerprint", "password_fingerprint",
            "fingerprint") or "").lower(),
    }


def _normalise_services(raw: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for section in ("services", "scheduled_tasks", "tasks",
                    "cron_jobs", "cron"):
        for entry in _dicts(raw.get(section)):
            name = str(_first(entry, "name", "service", "task")
                       or section).strip()
            run_as = str(_first(entry, "run_as", "runas", "account",
                                "user") or "")
            writable_by = str(_first(
                entry, "binary_writable_by", "target_writable_by",
                "writable_by") or "")
            writable = bool(_WRITABLE_BY_LOW.search(writable_by)) or \
                _bool(_first(entry, "binary_writable",
                             "target_writable", "writable")) is True
            image = str(_first(entry, "image_path", "imagepath",
                               "binary_path", "target", "path") or "")
            state = str(_first(entry, "state", "status")
                        or "").lower()
            out.append({
                "name": name, "key": name.lower(),
                "privileged": bool(_PRIVILEGED_ACCOUNTS.search(run_as)),
                "writable": writable,
                "unquoted": bool(image and " " in image
                                 and not image.strip().startswith('"')
                                 and re.search(r"[a-z]:\\", image, re.I)),
                "disabled": state in ("disabled", "stopped",
                                      "inactive"),
            })
    return out


def _normalise_exposed(raw: Dict[str, Any],
                       src: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add(name: Any, exposure: Any, port: Any = None,
            enabled: Any = True) -> None:
        token = _norm_token(name)
        if not token or _bool(enabled) is False:
            return
        out.append({"name": str(name), "token": token,
                    "exposure": str(exposure or "").strip().lower(),
                    "port": _num(port)})

    for entry in _as_list(_first(raw, "exposed_services",
                                 "listening_services",
                                 "open_services")):
        if isinstance(entry, dict):
            add(_first(entry, "name", "service", "protocol"),
                _first(entry, "exposure", "exposed_to", "source",
                       "bind"),
                _first(entry, "port"),
                _first(entry, "enabled", "active"))
        else:
            add(entry, "")
    remote = raw.get("remote_access")
    if isinstance(remote, dict):
        for name, value in remote.items():
            if isinstance(value, dict):
                add(name, _first(value, "exposure", "exposed_to",
                                 "source"),
                    _first(value, "port"),
                    _first(value, "enabled", "active"))
            elif _bool(value) is True:
                add(name, "")
    elif isinstance(remote, list):
        for entry in _dicts(remote):
            add(_first(entry, "name", "service", "protocol"),
                _first(entry, "exposure", "exposed_to", "source"),
                _first(entry, "port"),
                _first(entry, "enabled", "active"))
    # Flat posture booleans naming an exposed remote service.
    for key, token in (("rdp_exposed", "rdp"),
                       ("winrm_http_listener", "winrmhttp"),
                       ("ssh_exposed", "ssh")):
        if _bool(src.get(key)) is True:
            add(token, "internet" if key.endswith("exposed") else "")
    return out


def _firewall_any(raw: Dict[str, Any], src: Dict[str, Any]) -> bool:
    if _bool(_first(src, "firewall_inbound_any",
                    "firewall_any_inbound")) is True:
        return True
    for rule in _dicts(_first(raw, "firewall_rules", "rules")):
        action = str(_first(rule, "action", "decision")
                     or "allow").lower()
        direction = str(_first(rule, "direction") or "inbound").lower()
        source = str(_first(rule, "source", "source_address",
                            "remote_address", "from") or "").lower()
        port = str(_first(rule, "port", "ports", "local_port")
                   or "").lower()
        if action.startswith("allow") and "in" in direction and \
                source in _INTERNET_EXPOSURE and \
                port in ("any", "all", "*", ""):
            return True
    return False


def _normalise_device(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "settings", "hardening", "edr",
                  "endpoint_protection", "protection")
    host = str(_first(raw, "hostname", "host", "device_name", "name",
                      "id", "device_id") or "host").strip()
    device_id = str(_first(raw, "device_id", "id", "asset_id")
                    or host).strip()
    os_name = " ".join(str(x) for x in (
        _first(raw, "os", "operating_system", "platform") or "",
        _first(raw, "os_version", "version") or "")).strip()
    role = _norm_token(_first(raw, "role", "device_role",
                              "host_role"))
    criticality = _norm_token(_first(raw, "criticality",
                                     "environment", "env",
                                     "tier"))
    segment = _norm_token(_first(raw, "segment", "network_segment",
                                 "network_zone", "zone"))
    status = str(_first(raw, "status", "device_status")
                 or "active").strip().lower()
    active = status not in _INACTIVE and \
        _bool(_first(raw, "active", "enabled")) is not False
    critical = criticality in _CRITICALITY or role in _CRITICAL_ROLES
    prod = criticality in _PROD or role in _CRITICAL_ROLES
    nonprod = criticality in _NONPROD
    if nonprod:
        prod = False
    owner_present = any(k in raw for k in ("owner", "owners",
                                           "assigned_user"))
    owners = {o.lower() for o in _str_set(
        _first(raw, "owners", "owner", "assigned_user"))}
    edr_src = raw.get("edr") if isinstance(raw.get("edr"), dict) \
        else {}
    edr_present = _flag(src, "edr_present", "edr_installed",
                        "sensor_present", "present", "installed")
    edr_status = str(_first(edr_src, "status", "health", "state")
                     or _first(src, "edr_status", "sensor_status")
                     or "").strip().lower()
    if edr_status in ("absent", "not_installed", "not installed",
                      "missing"):
        edr_present = False
    exclusions = []
    for entry in _as_list(_first(raw, "edr_exclusions", "exclusions",
                                 "av_exclusions")):
        if isinstance(entry, dict):
            path = str(_first(entry, "path", "value", "exclusion")
                       or "").strip()
        else:
            path = str(entry).strip()
        if path:
            exclusions.append(path)
    if isinstance(edr_src.get("exclusions"), list):
        for entry in edr_src["exclusions"]:
            path = str(entry.get("path") if isinstance(entry, dict)
                       else entry or "").strip()
            if path and path not in exclusions:
                exclusions.append(path)
    admins = [a for a in (_normalise_admin(e) for e in _as_list(
        _first(raw, "local_admins", "local_administrators",
               "admin_accounts", "administrators"))) if a]
    kev = {c.lower() for c in _str_set(_first(
        raw, "kev_missing", "kev_missing_cves", "missing_kev",
        "unpatched_kev"))}
    kev |= {c.lower() for c in re.findall(
        r"cve-\d{4}-\d+", " ".join(kev))}
    return {
        "host": host, "key": host.lower(), "device_id": device_id,
        "serial": str(_first(raw, "serial", "serial_number",
                             "hardware_id") or "").strip().lower(),
        "os": os_name, "eol": _is_eol_os(os_name, src),
        "role": role, "criticality": criticality,
        "segment": segment, "status": status, "active": active,
        "critical": critical, "prod": prod, "nonprod": nonprod,
        "tier0": role in ("domaincontroller", "dc", "tier0")
        or criticality == "tier0",
        "laptop": _norm_token(_first(raw, "device_type", "type"))
        in ("laptop", "notebook", "mobile"),
        "owner_present": owner_present, "owners": owners,
        "owner_status": _norm_token(_first(
            raw, "owner_status", "assigned_user_status")),
        "managed": _flag(src, "managed", "enrolled", "mdm_enrolled",
                         "compliant_managed"),
        "last_seen_days": _num(_first(
            raw, "last_seen_days", "last_seen_days_ago",
            "days_since_seen")),
        "policy_id": str(_first(raw, "policy_id", "policy",
                                "policy_group", "group")
                         or "").strip(),
        "edr_present": edr_present, "edr_status": edr_status,
        "edr_last_seen_days": _num(_first(
            edr_src, "last_seen_days", "last_seen_days_ago")
            if edr_src else _first(src, "edr_last_seen_days",
                                   "sensor_last_seen_days")),
        "edr_tamper": _flag(src, "tamper_protection",
                            "tamper_protection_enabled",
                            "edr_tamper_protection"),
        "exclusions": exclusions,
        "broad_exclusions": [p for p in exclusions
                             if _broad_exclusion(p)],
        "admins": admins,
        "fingerprint": str(_first(
            raw, "laps_fingerprint", "local_admin_fingerprint",
            "admin_credential_fingerprint",
            "credential_fingerprint") or "").lower(),
        "kev_missing": kev,
        "patch_age_days": _num(_first(
            src, "patch_age_days", "days_since_last_patch",
            "days_since_patch")),
        "firewall_enabled": _flag(src, "firewall_enabled",
                                  "firewall", "host_firewall"),
        "firewall_default_allow": _norm_token(_first(
            src, "firewall_default_inbound",
            "firewall_default_policy")) in ("allow", "accept"),
        "firewall_any": _firewall_any(raw, src),
        "disk_encryption": _flag(
            src, "disk_encryption", "disk_encryption_enabled",
            "bitlocker", "filevault", "luks"),
        "secure_boot": _flag(src, "secure_boot", "secure_boot_enabled"),
        "sip": _flag(src, "sip", "sip_enabled",
                     "system_integrity_protection"),
        "hvci": _flag(src, "hvci", "hvci_enabled",
                      "memory_integrity"),
        "lsass_ppl": _flag(src, "lsass_ppl", "run_as_ppl",
                           "runasppl"),
        "credential_guard": _flag(src, "credential_guard",
                                  "credential_guard_enabled"),
        "wdigest": _flag(src, "wdigest_plaintext",
                         "wdigest", "use_logon_credential"),
        "smbv1": _flag(src, "smbv1", "smbv1_enabled",
                       "enable_smb1_protocol"),
        "audit_logging": _flag(
            src, "audit_logging", "auditd", "auditd_enabled",
            "log_forwarding", "event_forwarding",
            "audit_log_forwarding"),
        "exposed": _normalise_exposed(raw, src),
        "services": _normalise_services(raw),
    }


def _normalise_settings(raw: Dict[str, Any]) -> Dict[str, Any]:
    src: Dict[str, Any] = {}
    for section in ("settings", "policies", "fleet_settings",
                    "policy"):
        if isinstance(raw.get(section), dict):
            src.update(raw[section])
    for key, value in raw.items():
        if not isinstance(value, (dict, list)):
            src.setdefault(key, value)
    usb_allowed = _flag(src, "usb_storage_allowed",
                        "removable_storage_allowed")
    if usb_allowed is None:
        blocked = _flag(src, "usb_storage_blocked",
                        "removable_storage_blocked")
        usb_allowed = None if blocked is None else not blocked
    return {
        "screen_lock_timeout": _num(_first(
            src, "screen_lock_timeout_minutes",
            "screen_lock_timeout", "idle_lock_minutes")),
        "usb_storage_allowed": usb_allowed,
        "auto_update": _flag(src, "auto_update_enabled",
                             "automatic_updates", "auto_update"),
        "password_min_length": _num(_first(
            src, "password_min_length", "min_password_length")),
        "compliance_required": _flag(
            src, "device_compliance_required", "compliance_required",
            "conditional_access_required"),
    }


def _normalise_fleet(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "fleet", "fleet_id", "name", "id",
                      "site", "tenant") or "fleet").strip()
    devices = {}
    for entry in _dicts(_first(raw, "devices", "hosts", "endpoints",
                               "machines"))[:MAX_DEVICES]:
        device = _normalise_device(entry)
        devices.setdefault(device["key"], device)
    policies = {str(_first(p, "id", "policy_id", "name") or "").lower()
                for p in _dicts(raw.get("policies"))}
    policies.discard("")
    return {"name": name, "key": name.lower(), "devices": devices,
            "policies": policies,
            "settings": _normalise_settings(raw)}


def _normalise_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    result = str(_first(entry, "result", "outcome", "decision")
                 or "success").strip().lower()
    success = result in ("success", "successful", "granted", "grant",
                         "allowed", "allow", "accepted", "logon")
    if _bool(entry.get("success")) is True:
        success = True
    if _bool(entry.get("success")) is False:
        success = False
    return {
        "host": str(_first(entry, "hostname", "host", "device",
                           "device_name") or "").strip(),
        "account": str(_first(entry, "account", "user", "username",
                              "principal") or "").strip(),
        "account_status": _norm_token(_first(
            entry, "account_status", "user_status",
            "holder_status")),
        "site": str(entry.get("site") or "").strip(),
        "success": success,
        "minutes": _num(_first(entry, "minutes_ago",
                               "time_minutes_ago",
                               "timestamp_minutes", "minutes",
                               "epoch_minutes")),
        "count": _num(entry.get("count")) or 1,
    }


_EVENT_KEYS = ("device_events", "host_events", "auth_events",
               "logon_events", "endpoint_events",
               "auth_event_aggregates")
_FLEET_KEYS = ("fleets", "fleet_corpus", "device_corpus",
               "host_corpus", "corpus", "fleet_snapshots")


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    fleets_raw: List[Dict[str, Any]] = []
    events_raw: List[Any] = []
    events_present = False
    if isinstance(data, (list, tuple)):
        items = _dicts(list(data))
        if items and all(any(k in i for k in
                             ("devices", "hosts", "endpoints"))
                         for i in items):
            fleets_raw = items
        elif items:
            fleets_raw = [{"fleet": "fleet", "devices": items}]
    elif isinstance(data, dict):
        fleets = _first(data, *_FLEET_KEYS)
        if isinstance(fleets, list):
            fleets_raw = _dicts(fleets)
        elif any(k in data for k in ("devices", "hosts",
                                     "endpoints", "fleet",
                                     "fleet_id")):
            fleets_raw = [data]
        for key in _EVENT_KEYS:
            if key in data:
                events_present = True
                events_raw = _as_list(data.get(key))
                break
        if fleets_raw and not events_present:
            for fleet in fleets_raw:
                for key in _EVENT_KEYS:
                    if key in fleet:
                        events_present = True
                        events_raw.extend(_as_list(fleet.get(key)))
    return {
        "fleets": [_normalise_fleet(f) for f in fleets_raw[:MAX_FLEETS]],
        "events": [_normalise_event(e)
                   for e in events_raw[:MAX_EVENTS]
                   if isinstance(e, dict)],
        "events_present": events_present,
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    fleets = snap["fleets"]
    devices = [d for f in fleets for d in f["devices"].values()]
    return {
        "fleets": len(fleets),
        "devices": len(devices),
        "critical_devices": sum(1 for d in devices if d["critical"]),
        "active_devices": sum(1 for d in devices if d["active"]),
        "auth_events": len(snap["events"]),
        "intel_version": HOST_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }


def _credential_holders(snap: Dict[str, Any]
                        ) -> Dict[str, Set[Tuple[str, str, str]]]:
    """Fingerprint -> {(fleet, host, prod|nonprod|unknown)}."""
    holders: Dict[str, Set[Tuple[str, str, str]]] = defaultdict(set)
    for fleet in snap["fleets"]:
        for device in fleet["devices"].values():
            if not device["active"]:
                continue
            kind = ("prod" if device["prod"] else
                    "nonprod" if device["nonprod"] else "unknown")
            fingerprints = {device["fingerprint"]} | {
                a["fingerprint"] for a in device["admins"]
                if a["active"]}
            for fp in fingerprints:
                if fp:
                    holders[fp].add((fleet["name"], device["host"],
                                     kind))
    return holders


def _shared_fingerprints(snap: Dict[str, Any]) -> Set[str]:
    return {fp for fp, holders in _credential_holders(snap).items()
            if len({(f, h) for f, h, _ in holders}) >= 2}


def _privesc_paths(device: Dict[str, Any]) -> Set[str]:
    return {s["key"] for s in device["services"]
            if not s["disabled"] and s["privileged"]
            and (s["writable"] or s["unquoted"])}


def _cleartext(device: Dict[str, Any]) -> Set[str]:
    return {e["token"] for e in device["exposed"]
            if e["token"] in _CLEARTEXT_SERVICES
            or e["port"] in _CLEARTEXT_PORTS}


def _remote_internet(device: Dict[str, Any]) -> Set[str]:
    return {e["token"] for e in device["exposed"]
            if e["token"] in _REMOTE_SERVICES
            and e["exposure"] in _INTERNET_EXPOSURE}


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def discover_host_corpus(
        corpus: Any, *, events: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over fleet snapshots + auth events.

    ``corpus`` is a list of fleet snapshots (or a snapshot dict with
    ``fleets``); ``events`` is auth/logon-event aggregates.  Returns
    (findings, inventory).  Nothing is contacted or probed.
    """
    snap = _normalise_snapshot(corpus)
    if events:
        snap["events"] = [_normalise_event(e)
                          for e in list(events)[:MAX_EVENTS]
                          if isinstance(e, dict)]
        snap["events_present"] = True
    c = _Collector()

    # Shared local-admin credential fingerprints (cross-host graph).
    for fp, holders in sorted(_credential_holders(snap).items()):
        hosts = {(f, h) for f, h, _ in holders}
        if len(hosts) < 2:
            continue
        kinds = {k for _, _, k in holders}
        evidence = "; ".join(sorted(
            f"{f}/{h}/{k}" for f, h, k in holders))[:300]
        subject = f"cred:{fp[:8]}"
        c.add(Severity.HIGH,
              "discovery.local_admin_credential_shared_across_hosts",
              "Local-admin credential fingerprint shared across "
              f"{len(hosts)} hosts",
              "The same local-admin/LAPS credential fingerprint is "
              "active on more than one host, so one host compromise "
              "gives local admin on every host holding it.",
              subject=subject, evidence=evidence,
              remediation="Unique per-host local-admin passwords "
                          "(LAPS) with rotation; rotate the shared "
                          "credential everywhere.",
              cwe="CWE-321")
        if "prod" in kinds and "nonprod" in kinds:
            c.add(Severity.HIGH,
                  "discovery.local_admin_credential_shared_"
                  "prod_nonprod",
                  "Prod local-admin credential also present on "
                  "non-prod host",
                  "The same local-admin credential fingerprint is "
                  "active on a production/critical host and a "
                  "lab/test/branch host, where controls are weaker.",
                  subject=subject, evidence=evidence,
                  remediation="Separate credentials per environment; "
                              "rotate the production credential.",
                  cwe="CWE-321")

    # Broad exclusions fleet-wide (same path on >=3 hosts).
    broad_hosts: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
    for fleet in snap["fleets"]:
        for device in fleet["devices"].values():
            if device["active"]:
                for path in device["broad_exclusions"]:
                    broad_hosts[path.lower()].add(
                        (fleet["name"], device["host"]))
    fleetwide_broad = {p for p, hosts in broad_hosts.items()
                       if len(hosts) >= 3}

    # Duplicate device identities (serial/hostname collisions).
    by_serial: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
    by_host: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
    for fleet in snap["fleets"]:
        for device in fleet["devices"].values():
            if not device["active"]:
                continue
            if device["serial"]:
                by_serial[device["serial"]].add(
                    (fleet["name"], device["host"]))
            by_host[device["key"]].add(
                (fleet["name"], device["serial"] or device["device_id"]))
    for serial, hosts in sorted(by_serial.items()):
        if len(hosts) >= 2:
            c.add(Severity.MEDIUM, "discovery.duplicate_device_identity",
                  "Same device serial active under multiple hosts",
                  "One hardware serial appears as active devices "
                  "under different hostnames/fleets, so inventory, "
                  "compliance and EDR coverage cannot be trusted "
                  "for either record.",
                  subject=f"serial:{serial}",
                  evidence="; ".join(sorted(
                      f"{f}/{h}" for f, h in hosts))[:300],
                  remediation="Reconcile duplicate inventory records; "
                              "re-enrol the real device once.",
                  cwe="CWE-1059")
    for host_key, records in sorted(by_host.items()):
        fleets_seen = {f for f, _ in records}
        serials = {s for _, s in records}
        if len(fleets_seen) >= 2 and len(serials) >= 2:
            c.add(Severity.MEDIUM, "discovery.duplicate_device_identity",
                  f"Hostname active in multiple fleets with "
                  f"different identities: {host_key}",
                  "The same hostname is active in more than one "
                  "fleet with different serials/device ids, so "
                  "policy and event attribution are ambiguous.",
                  subject=f"host:{host_key}",
                  evidence="; ".join(sorted(
                      f"{f}/{s}" for f, s in records))[:300],
                  remediation="Rename/reconcile the duplicate "
                              "hostname records.",
                  cwe="CWE-1059")

    all_hosts: Set[str] = set()
    for fleet in snap["fleets"]:
        fname = fleet["name"]
        devices = [d for d in fleet["devices"].values() if d["active"]]
        for device in devices:
            all_hosts.add(device["key"])

        # Policy-drift outliers within this fleet's policy groups.
        groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for device in devices:
            if device["policy_id"]:
                groups[device["policy_id"].lower()].append(device)
        for policy, members in sorted(groups.items()):
            if len(members) < 4:
                continue
            for field, label in (
                    ("firewall_enabled", "host firewall"),
                    ("edr_tamper", "EDR tamper protection"),
                    ("disk_encryption", "disk encryption"),
                    ("audit_logging", "audit logging")):
                off = [d for d in members if d[field] is False]
                on = [d for d in members if d[field] is True]
                if len(off) == 1 and len(on) >= 3:
                    device = off[0]
                    c.add(Severity.MEDIUM,
                          "discovery.policy_drift_outlier",
                          f"Policy-drift outlier: {device['host']} "
                          f"has {label} off while policy peers "
                          f"have it on ({fname})",
                          "Exactly one host in its policy group has "
                          "a protection disabled that at least three "
                          "peers have enabled -- drift or tampering, "
                          "not fleet policy.",
                          subject=f"{fname}:{device['key']}:{field}",
                          evidence=f"policy={device['policy_id']} "
                                   f"field={field} peers_on={len(on)}",
                          remediation="Re-apply policy, investigate "
                                      "the drift, alert on "
                                      "single-host posture loss.",
                          cwe="CWE-693")

        for device in devices:
            subject = f"{fname}:{device['key']}"
            host = device["host"]
            critical = device["critical"]
            if critical and device["edr_present"] is False:
                c.add(Severity.HIGH,
                      "discovery.edr_absent_critical_host",
                      f"No EDR on critical host: {host} ({fname})",
                      "The export states no EDR/sensor is present "
                      "on a critical/server host.",
                      subject=subject, evidence=f"host={host}",
                      remediation="Deploy the EDR sensor and verify "
                                  "coverage in the console.",
                      cwe="CWE-693")
            elif critical and (device["edr_status"] in (
                    "unhealthy", "offline", "degraded", "error",
                    "not_running", "stopped")
                    or (device["edr_last_seen_days"] is not None
                        and device["edr_last_seen_days"] > 7)):
                c.add(Severity.MEDIUM,
                      "discovery.edr_unhealthy_or_stale_critical_host",
                      f"EDR unhealthy/stale on critical host: "
                      f"{host} ({fname})",
                      "The EDR sensor on a critical host is "
                      "unhealthy/offline or has not been seen for "
                      "over a week.",
                      subject=subject,
                      evidence=f"host={host} "
                               f"status={device['edr_status'] or '-'}",
                      remediation="Repair/reinstall the sensor; "
                                  "alert on unhealthy state.",
                      cwe="CWE-778")
            if device["managed"] is False and (
                    critical or device["segment"]
                    in _SENSITIVE_SEGMENTS):
                c.add(Severity.HIGH,
                      "discovery.unmanaged_device_sensitive_segment",
                      f"Unmanaged device in sensitive segment: "
                      f"{host} ({fname})",
                      "A device that is not MDM/management-enrolled "
                      "sits in a sensitive segment or carries a "
                      "critical role, outside policy and patching.",
                      subject=subject,
                      evidence=f"host={host} "
                               f"segment={device['segment'] or '-'}",
                      remediation="Enrol it under management or move "
                                  "it out of the sensitive segment.",
                      cwe="CWE-862")
            if device["eol"]:
                c.add(Severity.HIGH, "discovery.eol_os_active_host",
                      f"End-of-life OS still active: {host} "
                      f"({device['os'] or 'unknown OS'}, {fname})",
                      "An active host runs an operating system past "
                      "vendor support, so new vulnerabilities stay "
                      "unpatched.",
                      subject=subject,
                      evidence=f"host={host} os={device['os']}",
                      remediation="Upgrade/replace the OS or isolate "
                                  "the host with compensating "
                                  "controls and a dated plan.",
                      cwe="CWE-1104")
            if critical and (device["kev_missing"] or (
                    device["patch_age_days"] is not None
                    and device["patch_age_days"] > 90)):
                c.add(Severity.HIGH,
                      "discovery.critical_host_kev_or_patch_stale",
                      f"Critical host missing KEV patches / patch-"
                      f"stale: {host} ({fname})",
                      "A critical host is missing known-exploited "
                      "(KEV) patches or has not patched in over "
                      "90 days.",
                      subject=subject,
                      evidence=f"host={host} kev="
                               f"{','.join(sorted(device['kev_missing'])[:5]) or '-'}",
                      remediation="Patch KEV items first; bring the "
                                  "host inside the patch SLA.",
                      cwe="CWE-1104")
            if critical:
                for admin in device["admins"]:
                    dormant = admin["never_used"] or (
                        admin["last_logon_days"] is not None
                        and admin["last_logon_days"] > 90)
                    if admin["active"] and dormant and \
                            not admin["break_glass"]:
                        c.add(Severity.MEDIUM,
                              "discovery.dormant_local_admin_"
                              "critical_host",
                              f"Dormant local admin on critical "
                              f"host: {admin['name']} on {host} "
                              f"({fname})",
                              "An active local-admin account unused "
                              "for over 90 days (or never) remains "
                              "on a critical host.",
                              subject=f"{subject}:{admin['key']}",
                              evidence=f"host={host} "
                                       f"admin={admin['name']}",
                              remediation="Remove/disable dormant "
                                          "admins; LAPS/JIT for "
                                          "the rest.",
                              cwe="CWE-613")
            if device["owner_status"] in _TERMINATED:
                c.add(Severity.HIGH,
                      "discovery.terminated_owner_active_device",
                      f"Active device owned by terminated holder: "
                      f"{host} ({fname})",
                      "A device assigned to a terminated/leaver "
                      "holder is still active in the fleet export.",
                      subject=subject, evidence=f"host={host}",
                      remediation="Recover/reassign the device, "
                                  "revoke its credentials and "
                                  "certificates.",
                      cwe="CWE-613")
            if critical and device["owner_present"] and \
                    not device["owners"]:
                c.add(Severity.MEDIUM, "discovery.orphaned_critical_host",
                      f"Critical host has no owner: {host} ({fname})",
                      "A critical/server host has no recorded "
                      "owner, so patching and review have no "
                      "accountable holder.",
                      subject=subject, evidence=f"host={host}",
                      remediation="Assign an owner or retire the "
                                  "host.",
                      cwe="CWE-862")
            broad = device["broad_exclusions"]
            if broad and (critical or any(
                    p.lower() in fleetwide_broad for p in broad)):
                c.add(Severity.HIGH,
                      "discovery.broad_edr_exclusion_critical_or_"
                      "fleetwide",
                      f"Broad EDR exclusion on critical host / "
                      f"fleet-wide: {host} ({fname})",
                      "A whole-drive/all-files EDR exclusion "
                      "applies to a critical host or is replicated "
                      "across the fleet, blinding the sensor.",
                      subject=subject,
                      evidence=f"host={host} "
                               f"exclusions={','.join(broad[:3])}",
                      remediation="Narrow exclusions to specific "
                                  "paths with owner and expiry.",
                      cwe="CWE-693")
            if critical and device["firewall_any"]:
                c.add(Severity.HIGH,
                      "discovery.firewall_any_inbound_critical_host",
                      f"Any/any inbound firewall rule on critical "
                      f"host: {host} ({fname})",
                      "A critical host allows inbound traffic from "
                      "anywhere to any port.",
                      subject=subject, evidence=f"host={host}",
                      remediation="Scope inbound rules to specific "
                                  "ports and source networks.",
                      cwe="CWE-862")
            remote = _remote_internet(device)
            if critical and remote:
                c.add(Severity.HIGH,
                      "discovery.remote_access_internet_exposed_"
                      "critical_host",
                      f"Remote access internet-exposed on critical "
                      f"host: {host} ({fname})",
                      "RDP/WinRM/SSH/VNC-class remote access on a "
                      "critical host is exposed to the internet/"
                      "any source.",
                      subject=subject,
                      evidence=f"host={host} "
                               f"services={','.join(sorted(remote))}",
                      remediation="Put remote access behind a "
                                  "gateway/VPN with MFA; restrict "
                                  "source networks.",
                      cwe="CWE-862")
            cleartext = _cleartext(device)
            if cleartext and (critical or device["segment"]
                              in _SENSITIVE_SEGMENTS):
                c.add(Severity.MEDIUM,
                      "discovery.cleartext_management_protocol_exposed",
                      f"Cleartext management protocol exposed: "
                      f"{host} ({fname})",
                      "Telnet/FTP/WinRM-HTTP/SNMPv1-class cleartext "
                      "management is listening on a sensitive "
                      "host, exposing credentials on the wire.",
                      subject=subject,
                      evidence=f"host={host} "
                               f"services={','.join(sorted(cleartext))}",
                      remediation="Disable cleartext management; "
                                  "use SSH/HTTPS/SNMPv3.",
                      cwe="CWE-319")
            if device["disk_encryption"] is False and (
                    critical or device["laptop"]):
                c.add(Severity.HIGH,
                      "discovery.disk_encryption_off_sensitive_host",
                      f"Disk encryption off on sensitive host: "
                      f"{host} ({fname})",
                      "Disk encryption is explicitly off on a "
                      "critical host or laptop, so a lost/stolen "
                      "disk exposes its data.",
                      subject=subject, evidence=f"host={host}",
                      remediation="Enable BitLocker/FileVault/LUKS "
                                  "with escrowed recovery keys.",
                      cwe="CWE-311")
            platform_off = [label for label, value in (
                ("Secure Boot", device["secure_boot"]),
                ("SIP", device["sip"]),
                ("HVCI/memory integrity", device["hvci"]))
                if value is False]
            if critical and platform_off:
                c.add(Severity.MEDIUM,
                      "discovery.platform_protection_disabled_"
                      "critical_host",
                      f"Platform protection disabled on critical "
                      f"host: {host} ({fname})",
                      "Secure Boot/SIP/HVCI-class platform "
                      "protection is disabled on a critical host: "
                      + ", ".join(platform_off) + ".",
                      subject=subject,
                      evidence=f"host={host} "
                               f"disabled={','.join(platform_off)}",
                      remediation="Re-enable platform protections "
                                  "and investigate why they were "
                                  "off.",
                      cwe="CWE-693")
            cred_off = device["lsass_ppl"] is False or \
                device["credential_guard"] is False or \
                device["wdigest"] is True
            if device["tier0"] and cred_off:
                c.add(Severity.HIGH,
                      "discovery.credential_protection_off_tier0_host",
                      f"Credential protection off on tier-0 host: "
                      f"{host} ({fname})",
                      "LSASS PPL/Credential Guard is off or WDigest "
                      "plaintext caching is on at a domain-"
                      "controller/tier-0 host, easing credential "
                      "theft.",
                      subject=subject, evidence=f"host={host}",
                      remediation="Enable LSASS PPL and Credential "
                                  "Guard; disable WDigest "
                                  "plaintext caching.",
                      cwe="CWE-522")
            if critical and device["audit_logging"] is False:
                c.add(Severity.MEDIUM,
                      "discovery.audit_logging_absent_critical_host",
                      f"Audit logging absent on critical host: "
                      f"{host} ({fname})",
                      "Audit logging/forwarding is explicitly off "
                      "on a critical host, so activity there is "
                      "unrecorded.",
                      subject=subject, evidence=f"host={host}",
                      remediation="Enable audit logging and forward "
                                  "off-host; alert on silence.",
                      cwe="CWE-778")
            paths = _privesc_paths(device)
            if paths:
                c.add(Severity.HIGH,
                      "discovery.privileged_service_writable_binary",
                      f"Writable/unquoted privileged service path: "
                      f"{host} ({fname})",
                      "A privileged service/task/cron target is "
                      "writable by low-privilege users or an "
                      "unquoted path with spaces, giving a local "
                      "privilege-escalation path (inferred from "
                      "provided facts, not exercised).",
                      subject=subject,
                      evidence=f"host={host} "
                               f"services={','.join(sorted(paths)[:5])}",
                      remediation="Remove low-privilege write "
                                  "access; quote service paths; "
                                  "least-privilege accounts.",
                      cwe="CWE-732", tier="simulated")

    # Auth-event aggregates (provided data, never VERIFIED).
    success_by_account: Dict[str, List[Dict[str, Any]]] = \
        defaultdict(list)
    for event in snap["events"]:
        if not event["success"]:
            continue
        if event["account"]:
            success_by_account[event["account"].lower()].append(event)
        host_key = event["host"].lower()
        if host_key and host_key not in all_hosts and \
                not _known_system_host(event["host"]):
            c.add(Severity.MEDIUM,
                  "discovery.auth_event_unknown_host_success",
                  f"Auth success from unknown host: {event['host']}",
                  "Auth-event aggregates show successful logons "
                  "from a host absent from the supplied fleet "
                  "inventory.",
                  subject=host_key,
                  evidence=f"host={event['host']} "
                           f"account={event['account'] or '-'} "
                           f"count={int(event['count'])}",
                  remediation="Identify/enrol the host or block it; "
                              "complete the inventory export.",
                  cwe="CWE-862")
        if event["account_status"] in _TERMINATED | {"disabled"}:
            c.add(Severity.HIGH,
                  "discovery.auth_event_disabled_account_success",
                  f"Auth success for disabled/terminated account: "
                  f"{event['account'] or '-'}",
                  "Auth-event aggregates show successful logons "
                  "for a disabled or terminated account.",
                  subject=event["account"].lower() or host_key,
                  evidence=f"host={event['host'] or '-'} "
                           f"account={event['account'] or '-'} "
                           f"count={int(event['count'])}",
                  remediation="Disable the account everywhere, "
                              "revoke sessions, audit the logons.",
                  cwe="CWE-613")
    for account, events in success_by_account.items():
        timed = [e for e in events if e["minutes"] is not None
                 and e["site"]]
        for i, first in enumerate(timed):
            for second in timed[i + 1:]:
                if first["site"].lower() == second["site"].lower():
                    continue
                if abs(first["minutes"] - second["minutes"]) < 60:
                    c.add(Severity.HIGH,
                          "discovery.auth_event_impossible_site_travel",
                          f"Account authenticated at two sites "
                          f"within an hour: {first['account']} "
                          f"({first['site']} / {second['site']})",
                          "The same account authenticated "
                          "successfully at two different sites too "
                          "close together in time, indicating "
                          "credential sharing/theft or a faulty "
                          "aggregate.",
                          subject=account,
                          evidence=f"sites={first['site']},"
                                   f"{second['site']} "
                                   f"delta_minutes="
                                   f"{abs(first['minutes'] - second['minutes']):g}",
                          remediation="Investigate for credential "
                                      "theft/sharing; reset and "
                                      "require phishing-resistant "
                                      "MFA.",
                          cwe="CWE-862")

    findings = _sorted(c.findings)
    inventory = _inventory(snap)
    inventory["findings"] = len(findings)
    return findings, inventory


def _sorted(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (
        {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3,
         "INFO": 4}.get(f.severity.value, 9),
        f.metadata.get("check_id", ""), f.title))


# ---------------------------------------------------------------------------
# Differential
# ---------------------------------------------------------------------------

def analyze_host_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two fleet corpora.

    Only regressions fire: identical snapshots, improvements and
    benign growth (a new fleet, a new clean workstation) produce no
    findings.  Returns (findings, summary).
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()
    base_fleets = {f["key"]: f for f in base["fleets"]}
    cur_fleets = {f["key"]: f for f in cur["fleets"]}

    for fleet_key in sorted(base_fleets.keys() & cur_fleets.keys()):
        old_fleet, new_fleet = base_fleets[fleet_key], \
            cur_fleets[fleet_key]
        fname = new_fleet["name"]

        # Fleet policy weakening.
        old_s, new_s = old_fleet["settings"], new_fleet["settings"]
        regressions = []
        if old_s["screen_lock_timeout"] is not None and \
                new_s["screen_lock_timeout"] is not None and \
                new_s["screen_lock_timeout"] > \
                old_s["screen_lock_timeout"] and \
                new_s["screen_lock_timeout"] > 15:
            regressions.append(
                f"screen-lock {old_s['screen_lock_timeout']:g}m->"
                f"{new_s['screen_lock_timeout']:g}m")
        if old_s["usb_storage_allowed"] is False and \
                new_s["usb_storage_allowed"] is True:
            regressions.append("USB storage allowed")
        if old_s["auto_update"] is True and \
                new_s["auto_update"] is False:
            regressions.append("auto-update disabled")
        if old_s["password_min_length"] is not None and \
                new_s["password_min_length"] is not None and \
                new_s["password_min_length"] < \
                old_s["password_min_length"]:
            regressions.append(
                f"password min length "
                f"{old_s['password_min_length']:g}->"
                f"{new_s['password_min_length']:g}")
        if old_s["compliance_required"] is True and \
                new_s["compliance_required"] is False:
            regressions.append("device compliance no longer required")
        if regressions:
            c.add(Severity.MEDIUM, "diff.fleet_policy_weakened",
                  f"Fleet policy weakened at {fname}",
                  "Fleet policy weakened since the baseline: "
                  + "; ".join(regressions) + ".",
                  subject=fname, evidence="; ".join(regressions),
                  remediation="Restore the baseline fleet policy.",
                  cwe="CWE-693")

        for host_key, device in sorted(new_fleet["devices"].items()):
            if not device["active"]:
                continue
            previous = old_fleet["devices"].get(host_key)
            subject = f"{fname}:{host_key}"
            host = device["host"]
            evidence = f"host={host}"
            if previous is None:
                # New host in an existing fleet: only the sharp
                # regressions count, benign growth stays silent.
                if device["critical"] and device["eol"]:
                    c.add(Severity.HIGH, "diff.eol_os_newly_active",
                          f"New critical host on end-of-life OS: "
                          f"{host} ({fname})",
                          "A critical host running an end-of-life "
                          "OS appeared in the fleet since the "
                          "baseline.",
                          subject=subject, evidence=evidence,
                          remediation="Upgrade/replace the OS "
                                      "before production use.",
                          cwe="CWE-1104")
                if device["critical"] and device["kev_missing"]:
                    c.add(Severity.HIGH,
                          "diff.new_kev_missing_critical_host",
                          f"New critical host missing KEV patches: "
                          f"{host} ({fname})",
                          "A critical host missing known-exploited "
                          "patches appeared since the baseline.",
                          subject=subject, evidence=evidence,
                          remediation="Patch KEV items before "
                                      "production use.",
                          cwe="CWE-1104")
                continue
            if not previous["active"]:
                continue

            # Local admins.
            old_admins = {a["key"]: a for a in previous["admins"]}
            for admin in device["admins"]:
                if not admin["active"]:
                    continue
                before = old_admins.get(admin["key"])
                if before is not None and not before["active"]:
                    c.add(Severity.HIGH,
                          "diff.disabled_account_reenabled",
                          f"Disabled local admin re-enabled: "
                          f"{admin['name']} on {host} ({fname})",
                          "A disabled local-admin account is active "
                          "again since the baseline.",
                          subject=f"{subject}:{admin['key']}",
                          evidence=evidence,
                          remediation="Disable it and audit who "
                                      "re-enabled it.",
                          cwe="CWE-613")
                elif before is None and device["critical"]:
                    c.add(Severity.HIGH,
                          "diff.new_local_admin_critical_host",
                          f"New local admin on critical host: "
                          f"{admin['name']} on {host} ({fname})",
                          "A local-admin account was added to a "
                          "critical host since the baseline.",
                          subject=f"{subject}:{admin['key']}",
                          evidence=evidence,
                          remediation="Confirm approval/expiry; "
                                      "prefer LAPS/JIT elevation.",
                          cwe="CWE-732")

            if (previous["edr_present"] is True
                    and device["edr_present"] is False) or \
                    (previous["edr_tamper"] is True
                     and device["edr_tamper"] is False):
                c.add(Severity.HIGH,
                      "diff.edr_removed_or_tamper_disabled",
                      f"EDR removed or tamper protection disabled: "
                      f"{host} ({fname})",
                      "The EDR sensor was removed or its tamper "
                      "protection disabled since the baseline.",
                      subject=subject, evidence=evidence,
                      remediation="Restore the sensor and tamper "
                                  "protection; investigate.",
                      cwe="CWE-693")
            firewall_regressions = []
            if previous["firewall_enabled"] is True and \
                    device["firewall_enabled"] is False:
                firewall_regressions.append("firewall disabled")
            if not previous["firewall_default_allow"] and \
                    device["firewall_default_allow"]:
                firewall_regressions.append("default inbound allow")
            if not previous["firewall_any"] and \
                    device["firewall_any"]:
                firewall_regressions.append("any/any inbound rule")
            if firewall_regressions:
                c.add(Severity.HIGH, "diff.firewall_weakened",
                      f"Host firewall weakened: {host} ({fname})",
                      "Host firewall posture weakened since the "
                      "baseline: " + "; ".join(firewall_regressions)
                      + ".",
                      subject=subject,
                      evidence=evidence + " "
                      + "; ".join(firewall_regressions),
                      remediation="Restore baseline firewall policy.",
                      cwe="CWE-693")
            if previous["disk_encryption"] is True and \
                    device["disk_encryption"] is False:
                c.add(Severity.HIGH, "diff.disk_encryption_disabled",
                      f"Disk encryption disabled: {host} ({fname})",
                      "Disk encryption was turned off since the "
                      "baseline.",
                      subject=subject, evidence=evidence,
                      remediation="Re-encrypt and escrow recovery "
                                  "keys.",
                      cwe="CWE-311")
            cred_regressions = [
                label for label, before, now in (
                    ("LSASS PPL", previous["lsass_ppl"],
                     device["lsass_ppl"]),
                    ("Credential Guard",
                     previous["credential_guard"],
                     device["credential_guard"]))
                if before is True and now is False]
            if previous["wdigest"] is False and \
                    device["wdigest"] is True:
                cred_regressions.append("WDigest plaintext caching")
            if cred_regressions:
                c.add(Severity.HIGH,
                      "diff.credential_protection_weakened",
                      f"Credential protection weakened: {host} "
                      f"({fname})",
                      "Credential protection weakened since the "
                      "baseline: " + "; ".join(cred_regressions)
                      + ".",
                      subject=subject,
                      evidence=evidence + " "
                      + "; ".join(cred_regressions),
                      remediation="Restore LSASS PPL/Credential "
                                  "Guard; disable WDigest "
                                  "plaintext caching.",
                      cwe="CWE-522")
            gained_remote = _remote_internet(device) - \
                _remote_internet(previous)
            if gained_remote:
                c.add(Severity.HIGH, "diff.remote_access_newly_exposed",
                      f"Remote access newly internet-exposed: "
                      f"{host} ({fname})",
                      "Remote access became internet/any-source "
                      "exposed since the baseline: "
                      + ", ".join(sorted(gained_remote)) + ".",
                      subject=subject, evidence=evidence,
                      remediation="Gateway/VPN with MFA; restrict "
                                  "source networks.",
                      cwe="CWE-862")
            cleartext_gained = _cleartext(device) - \
                _cleartext(previous)
            if cleartext_gained or (previous["smbv1"] is False
                                    and device["smbv1"] is True):
                c.add(Severity.MEDIUM,
                      "diff.cleartext_or_smbv1_enabled",
                      f"Cleartext protocol / SMBv1 enabled: {host} "
                      f"({fname})",
                      "A cleartext management protocol or SMBv1 "
                      "was enabled since the baseline.",
                      subject=subject, evidence=evidence,
                      remediation="Disable SMBv1 and cleartext "
                                  "management protocols.",
                      cwe="CWE-319")
            kev_gained = device["kev_missing"] - \
                previous["kev_missing"]
            patch_crossed = previous["patch_age_days"] is not None \
                and device["patch_age_days"] is not None \
                and previous["patch_age_days"] <= 90 \
                < device["patch_age_days"]
            if device["critical"] and (kev_gained or patch_crossed):
                c.add(Severity.HIGH,
                      "diff.new_kev_missing_critical_host",
                      f"Critical host newly missing KEV patches / "
                      f"patch-stale: {host} ({fname})",
                      "A critical host gained missing "
                      "known-exploited patches or crossed 90 days "
                      "without patching since the baseline.",
                      subject=subject,
                      evidence=evidence + " kev="
                      + (",".join(sorted(kev_gained)[:5]) or "-"),
                      remediation="Patch KEV items first.",
                      cwe="CWE-1104")
            broad_gained = {p.lower()
                            for p in device["broad_exclusions"]} - \
                {p.lower() for p in previous["broad_exclusions"]}
            if broad_gained:
                c.add(Severity.HIGH, "diff.broad_exclusion_added",
                      f"Broad EDR exclusion added: {host} ({fname})",
                      "A whole-drive/all-files EDR exclusion was "
                      "added since the baseline.",
                      subject=subject,
                      evidence=evidence + " exclusions="
                      + ",".join(sorted(broad_gained)[:3]),
                      remediation="Narrow the exclusion with owner "
                                  "and expiry.",
                      cwe="CWE-693")
            if previous["audit_logging"] is True and \
                    device["audit_logging"] is False:
                c.add(Severity.MEDIUM, "diff.audit_logging_disabled",
                      f"Audit logging disabled: {host} ({fname})",
                      "Audit logging/forwarding was turned off "
                      "since the baseline.",
                      subject=subject, evidence=evidence,
                      remediation="Restore audit logging and "
                                  "off-host forwarding.",
                      cwe="CWE-778")
            platform_regressions = [
                label for label, before, now in (
                    ("Secure Boot", previous["secure_boot"],
                     device["secure_boot"]),
                    ("SIP", previous["sip"], device["sip"]),
                    ("HVCI", previous["hvci"], device["hvci"]))
                if before is True and now is False]
            if platform_regressions:
                c.add(Severity.MEDIUM,
                      "diff.platform_protection_disabled",
                      f"Platform protection disabled: {host} "
                      f"({fname})",
                      "Platform protection disabled since the "
                      "baseline: " + "; ".join(platform_regressions)
                      + ".",
                      subject=subject, evidence=evidence,
                      remediation="Re-enable platform protections; "
                                  "investigate.",
                      cwe="CWE-693")
            unmanaged = previous["managed"] is True and \
                device["managed"] is False
            ownerless = device["critical"] and \
                bool(previous["owners"]) and \
                device["owner_present"] and not device["owners"]
            if unmanaged or ownerless:
                c.add(Severity.MEDIUM,
                      "diff.device_became_unmanaged_or_ownerless",
                      f"Device became unmanaged/ownerless: {host} "
                      f"({fname})",
                      "A device left management enrolment or a "
                      "critical host lost its owner since the "
                      "baseline.",
                      subject=subject, evidence=evidence,
                      remediation="Re-enrol under management and "
                                  "assign an owner.",
                      cwe="CWE-862")
            gained_paths = _privesc_paths(device) - \
                _privesc_paths(previous)
            if gained_paths:
                c.add(Severity.HIGH,
                      "diff.privileged_service_path_added",
                      f"Privileged service escalation path added: "
                      f"{host} ({fname})",
                      "A writable/unquoted privileged service "
                      "path appeared since the baseline (inferred "
                      "from provided facts, not exercised).",
                      subject=subject,
                      evidence=evidence + " services="
                      + ",".join(sorted(gained_paths)[:5]),
                      remediation="Remove low-privilege write "
                                  "access; quote service paths.",
                      cwe="CWE-732", tier="simulated")
            if device["eol"] and not previous["eol"]:
                c.add(Severity.HIGH, "diff.eol_os_newly_active",
                      f"Host moved to end-of-life OS: {host} "
                      f"({fname})",
                      "A host's OS became end-of-life (downgrade "
                      "or support expiry recorded) since the "
                      "baseline.",
                      subject=subject, evidence=evidence,
                      remediation="Upgrade/replace the OS or "
                                  "isolate the host.",
                      cwe="CWE-1104")

    # New shared local-admin credentials (cross-fleet).
    for fp in sorted(_shared_fingerprints(cur)
                     - _shared_fingerprints(base)):
        c.add(Severity.HIGH,
              "diff.new_shared_local_admin_credential",
              "Local-admin credential now shared across hosts",
              "A local-admin credential fingerprint became active "
              "on more than one host since the baseline.",
              subject=f"cred:{fp[:8]}",
              evidence=f"fingerprint={_mask(fp)}",
              remediation="Unique per-host passwords (LAPS); "
                          "rotate the shared one.",
              cwe="CWE-321")

    # Shadow-host auth events.
    if base["events_present"] and cur["events_present"]:
        known = {d["key"] for f in cur["fleets"]
                 for d in f["devices"].values()}
        base_unknown = {e["host"].lower() for e in base["events"]
                        if e["success"] and e["host"]}
        for event in cur["events"]:
            host_key = event["host"].lower()
            if not event["success"] or not host_key:
                continue
            if host_key in known or host_key in base_unknown:
                continue
            if _known_system_host(event["host"]):
                continue
            c.add(Severity.MEDIUM, "diff.new_shadow_host_event",
                  f"New shadow-host auth event: {event['host']}",
                  "Successful auth from a host absent from the "
                  "inventory appeared since the baseline "
                  "aggregates.",
                  subject=host_key,
                  evidence=f"host={event['host']} "
                           f"account={event['account'] or '-'} "
                           f"count={int(event['count'])}",
                  remediation="Identify/enrol the host or block "
                              "it; complete the inventory.",
                  cwe="CWE-862")

    findings = _sorted(c.findings)
    summary = {
        "baseline": _inventory(base), "current": _inventory(cur),
        "findings": len(findings),
        "intel_version": HOST_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }
    return findings, summary
