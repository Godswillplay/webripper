"""Network infrastructure posture, reachability simulation and segmentation lane.

Clean-room, offline analysis of operator-provided network scan/config data:
- Exposed services & dangerous ports (structured JSON/YAML, Nmap XML, Nmap
  text/greppable, Masscan JSON)
- Firewall / ACL rules (structured dicts, iptables-save, Cisco ASA/IOS ACLs,
  pf-style lines, key-value configs)
- Deterministic reachability simulation with ordered first-match-wins ACL
  evaluation (honoring priority, CIDR containment, zones, protocol, port
  ranges, explicit deny precedence) and multi-hop BFS pivot + choke-point
  analysis via :class:`app.graph_engine.Graph`
- Network segmentation & trust-boundary checks (untrusted->data/mgmt,
  DMZ->internal, prod/non-prod bridge, OT/IT convergence, guest->corp,
  flat network, east-west lateral filtering)
- NAT/port-forwarding, device management plane, SNMP posture, VPN/tunnel
  encryption & split-tunnel, and VPC/network peering trust checks

Nothing here contacts a host, scans a network, or modifies a device.
Direct scan/config facts are tier ``observed``; policy-evaluation,
reachability-graph, segmentation, shadowing and choke-point results are
tier ``simulated``.  No finding produced from provided data is ever
``VERIFIED``.  Absence findings (e.g. missing default deny on a complete
ruleset) cap at ``POSSIBLE``.  Secret-looking values (SNMP communities,
VPN PSKs, passwords, tokens, API keys) are redacted before reaching
evidence or metadata.

Wave 24 adds offline corpus discovery + snapshot differential over
network snapshots and flow-event aggregates (``app.network_diff``);
flow aggregates are provided data, never VERIFIED, and discovery is
corpus-seeded offline.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from .graph_engine import Graph
from .ingest import (
    parse_json_bounded,
    parse_xml_bounded,
    parse_yaml_bounded,
    read_file_bounded,
)
from .models import Finding, ScanResult, Severity

# ---------------------------------------------------------------------------
# Constants & bounds
# ---------------------------------------------------------------------------

CATEGORY = "network_infra"
LANE_ID = "network_infra"

MAX_FILES = 200
MAX_FILE_BYTES = 4_000_000
MAX_WALK_DIRS = 5000
MAX_LINES = 100_000
MAX_LINE_CHARS = 8192
MAX_ZONES = 2000
MAX_HOSTS = 5000
MAX_PORTS_PER_HOST = 1000
MAX_RULES = 10_000
MAX_DEVICES = 2000
MAX_VPNS = 1000
MAX_PEERINGS = 1000
MAX_NAT_RULES = 2000
MAX_FINDINGS = 1000
MAX_PER_CHECK = 100
MAX_PATHS_REPORTED = 100
EVIDENCE_CHARS = 480

# ---------------------------------------------------------------------------
# Check catalog (32 stable IDs)
# ---------------------------------------------------------------------------

# name -> (severity, title, description, remediation, tier, cwe)
_CATALOG: Dict[str, Tuple[Severity, str, str, str, str, str]] = {}


def _reg(name: str, sev: Severity, title: str, desc: str,
         remediation: str, *, tier: str = "observed",
         cwe: str = "CWE-284") -> None:
    _CATALOG[name] = (sev, title, desc, remediation, tier, cwe)


# Group A — Exposed services & dangerous ports
_reg("exposed_admin_service", Severity.HIGH,
     "Administrative service exposed to untrusted/internet surface",
     "An administrative or remote-management port (SSH, RDP, WinRM, Telnet, "
     "VNC, IPMI, SNMP, SMB, NetBIOS) is exposed on an internet-facing host "
     "or untrusted zone in the provided scan data.",
     "Restrict administrative services to a private management plane behind "
     "a bastion/VPN with MFA and source-IP allowlisting.",
     cwe="CWE-200")
_reg("exposed_database_service", Severity.CRITICAL,
     "Database or cache service exposed to untrusted/internet surface",
     "A database, cache or search service port is exposed on an "
     "internet-facing host or untrusted zone in the provided scan data.",
     "Place databases and caches in isolated data subnets with strict ACLs "
     "allowing only authorized application workloads.",
     cwe="CWE-200")
_reg("exposed_container_or_orch_api", Severity.CRITICAL,
     "Container runtime or orchestration API exposed",
     "An exposed Docker Engine API (2375), Kubernetes API (6443), kubelet "
     "(10250) or etcd (2379) port was observed on an untrusted or "
     "internet-facing host.",
     "Bind container/orchestration APIs to private management interfaces "
     "with mTLS and RBAC; disable unencrypted Docker TCP port 2375.",
     cwe="CWE-284")
_reg("cleartext_legacy_protocol", Severity.HIGH,
     "Cleartext or legacy network protocol enabled",
     "A legacy unencrypted protocol (Telnet, FTP, TFTP, rsh/rlogin/rexec, "
     "LDAP 389, SNMPv1/v2c) is open in the provided scan data, risking "
     "credential and data interception.",
     "Disable legacy cleartext protocols and migrate to encrypted "
     "equivalents (SSH, SFTP, LDAPS, HTTPS, SNMPv3 authPriv).",
     cwe="CWE-319")
_reg("deprecated_service_banner", Severity.MEDIUM,
     "Deprecated or outdated service version banner observed",
     "A service banner in the provided scan data advertises an older "
     "version commonly affected by known vulnerabilities or lacking modern "
     "cryptographic defaults.",
     "Upgrade the affected service to a supported release and suppress "
     "verbose version banners where feasible.",
     cwe="CWE-1104")
_reg("unauthenticated_service_indicator", Severity.HIGH,
     "Unauthenticated or anonymous service indicator observed",
     "The provided scan data indicates a service allows unauthenticated "
     "or anonymous access (e.g. NOAUTH disabled, anonymous FTP, open "
     "Elasticsearch, VNC no-auth, SNMP public).",
     "Enable strong authentication and least-privilege authorization; "
     "restrict reachability to trusted clients only.",
     cwe="CWE-306")
_reg("broad_service_binding", Severity.MEDIUM,
     "Internal or administrative service bound to all interfaces (0.0.0.0/::)",
     "A service intended for local or restricted access is bound to "
     "0.0.0.0 or :: in the provided config/scan data, increasing lateral "
     "and accidental exposure.",
     "Bind internal and management services to loopback or a dedicated "
     "private interface IP and enforce host firewall rules.",
     cwe="CWE-1327")
_reg("excessive_open_ports", Severity.LOW,
     "Host exposes an excessive number of open ports",
     "A single host exposes 15 or more open ports in the provided scan "
     "data, suggesting an unhardened surface or missing host filtering.",
     "Disable unnecessary services and apply a default-deny host firewall "
     "exposing only required application ports.",
     cwe="CWE-16")

# Group B — Firewall / ACL rules
_reg("fw_any_any_allow", Severity.CRITICAL,
     "Overly permissive firewall/ACL rule allows any source to any destination",
     "An allow/permit rule matches any source, any destination, any "
     "protocol and any port, effectively bypassing firewall enforcement.",
     "Replace any-any allow rules with narrow source, destination, "
     "protocol and port rules following least privilege.",
     cwe="CWE-284")
_reg("fw_internet_allow_all_ports", Severity.HIGH,
     "Allow rule permits untrusted/internet access to all or wide port ranges",
     "An inbound allow rule permits traffic from 0.0.0.0/0, ::/0 or "
     "untrusted sources across all ports or a wide port range (>=1000).",
     "Restrict inbound internet rules to specific required application "
     "ports (e.g. 443/tcp) and destinations.",
     cwe="CWE-284")
_reg("fw_internet_admin_port_allow", Severity.HIGH,
     "Allow rule permits untrusted/internet access to administrative port",
     "An inbound allow rule permits untrusted or internet sources to reach "
     "an administrative/management port (SSH, RDP, WinRM, Telnet, VNC, "
     "SNMP, SMB, IPMI).",
     "Remove internet-wide admin port allowances; require VPN/bastion "
     "access with MFA and narrow CIDR allowlists.",
     cwe="CWE-284")
_reg("fw_internet_data_port_allow", Severity.CRITICAL,
     "Allow rule permits untrusted/internet access to database/cache/orch port",
     "An inbound allow rule permits untrusted or internet sources to reach "
     "a database, cache, search or container orchestration port.",
     "Remove internet ingress to data and orchestration ports; allow only "
     "authorized internal application tiers.",
     cwe="CWE-284")
_reg("fw_unrestricted_egress", Severity.MEDIUM,
     "Unrestricted outbound/egress allow rule from internal or DMZ zone",
     "An egress allow rule permits unrestricted outbound traffic (any "
     "destination, protocol and port), easing command-and-control and "
     "data exfiltration.",
     "Restrict egress to approved destinations, proxies and ports; log "
     "blocked outbound attempts.",
     cwe="CWE-284")
_reg("fw_missing_default_deny", Severity.MEDIUM,
     "Complete firewall ruleset lacks an explicit default-deny rule",
     "No trailing deny/drop rule or default_action=deny appears in the "
     "provided complete ruleset. A partial export can also explain an "
     "absence.",
     "Add an explicit deny/drop catch-all rule with logging at the end "
     "of the policy and set default action to deny.",
     cwe="CWE-276")
_reg("fw_shadowed_rule", Severity.LOW,
     "Firewall/ACL rule is shadowed by an earlier broader rule",
     "Policy simulation indicates an earlier rule matches a superset of "
     "traffic (source, destination, protocol, port), preventing this later "
     "rule from ever taking effect.",
     "Reorder specific deny/allow rules ahead of broader rules and prune "
     "dead shadowed entries.",
     tier="simulated", cwe="CWE-16")
_reg("fw_rule_unlogged", Severity.LOW,
     "High-risk allow rule has logging disabled",
     "An internet-facing, admin, data or any-any allow rule explicitly "
     "sets logging disabled, reducing detection and forensic visibility.",
     "Enable hit logging on perimeter, admin, data and broad firewall rules "
     "and forward logs to a central SIEM.",
     cwe="CWE-778")
_reg("fw_disabled_or_permissive_policy", Severity.HIGH,
     "Firewall disabled or default policy set to ACCEPT/ALLOW",
     "The provided firewall policy is explicitly disabled or configured "
     "with a permissive default action (ACCEPT/ALLOW).",
     "Enable the firewall and configure a default-deny/drop baseline "
     "policy for inbound and lateral traffic.",
     cwe="CWE-276")

# Group C — Segmentation & trust boundaries
_reg("segmentation_untrusted_to_data", Severity.CRITICAL,
     "Simulated reachability path from untrusted zone to data/DB/PCI zone",
     "Policy simulation found an allowed path from an untrusted, internet "
     "or guest zone to a data, database, PCI or CDE zone.",
     "Enforce multi-tier segmentation blocking direct untrusted access to "
     "data zones; mediate traffic through hardened app/API tiers.",
     tier="simulated", cwe="CWE-284")
_reg("segmentation_untrusted_to_mgmt", Severity.CRITICAL,
     "Simulated reachability path from untrusted zone to management zone",
     "Policy simulation found an allowed path from an untrusted, internet "
     "or guest zone to a management/out-of-band zone.",
     "Isolate management planes from untrusted networks and require "
     "authenticated jump hosts/bastions with MFA.",
     tier="simulated", cwe="CWE-284")
_reg("segmentation_dmz_to_internal_broad", Severity.HIGH,
     "Broad reachability allowed from DMZ to internal zone",
     "Policy simulation found broad (any protocol/port or wide port range) "
     "access from a DMZ zone into an internal, app, corp, data or mgmt zone.",
     "Restrict DMZ-to-internal rules to exact required service IPs and "
     "ports with stateful inspection and egress controls.",
     tier="simulated", cwe="CWE-284")
_reg("segmentation_prod_nonprod_bridge", Severity.HIGH,
     "Network bridge allowed between production and non-production zones",
     "Policy simulation found broad or bidirectional access between a "
     "dev/staging/test zone and a prod/PCI/CDE zone.",
     "Separate production and non-production networks with explicit deny "
     "rules; permit only strictly scoped CI/CD artifact promotion flows.",
     tier="simulated", cwe="CWE-284")
_reg("segmentation_ot_it_convergence", Severity.CRITICAL,
     "Unfiltered or broad path between IT/untrusted and OT/ICS zone",
     "Policy simulation found broad or direct access from IT, corp or "
     "untrusted zones into an OT/ICS/SCADA zone.",
     "Enforce Purdue-model conduits with a dedicated OT DMZ, strict "
     "allowlisted protocols and unidirectional gateways where practical.",
     tier="simulated", cwe="CWE-284")
_reg("segmentation_guest_to_corp", Severity.HIGH,
     "Simulated reachability path from guest/BYOD zone to corporate zone",
     "Policy simulation found an allowed path from a guest or BYOD zone "
     "into corporate, internal, data or management zones.",
     "Isolate guest VLANs with internet-only egress and block all RFC1918 "
     "routing toward internal networks.",
     tier="simulated", cwe="CWE-284")
_reg("segmentation_flat_network", Severity.MEDIUM,
     "Multiple distinct host roles share a flat, unsegmented network",
     "Hosts with distinct sensitivity roles (e.g. web, app, database, "
     "management) share a single subnet/zone with no segmentation boundary.",
     "Separate web, application, database and management roles into "
     "dedicated VLANs/subnets with least-privilege ACLs.",
     cwe="CWE-284")
_reg("segmentation_missing_east_west_filter", Severity.MEDIUM,
     "Intra-zone east-west lateral access exposes sensitive roles broadly",
     "Policy simulation indicates an intra-zone or broad subnet rule "
     "allows lateral reachability to database or administrative hosts "
     "without narrow source scoping.",
     "Apply micro-segmentation or host-based firewalls restricting "
     "east-west traffic to authorized workload identities and ports.",
     tier="simulated", cwe="CWE-284")

# Group D — Reachability simulation & graph analytics
_reg("reachability_multi_hop_pivot", Severity.HIGH,
     "Simulated multi-hop pivot path reaches sensitive zone",
     "Graph reachability analysis over the provided policy found a "
     "multi-hop path (>=2 hops) from an untrusted, internet, guest or DMZ "
     "zone through intermediate zone(s) to a sensitive target zone.",
     "Break unnecessary transitive paths by tightening intermediate zone "
     "egress and requiring strong authentication/isolation per hop.",
     tier="simulated", cwe="CWE-284")
_reg("reachability_choke_point", Severity.MEDIUM,
     "Network choke point concentrates multiple paths to sensitive zones",
     "Removal-impact analysis over the reachability graph identified an "
     "intermediate node whose hardening or segmentation disconnects "
     "multiple simulated attack paths.",
     "Prioritize hardening, monitoring and strict egress allowlisting on "
     "the identified choke-point node.",
     tier="simulated", cwe="CWE-284")
_reg("nat_port_forward_sensitive", Severity.HIGH,
     "NAT/port-forward exposes internal admin, data or cleartext service",
     "A NAT rule, port forward or load balancer maps an external/public "
     "port to an internal administrative, database, orchestration or "
     "cleartext service.",
     "Remove public port forwards to internal admin/data services; route "
     "external access through TLS-terminating gateways or VPNs.",
     cwe="CWE-200")

# Group E — Network devices, VPN & peering
_reg("mgmt_plane_exposed", Severity.HIGH,
     "Network device management plane exposed or missing ACL",
     "A router, switch, firewall or appliance exposes its management "
     "interface without a restricting management ACL or over insecure "
     "protocols.",
     "Restrict device management to an out-of-band VLAN with explicit "
     "source ACLs and allow only SSHv2/HTTPS/SNMPv3.",
     cwe="CWE-284")
_reg("snmp_weak_config", Severity.HIGH,
     "Weak SNMP version (v1/v2c) or default community string configured",
     "SNMPv1/v2c or a default/weak community string is configured in the "
     "provided device export (value redacted).",
     "Disable SNMPv1/v2c and migrate to SNMPv3 with authPriv (SHA-256 + "
     "AES) and management ACL restrictions.",
     cwe="CWE-798")
_reg("vpn_weak_or_split_tunnel", Severity.HIGH,
     "VPN/tunnel uses deprecated crypto/protocol or unrestricted split tunnel",
     "A VPN or tunnel configuration uses weak protocols/ciphers (PPTP, "
     "DES/3DES, RC4, MD5, IKEv1) or permits split tunneling without MFA.",
     "Migrate to WireGuard or IPsec IKEv2 with AES-256-GCM/SHA-256+, "
     "enforce MFA, and disable split tunneling unless explicitly mediated.",
     cwe="CWE-327")
_reg("peering_broad_trust", Severity.HIGH,
     "Network/VPC peering allows broad unfiltered trust across zones",
     "A peering or interconnect links distinct trust zones or broad CIDRs "
     "without route filtering or ACL restrictions.",
     "Apply strict route filtering and stateful ACLs/security groups on "
     "peered links allowing only explicitly required flows.",
     cwe="CWE-284")

CHECK_IDS: Tuple[str, ...] = tuple(f"{LANE_ID}.{k}" for k in _CATALOG)

# ---------------------------------------------------------------------------
# Reference tables
# ---------------------------------------------------------------------------

_ADMIN_PORTS = {
    22: "ssh", 23: "telnet", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 161: "snmp", 162: "snmptrap", 389: "ldap",
    445: "smb", 623: "ipmi", 3389: "rdp", 5900: "vnc", 5901: "vnc",
    5985: "winrm-http", 5986: "winrm-https",
}
_DATA_PORTS = {
    1433: "mssql", 1521: "oracle", 3306: "mysql", 5432: "postgresql",
    5984: "couchdb", 6379: "redis", 9042: "cassandra",
    9200: "elasticsearch", 9300: "elasticsearch-transport",
    11211: "memcached", 27017: "mongodb", 27018: "mongodb",
}
_ORCH_PORTS = {
    2375: "docker-api", 2376: "docker-tls", 2379: "etcd",
    2380: "etcd-peer", 6443: "kubernetes-api", 10250: "kubelet",
    10255: "kubelet-ro",
}
_CLEARTEXT_PORTS = {
    21: "ftp", 23: "telnet", 69: "tftp", 161: "snmp", 389: "ldap",
    512: "rexec", 513: "rlogin", 514: "rsh",
}
_MGMT_WEAK_PROTOS = {"telnet", "http", "ftp", "tftp", "snmp", "snmpv1",
                     "snmpv2", "snmpv2c", "rsh", "rlogin"}
_WEAK_VPN_PROTOS = {"pptp", "l2tp", "ikev1", "ipsec-ikev1", "sstp-legacy"}
_WEAK_VPN_ENC = {"des", "3des", "rc4", "md5", "sha1", "none", "null", "export"}
_DEFAULT_SNMP_COMMS = {"public", "private", "community", "snmp", "admin", "read", "write"}

_UNTRUSTED_TRUST = {"internet", "external", "untrusted", "public", "wan"}
_GUEST_TRUST = {"guest", "byod", "visitor", "contractor"}
_DMZ_TRUST = {"dmz", "edge", "perimeter", "frontend"}
_INTERNAL_TRUST = {"internal", "corp", "corporate", "lan", "app", "backend", "office"}
_DATA_TRUST = {"data", "db", "database", "pci", "cde", "restricted", "secret", "vault"}
_MGMT_TRUST = {"mgmt", "management", "oob", "admin", "bastion-backend", "infra-mgmt"}
_OT_TRUST = {"ot", "ics", "scada", "plc", "industrial", "purdue"}
_NONPROD_TRUST = {"dev", "development", "staging", "stage", "test", "qa", "sandbox", "nonprod"}
_PROD_TRUST = {"prod", "production", "cde", "pci"}

_DEPRECATED_BANNER_RE = (
    (re.compile(r"(?i)\bopenssh[/_ ]+(?:[1-6]\.|7\.[0-3](?!\d))"), "OpenSSH < 7.4"),
    (re.compile(r"(?i)\bapache[/ ]+2\.(?:0|2)(?!\d)"), "Apache 2.0/2.2"),
    (re.compile(r"(?i)\bnginx[/ ]+1\.(?:[0-9]|1[0-5])(?!\d)"), "nginx < 1.16"),
    (re.compile(r"(?i)\bvsftpd[/ ]+2\.3\.4(?!\d)"), "vsftpd 2.3.4"),
    (re.compile(r"(?i)\bsmbv?1\b|\bnt lm 0\.12\b"), "SMBv1"),
    (re.compile(r"(?i)\bopenssl[/ ]+(?:0\.9|1\.0\.[0-2])(?!\d)"), "OpenSSL <= 1.0.2"),
    (re.compile(r"(?i)\bphp[/ ]+(?:5\.|7\.[0-3](?!\d))"), "PHP < 7.4"),
)
_UNAUTH_BANNER_RE = re.compile(
    r"(?i)(noauth\s+(?:disabled|off|false)|anonymous\s+(?:ftp|login|access)"
    r"|authentication\s*[:=]\s*(?:none|disabled|false)|unauthenticated"
    r"|no[- ]auth(?:entication)?|security\s+type\s+none)")

_SECRET_KEY_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|"
    r"psk|pre[_-]?shared|community|credential|auth[_-]?key|priv[_-]?key)")
_SECRET_INLINE_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|psk|"
    r"community|snmp_community)\s*[:=]\s*(\"[^\"]*\"|'[^']*'|\S+)")

# ---------------------------------------------------------------------------
# Redaction & coercion helpers
# ---------------------------------------------------------------------------


def _redact_token(value: Any) -> str:
    text = str(value or "")
    digest = hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:8]
    return f"[redacted sha256:{digest} len={len(text)}]"


def sanitize(obj: Any, _depth: int = 0) -> Any:
    if _depth > 8:
        return "[truncated]"
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in list(obj.items())[:200]:
            ks = str(k)
            if _SECRET_KEY_RE.search(ks) and not isinstance(v, (dict, list)):
                out[ks] = _redact_token(v)
            else:
                out[ks] = sanitize(v, _depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [sanitize(v, _depth + 1) for v in obj[:200]]
    if isinstance(obj, str):
        return _SECRET_INLINE_RE.sub(
            lambda m: f"{m.group(1)}={_redact_token(m.group(2))}", obj)
    return obj


def _ev(value: Any) -> str:
    return str(sanitize(value))[:EVIDENCE_CHARS]


def _bool(val: Any) -> Optional[bool]:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "enabled", "on", "open"):
            return True
        if low in ("false", "0", "no", "disabled", "off", "none"):
            return False
    return None


def _as_list(val: Any, cap: int) -> List[Any]:
    if val is None:
        return []
    if isinstance(val, (list, tuple, set)):
        return list(val)[:cap]
    return [val]


def _str_list(val: Any) -> List[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [s.strip() for s in re.split(r"[,;\s]+", val) if s.strip()]
    if isinstance(val, (list, tuple, set)):
        return [str(x).strip() for x in val if str(x).strip()]
    return [str(val).strip()] if str(val).strip() else []


def _parse_network(value: str) -> Optional[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]]:
    raw = str(value or "").strip().lower()
    if raw in ("any", "*", "all", "internet", "0.0.0.0/0", "::/0"):
        return ipaddress.ip_network("0.0.0.0/0", strict=False) if ":" not in raw else ipaddress.ip_network("::/0", strict=False)
    try:
        if "/" in raw:
            return ipaddress.ip_network(raw, strict=False)
        ip = ipaddress.ip_address(raw)
        return ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}", strict=False)
    except ValueError:
        return None


def _is_any_addr(value: str) -> bool:
    raw = str(value or "").strip().lower()
    return raw in ("", "any", "*", "all", "internet", "external",
                   "0.0.0.0/0", "::/0", "0.0.0.0", "::")


def _is_loopback_ip(value: str) -> bool:
    raw = str(value or "").strip().lower()
    if raw == "localhost":
        return True
    try:
        return ipaddress.ip_address(raw.split("/")[0]).is_loopback
    except ValueError:
        return False


def _is_public_ip(value: str) -> bool:
    raw = str(value or "").strip()
    if not raw:
        return False
    try:
        ip = ipaddress.ip_address(raw.split("/")[0])
    except ValueError:
        return False
    # RFC 5737 TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
    # are commonly used in local fixtures to represent internet/public hosts.
    doc_nets = (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    )
    if any(ip in n for n in doc_nets):
        return True
    return bool(ip.is_global and not ip.is_private and not ip.is_loopback)


def _parse_port_spec(spec: Any) -> Tuple[int, int]:
    """Return inclusive (lo, hi) port range; (0, 65535) means any port."""
    if spec is None or str(spec).strip().lower() in ("", "any", "*", "all"):
        return (0, 65535)
    if isinstance(spec, int):
        p = max(0, min(65535, spec))
        return (p, p)
    s = str(spec).strip().lower()
    if s.isdigit():
        p = max(0, min(65535, int(s)))
        return (p, p)
    m = re.match(r"^(\d+)\s*[-:]\s*(\d+)$", s)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        if lo > hi:
            lo, hi = hi, lo
        return (max(0, lo), min(65535, hi))
    # Named common ports
    named = {"ssh": 22, "telnet": 23, "ftp": 21, "http": 80, "https": 443,
             "rdp": 3389, "smb": 445, "mysql": 3306, "postgres": 5432,
             "postgresql": 5432, "redis": 6379, "mongodb": 27017, "snmp": 161,
             "dns": 53, "ldap": 389, "ldaps": 636, "winrm": 5985}
    if s in named:
        return (named[s], named[s])
    return (0, 65535)


def _port_range_contains(outer: Tuple[int, int], inner: Tuple[int, int]) -> bool:
    return outer[0] <= inner[0] and inner[1] <= outer[1]


def _port_range_overlaps_set(pr: Tuple[int, int], ports: Iterable[int]) -> List[int]:
    lo, hi = pr
    return sorted(p for p in ports if lo <= p <= hi)


def _is_broad_port_range(pr: Tuple[int, int]) -> bool:
    return (pr[1] - pr[0]) >= 999 or pr == (0, 65535)


def _proto_norm(proto: Any) -> str:
    p = str(proto or "any").strip().lower()
    if p in ("", "any", "all", "*", "ip"):
        return "any"
    return p


def _proto_contains(outer: str, inner: str) -> bool:
    return outer == "any" or outer == inner


def _infer_trust(zone_id: str, explicit: str = "") -> str:
    val = str(explicit or zone_id or "").strip().lower()
    for bucket, names in (
        ("internet", _UNTRUSTED_TRUST),
        ("guest", _GUEST_TRUST),
        ("dmz", _DMZ_TRUST),
        ("ot", _OT_TRUST),
        ("mgmt", _MGMT_TRUST),
        ("data", _DATA_TRUST),
        ("nonprod", _NONPROD_TRUST),
        ("prod", _PROD_TRUST),
        ("internal", _INTERNAL_TRUST),
    ):
        if val in names or any(tok in val for tok in names):
            return bucket
    return explicit.strip().lower() if explicit else "unknown"


# ---------------------------------------------------------------------------
# Normalized data model
# ---------------------------------------------------------------------------


@dataclass
class _Zone:
    id: str
    cidr: str = ""
    trust: str = "unknown"
    net: Optional[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = None


@dataclass
class _Port:
    port: int
    proto: str = "tcp"
    state: str = "open"
    service: str = ""
    banner: str = ""
    bind: str = ""
    auth: Optional[bool] = None


@dataclass
class _Host:
    id: str
    ip: str = ""
    zone: str = ""
    role: str = ""
    internet_facing: bool = False
    bind: str = ""
    ports: List[_Port] = field(default_factory=list)


@dataclass
class _Rule:
    id: str
    index: int
    priority: int
    action: str          # "allow" or "deny"
    direction: str       # "inbound", "outbound", "both"
    src: str
    dst: str
    proto: str
    port_range: Tuple[int, int]
    port_raw: str
    log: Optional[bool] = None
    enabled: bool = True
    raw: str = ""


@dataclass
class _Model:
    zones: Dict[str, _Zone] = field(default_factory=dict)
    hosts: List[_Host] = field(default_factory=list)
    rules: List[_Rule] = field(default_factory=list)
    nat_rules: List[Dict[str, Any]] = field(default_factory=list)
    devices: List[Dict[str, Any]] = field(default_factory=list)
    vpns: List[Dict[str, Any]] = field(default_factory=list)
    peerings: List[Dict[str, Any]] = field(default_factory=list)
    fw_enabled: Optional[bool] = None
    fw_default_action: str = ""
    inventory_complete: bool = False
    truncated: bool = False
    errors: List[str] = field(default_factory=list)
    kv_flags: Dict[str, str] = field(default_factory=dict)


@dataclass
class NetworkInfraAnalysis:
    findings: List[Finding] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    reachability: Dict[str, Any] = field(default_factory=dict)
    segmentation: Dict[str, Any] = field(default_factory=dict)
    exposed_services: List[Dict[str, Any]] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    truncated: bool = False
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_scan_result(self) -> ScanResult:
        meta: Dict[str, Any] = {
            "tier": "observed",
            "sources": list(self.sources[:MAX_FILES]),
            "summary": dict(self.summary),
            "reachability": dict(self.reachability),
            "segmentation": dict(self.segmentation),
            "exposed_services": list(self.exposed_services[:200]),
            "check_ids": sorted({
                f.metadata.get("check_id", "")
                for f in self.findings
                if isinstance(f.metadata, dict) and f.metadata.get("check_id")
            }),
            "errors": list(self.errors[:100]),
            "truncated": self.truncated,
            "discovery": self.discovery,
            "differential": self.differential,
        }
        return ScanResult(
            scanner_name=LANE_ID,
            description=("Network infrastructure posture, reachability "
                         "simulation and segmentation (offline)"),
            findings=list(self.findings),
            metadata=meta,
        )


# ---------------------------------------------------------------------------
# Finding factory
# ---------------------------------------------------------------------------


class _Emitter:
    def __init__(self, source: str) -> None:
        self.source = source
        self.findings: List[Finding] = []
        self.counts: Counter = Counter()
        self.truncated = False

    def emit(self, name: str, *, title: str = "", evidence: Any = "",
             severity: Optional[Severity] = None,
             confidence: str = "LIKELY",
             tier: Optional[str] = None,
             detail: str = "",
             asset: str = "",
             extra: Optional[Dict[str, Any]] = None) -> None:
        if len(self.findings) >= MAX_FINDINGS:
            self.truncated = True
            return
        if self.counts[name] >= MAX_PER_CHECK:
            return
        base_sev, base_title, desc, rem, base_tier, cwe = _CATALOG[name]
        eff_sev = severity if severity is not None else base_sev
        eff_tier = tier or base_tier
        # Never claim VERIFIED from provided data.
        eff_conf = "LIKELY" if confidence == "VERIFIED" else confidence
        cid = f"{LANE_ID}.{name}"
        meta: Dict[str, Any] = {
            "check_id": cid,
            "lane": LANE_ID,
            "tier": eff_tier,
            "cwe": cwe,
            "source": self.source,
        }
        if asset:
            meta["asset"] = str(asset)[:160]
        if extra:
            meta.update(sanitize(extra))
        self.findings.append(Finding(
            severity=eff_sev,
            category=CATEGORY,
            title=(title or base_title)[:220],
            description=(f"{desc} {detail}".strip() if detail else desc),
            evidence=_ev(evidence),
            remediation=rem,
            confidence=eff_conf,
            tier=eff_tier,
            metadata=meta,
        ))
        self.counts[name] += 1


# ---------------------------------------------------------------------------
# Parsers (structured, Nmap XML, Nmap text/greppable, Masscan JSON, ACLs)
# ---------------------------------------------------------------------------


def _normalize_action(raw: Any) -> str:
    low = str(raw or "").strip().lower()
    if low in ("allow", "permit", "accept", "pass", "open"):
        return "allow"
    if low in ("deny", "drop", "reject", "block", "refuse"):
        return "deny"
    return ""


def _normalize_direction(raw: Any) -> str:
    low = str(raw or "inbound").strip().lower()
    if low in ("in", "inbound", "ingress", "input"):
        return "inbound"
    if low in ("out", "outbound", "egress", "output"):
        return "outbound"
    if low in ("both", "any", "all", "bidirectional"):
        return "both"
    return "inbound"


def _load_dict_into_model(data: Dict[str, Any], model: _Model) -> None:
    if _bool(data.get("inventory_complete")):
        model.inventory_complete = True

    policy = data.get("firewall_policy") or data.get("policy") or {}
    if isinstance(policy, dict):
        en = _bool(policy.get("enabled"))
        if en is not None:
            model.fw_enabled = en
        da = str(policy.get("default_action") or policy.get("default_policy") or "").strip().lower()
        if da:
            model.fw_default_action = _normalize_action(da) or da

    # Zones / segments / subnets / vlans / vpcs
    for key in ("zones", "segments", "subnets", "vlans", "vpcs", "networks"):
        for item in _as_list(data.get(key), MAX_ZONES):
            if not isinstance(item, dict):
                continue
            zid = str(item.get("id") or item.get("name") or item.get("zone") or "").strip()
            if not zid or len(model.zones) >= MAX_ZONES:
                continue
            cidr = str(item.get("cidr") or item.get("subnet") or item.get("prefix") or "").strip()
            trust = _infer_trust(zid, str(item.get("trust_level") or item.get("trust") or item.get("tier") or ""))
            model.zones[zid.lower()] = _Zone(
                id=zid, cidr=cidr, trust=trust,
                net=_parse_network(cidr) if cidr else None,
            )

    # Hosts / assets / nodes
    for key in ("hosts", "assets", "nodes", "endpoints"):
        raw_hosts = data.get(key)
        if isinstance(raw_hosts, dict):
            raw_hosts = [dict(v, id=k) if isinstance(v, dict) else {"id": k}
                         for k, v in raw_hosts.items()]
        for item in _as_list(raw_hosts, MAX_HOSTS):
            if not isinstance(item, dict) or len(model.hosts) >= MAX_HOSTS:
                continue
            hid = str(item.get("id") or item.get("name") or item.get("host") or item.get("ip") or "").strip()
            ip = str(item.get("ip") or "").strip()
            if not hid and ip:
                hid = ip
            zone = str(item.get("zone") or item.get("subnet") or item.get("segment") or "").strip()
            iface = bool(_bool(item.get("internet_facing") or item.get("public") or item.get("external")))
            if not iface and ip and _is_public_ip(ip):
                iface = True
            host = _Host(
                id=hid, ip=ip, zone=zone,
                role=str(item.get("role") or item.get("tier") or "").strip().lower(),
                internet_facing=iface,
                bind=str(item.get("bind") or "").strip(),
            )
            for pitem in _as_list(item.get("ports") or item.get("services"), MAX_PORTS_PER_HOST):
                if isinstance(pitem, int):
                    host.ports.append(_Port(port=pitem))
                elif isinstance(pitem, dict):
                    try:
                        pnum = int(pitem.get("port") or 0)
                    except (TypeError, ValueError):
                        continue
                    if not (1 <= pnum <= 65535):
                        continue
                    svc = pitem.get("service")
                    if isinstance(svc, dict):
                        svc_name = str(svc.get("name") or "")
                        banner = str(svc.get("banner") or svc.get("version") or "")
                    else:
                        svc_name = str(svc or "")
                        banner = str(pitem.get("banner") or pitem.get("version") or "")
                    host.ports.append(_Port(
                        port=pnum,
                        proto=_proto_norm(pitem.get("proto") or pitem.get("protocol") or "tcp"),
                        state=str(pitem.get("state") or pitem.get("status") or "open").strip().lower(),
                        service=svc_name.strip().lower(),
                        banner=banner.strip(),
                        bind=str(pitem.get("bind") or item.get("bind") or "").strip(),
                        auth=_bool(pitem.get("auth")),
                    ))
            model.hosts.append(host)

    # Firewall / ACL / SG / NSG rules
    idx = len(model.rules)
    for key in ("firewall_rules", "rules", "acls", "security_groups", "nsgs", "policies"):
        for item in _as_list(data.get(key), MAX_RULES):
            if not isinstance(item, dict) or len(model.rules) >= MAX_RULES:
                continue
            action = _normalize_action(item.get("action") or item.get("effect"))
            if not action:
                continue
            enabled = _bool(item.get("enabled"))
            if enabled is False:
                continue
            idx += 1
            prio_raw = item.get("priority", item.get("order", idx * 10))
            try:
                prio = int(prio_raw)
            except (TypeError, ValueError):
                prio = idx * 10
            port_raw = item.get("port")
            if port_raw is None:
                port_raw = item.get("ports", item.get("dst_port", item.get("port_range", "any")))
            if isinstance(port_raw, list):
                port_specs = port_raw or ["any"]
            else:
                port_specs = [port_raw]
            src = str(item.get("src") or item.get("source") or item.get("src_cidr") or item.get("from") or "any").strip()
            dst = str(item.get("dst") or item.get("dest") or item.get("destination") or item.get("dst_cidr") or item.get("to") or "any").strip()
            log_val = _bool(item.get("log") if "log" in item else item.get("logged"))
            rid = str(item.get("id") or item.get("name") or f"rule-{idx}").strip()
            for ps in port_specs[:20]:
                model.rules.append(_Rule(
                    id=rid, index=idx, priority=prio, action=action,
                    direction=_normalize_direction(item.get("direction")),
                    src=src, dst=dst,
                    proto=_proto_norm(item.get("proto") or item.get("protocol") or "any"),
                    port_range=_parse_port_spec(ps),
                    port_raw=str(ps),
                    log=log_val, enabled=True,
                    raw=f"{rid}: {action} {src} -> {dst} {ps}",
                ))

    for key in ("nat_rules", "nat", "port_forwards", "load_balancers", "vips"):
        for item in _as_list(data.get(key), MAX_NAT_RULES):
            if isinstance(item, dict) and len(model.nat_rules) < MAX_NAT_RULES:
                model.nat_rules.append(item)

    for key in ("devices", "routers", "switches", "firewalls", "appliances"):
        for item in _as_list(data.get(key), MAX_DEVICES):
            if isinstance(item, dict) and len(model.devices) < MAX_DEVICES:
                model.devices.append(item)

    for key in ("vpns", "tunnels"):
        for item in _as_list(data.get(key), MAX_VPNS):
            if isinstance(item, dict) and len(model.vpns) < MAX_VPNS:
                model.vpns.append(item)

    for key in ("peerings", "interconnects"):
        for item in _as_list(data.get(key), MAX_PEERINGS):
            if isinstance(item, dict) and len(model.peerings) < MAX_PEERINGS:
                model.peerings.append(item)


def _parse_nmap_xml(text: str, model: _Model) -> bool:
    res = parse_xml_bounded(text, max_bytes=MAX_FILE_BYTES)
    if res.errors or res.value is None:
        model.errors.extend(res.errors or ["invalid XML"])
        return False
    root = res.value
    tag = str(getattr(root, "tag", "") or "").split("}")[-1].lower()
    if tag != "nmaprun":
        return False
    for hnode in root.findall("host")[:MAX_HOSTS]:
        ip = ""
        for addr in hnode.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr", "").strip()
                break
        if not ip:
            continue
        host = _Host(id=ip, ip=ip, internet_facing=_is_public_ip(ip))
        ports_el = hnode.find("ports")
        if ports_el is not None:
            for pnode in ports_el.findall("port")[:MAX_PORTS_PER_HOST]:
                try:
                    pnum = int(pnode.get("portid") or 0)
                except ValueError:
                    continue
                state_el = pnode.find("state")
                state = (state_el.get("state", "open") if state_el is not None else "open").lower()
                svc_el = pnode.find("service")
                svc_name = ""
                banner = ""
                if svc_el is not None:
                    svc_name = (svc_el.get("name") or "").lower()
                    parts = [svc_el.get("product") or "", svc_el.get("version") or "",
                             svc_el.get("extrainfo") or ""]
                    banner = " ".join(p for p in parts if p).strip()
                host.ports.append(_Port(
                    port=pnum,
                    proto=_proto_norm(pnode.get("protocol") or "tcp"),
                    state=state, service=svc_name, banner=banner,
                ))
        model.hosts.append(host)
    return True


def _parse_text_configs(text: str, model: _Model) -> None:
    lines = text.splitlines()[:MAX_LINES]
    idx = len(model.rules)
    cur_host: Optional[_Host] = None

    for raw_line in lines:
        line = raw_line[:MAX_LINE_CHARS].strip()
        if not line or line.startswith(("#", "!", ";", "//")):
            continue

        # iptables default chain policy: ":INPUT ACCEPT [0:0]"
        m_pol = re.match(r"^:(INPUT|FORWARD|OUTPUT)\s+(ACCEPT|DROP|REJECT)\b", line, re.I)
        if m_pol:
            pol_act = _normalize_action(m_pol.group(2))
            if pol_act == "allow":
                model.fw_default_action = "allow"
            elif not model.fw_default_action and pol_act == "deny":
                model.fw_default_action = "deny"
            continue

        # iptables -A rule
        if line.startswith("-A "):
            m_chain = re.search(r"-A\s+(INPUT|OUTPUT|FORWARD)\b", line, re.I)
            chain = m_chain.group(1).upper() if m_chain else "INPUT"
            direction = "outbound" if chain == "OUTPUT" else "inbound"
            m_s = re.search(r"-s\s+(\S+)", line)
            m_d = re.search(r"-d\s+(\S+)", line)
            m_p = re.search(r"-p\s+(\S+)", line)
            m_dp = re.search(r"--dports?\s+(\S+)", line)
            m_j = re.search(r"-j\s+(ACCEPT|DROP|REJECT|LOG)\b", line, re.I)
            if m_j and m_j.group(1).upper() != "LOG":
                idx += 1
                p_raw = m_dp.group(1) if m_dp else "any"
                model.rules.append(_Rule(
                    id=f"ipt-{idx}", index=idx, priority=idx * 10,
                    action=_normalize_action(m_j.group(1)),
                    direction=direction,
                    src=m_s.group(1) if m_s else "any",
                    dst=m_d.group(1) if m_d else "any",
                    proto=_proto_norm(m_p.group(1) if m_p else "any"),
                    port_range=_parse_port_spec(p_raw),
                    port_raw=p_raw,
                    log=False if m_j.group(1).upper() == "ACCEPT" else None,
                    raw=line[:200],
                ))
            continue

        # Cisco ASA/IOS ACL: "access-list NAME extended permit tcp any host 10.0.4.10 eq 3306"
        m_acl = re.match(
            r"^(?:access-list\s+\S+\s+(?:extended\s+)?)?"
            r"(permit|deny)\s+(ip|tcp|udp|icmp|any)\s+"
            r"(any|host\s+\S+|\d+\.\d+\.\d+\.\d+(?:/\d+)?(?:\s+\d+\.\d+\.\d+\.\d+)?)\s+"
            r"(any|host\s+\S+|\d+\.\d+\.\d+\.\d+(?:/\d+)?(?:\s+\d+\.\d+\.\d+\.\d+)?)"
            r"(?:\s+(?:eq|range)\s+([\w-]+(?:\s+\w+)?))?",
            line, re.I,
        )
        if m_acl:
            idx += 1
            act = _normalize_action(m_acl.group(1))
            proto = _proto_norm(m_acl.group(2))
            src = re.sub(r"(?i)^host\s+", "", m_acl.group(3).strip()).split()[0]
            dst = re.sub(r"(?i)^host\s+", "", m_acl.group(4).strip()).split()[0]
            p_raw = (m_acl.group(5) or "any").strip().replace(" ", "-")
            model.rules.append(_Rule(
                id=f"acl-{idx}", index=idx, priority=idx * 10,
                action=act, direction="inbound",
                src=src, dst=dst, proto=proto,
                port_range=_parse_port_spec(p_raw),
                port_raw=p_raw,
                log=True if re.search(r"\blog\b", line, re.I) else None,
                raw=line[:200],
            ))
            continue

        # Nmap greppable line
        m_gn = re.match(r"^Host:\s+(\S+).*?Ports:\s+(.+)$", line)
        if m_gn:
            ip = m_gn.group(1).strip()
            host = _Host(id=ip, ip=ip, internet_facing=_is_public_ip(ip))
            for entry in m_gn.group(2).split(","):
                parts = entry.strip().split("/")
                if len(parts) >= 3 and parts[0].isdigit():
                    host.ports.append(_Port(
                        port=int(parts[0]),
                        state=parts[1].lower(),
                        proto=_proto_norm(parts[2]),
                        service=(parts[4].lower() if len(parts) > 4 else ""),
                        banner=(parts[6] if len(parts) > 6 else ""),
                    ))
            model.hosts.append(host)
            continue

        # Nmap normal text
        m_nh = re.match(r"^Nmap scan report for\s+(?:\S+\s+\()?([0-9a-fA-F.:]+)\)?", line)
        if m_nh:
            ip = m_nh.group(1)
            cur_host = _Host(id=ip, ip=ip, internet_facing=_is_public_ip(ip))
            model.hosts.append(cur_host)
            continue
        m_np = re.match(r"^(\d+)/(tcp|udp)\s+(open|closed|filtered)\s+(\S+)(?:\s+(.*))?$", line, re.I)
        if m_np and cur_host is not None:
            cur_host.ports.append(_Port(
                port=int(m_np.group(1)),
                proto=m_np.group(2).lower(),
                state=m_np.group(3).lower(),
                service=m_np.group(4).lower(),
                banner=(m_np.group(5) or "").strip(),
            ))
            continue

        # Simple key=value config fallback
        m_kv = re.match(r"^([a-zA-Z_][a-zA-Z0-9_.-]*)\s*[:=]\s*(.+)$", line)
        if m_kv:
            k = m_kv.group(1).strip().lower()
            v = m_kv.group(2).strip().strip("\"'")
            model.kv_flags[k] = v


def _parse_input(data: Any, source: str) -> _Model:
    model = _Model()
    if data is None:
        return model
    if isinstance(data, dict):
        _load_dict_into_model(data, model)
        return model
    if isinstance(data, list):
        # Masscan JSON array
        for item in data[:MAX_HOSTS]:
            if isinstance(item, dict) and ("ip" in item or "ports" in item):
                _load_dict_into_model({"hosts": [item]}, model)
        return model
    if not isinstance(data, (str, bytes)):
        model.errors.append(f"{source}: unsupported input type {type(data).__name__}")
        return model

    if isinstance(data, bytes):
        text = data[:MAX_FILE_BYTES].decode("utf-8", errors="ignore")
    else:
        text = data[:MAX_FILE_BYTES]
    stripped = text.lstrip()
    if not stripped:
        return model

    # XML (Nmap)
    if stripped.startswith("<"):
        _parse_nmap_xml(text, model)
        return model

    # JSON (dict or Masscan list)
    if stripped[0] in ("{", "["):
        res = parse_json_bounded(text, max_bytes=MAX_FILE_BYTES)
        if res.errors:
            model.errors.extend(res.errors)
            return model
        if isinstance(res.value, dict):
            _load_dict_into_model(res.value, model)
            return model
        if isinstance(res.value, list):
            for item in res.value[:MAX_HOSTS]:
                if isinstance(item, dict):
                    _load_dict_into_model({"hosts": [item]}, model)
            return model

    # Try YAML if it doesn't look like plain ACL/nmap text
    if not any(tok in stripped[:200] for tok in ("access-list ", "Host: ", "-A ", "Nmap scan report", ":INPUT ")):
        yres = parse_yaml_bounded(text, max_bytes=MAX_FILE_BYTES)
        if not yres.errors and isinstance(yres.value, dict):
            _load_dict_into_model(yres.value, model)
            return model

    _parse_text_configs(text, model)
    return model


# ---------------------------------------------------------------------------
# Reachability engine (ordered ACL evaluation + graph_engine multi-hop)
# ---------------------------------------------------------------------------


def _endpoint_matches(rule_ep: str, target: str, zones: Dict[str, _Zone]) -> bool:
    """True if *target* (zone id, CIDR, or IP) matches *rule_ep*."""
    re_low = str(rule_ep or "any").strip().lower()
    t_low = str(target or "").strip().lower()
    if _is_any_addr(re_low):
        return True
    if re_low == t_low:
        return True
    # Zone name matching
    rz = zones.get(re_low)
    tz = zones.get(t_low)
    if rz and tz:
        if rz.trust == "internet" or _is_any_addr(rz.cidr):
            return True
        if rz.net and tz.net:
            return tz.net.subnet_of(rz.net) if tz.net.version == rz.net.version else False
    # Network containment
    rnet = rz.net if rz else _parse_network(re_low)
    tnet = tz.net if tz else _parse_network(t_low)
    if rnet and tnet and rnet.version == tnet.version:
        return tnet.subnet_of(rnet)
    return False


def _endpoint_supersets(outer: str, inner: str, zones: Dict[str, _Zone]) -> bool:
    return _endpoint_matches(outer, inner, zones)


def _zone_for_endpoint(ep: str, model: _Model) -> Optional[_Zone]:
    low = str(ep or "").strip().lower()
    if low in model.zones:
        return model.zones[low]
    if _is_any_addr(low):
        for z in model.zones.values():
            if z.trust == "internet":
                return z
        return None
    net = _parse_network(low)
    if net is None:
        return None
    best: Optional[_Zone] = None
    best_prefix = -1
    for z in model.zones.values():
        if z.net and z.net.version == net.version and net.subnet_of(z.net):
            if z.net.prefixlen > best_prefix:
                best = z
                best_prefix = z.net.prefixlen
    return best


def _sorted_rules(rules: Sequence[_Rule]) -> List[_Rule]:
    return sorted((r for r in rules if r.enabled), key=lambda r: (r.priority, r.index))


def _eval_direct(model: _Model, src: str, dst: str,
                 proto: str = "tcp", port: int = 0) -> Tuple[bool, Optional[_Rule]]:
    p = _proto_norm(proto)
    pr = _parse_port_spec(port if port else "any")
    for rule in _sorted_rules(model.rules):
        if not _proto_contains(rule.proto, p):
            continue
        if not _port_range_contains(rule.port_range, pr):
            continue
        fwd = (_endpoint_matches(rule.src, src, model.zones)
               and _endpoint_matches(rule.dst, dst, model.zones))
        rev = (rule.direction == "both"
               and _endpoint_matches(rule.src, dst, model.zones)
               and _endpoint_matches(rule.dst, src, model.zones))
        if fwd or rev:
            return (rule.action == "allow"), rule
    default_allow = model.fw_default_action == "allow" or model.fw_enabled is False
    return default_allow, None


def _build_zone_graph(model: _Model) -> Tuple[Graph, List[Tuple[str, str, _Rule]]]:
    """Construct a directed zone reachability graph over allowed flows.

    Explicit higher-priority deny rules block edges between matched zones.
    """
    graph = Graph()
    direct_allows: List[Tuple[str, str, _Rule]] = []
    zones_list = sorted(model.zones.values(), key=lambda z: z.id.lower())
    for z in zones_list:
        graph.add_node(f"zone:{z.id.lower()}", type=z.trust, label=z.id,
                       attrs={"cidr": z.cidr, "trust": z.trust})

    ordered = _sorted_rules(model.rules)
    for sz in zones_list:
        for dz in zones_list:
            if sz.id.lower() == dz.id.lower():
                continue
            # Evaluate whether any allow rule permits sz -> dz without being
            # overridden by an earlier deny covering the same zone pair.
            blocked_by_broad_deny = False
            matched_allow: Optional[_Rule] = None
            for rule in ordered:
                fwd = (_endpoint_matches(rule.src, sz.id, model.zones)
                       and _endpoint_matches(rule.dst, dz.id, model.zones))
                rev = (rule.direction == "both"
                       and _endpoint_matches(rule.src, dz.id, model.zones)
                       and _endpoint_matches(rule.dst, sz.id, model.zones))
                if not (fwd or rev):
                    continue
                if rule.action == "deny":
                    # An explicit deny covering the entire zone pair blocks it.
                    if rule.proto == "any" and rule.port_range == (0, 65535):
                        blocked_by_broad_deny = True
                        break
                    continue
                if rule.action == "allow" and not blocked_by_broad_deny:
                    matched_allow = rule
                    break
            if matched_allow is not None:
                graph.add_edge(
                    f"zone:{sz.id.lower()}", f"zone:{dz.id.lower()}",
                    kind=f"allow:{matched_allow.proto}:{matched_allow.port_raw}",
                    citation=matched_allow.id,
                    attrs={
                        "rule_id": matched_allow.id,
                        "proto": matched_allow.proto,
                        "port": matched_allow.port_raw,
                        "broad": (matched_allow.proto == "any"
                                  or _is_broad_port_range(matched_allow.port_range)),
                    },
                )
                direct_allows.append((sz.id.lower(), dz.id.lower(), matched_allow))
    return graph, direct_allows


def simulate_reachability(data: Any, *, src: str, dst: str,
                          proto: str = "tcp", port: int = 0) -> Dict[str, Any]:
    """Deterministically evaluate direct ACL match and multi-hop zone paths."""
    model = _parse_input(data, "<simulate>")
    allowed, rule = _eval_direct(model, src, dst, proto=proto, port=port)
    graph, _ = _build_zone_graph(model)
    sz = _zone_for_endpoint(src, model)
    dz = _zone_for_endpoint(dst, model)
    multi_hop: List[Dict[str, Any]] = []
    if sz and dz and sz.id.lower() != dz.id.lower():
        paths = graph.shortest_paths(
            f"zone:{sz.id.lower()}", [f"zone:{dz.id.lower()}"],
            max_depth=6, max_paths=5,
        )
        multi_hop = [p.to_dict() for p in paths if p.length >= 2]
    return {
        "src": src,
        "dst": dst,
        "proto": _proto_norm(proto),
        "port": port,
        "allowed": allowed,
        "matched_rule": rule.id if rule else None,
        "matched_action": rule.action if rule else (
            "allow" if allowed else "default-deny"),
        "multi_hop_paths": multi_hop,
        "tier": "simulated",
    }


# ---------------------------------------------------------------------------
# Detectors
# ---------------------------------------------------------------------------


def _check_hosts(model: _Model, em: _Emitter,
                 exposed_services: List[Dict[str, Any]]) -> None:
    for host in model.hosts:
        zone_obj = model.zones.get(host.zone.lower()) if host.zone else None
        is_untrusted = (host.internet_facing
                        or (zone_obj is not None and zone_obj.trust in ("internet", "guest"))
                        or _is_public_ip(host.ip))
        open_ports = [p for p in host.ports if p.state in ("open", "open|filtered")]
        if len(open_ports) >= 15:
            em.emit(
                "excessive_open_ports",
                title=f"Host {host.id} exposes {len(open_ports)} open ports",
                evidence=f"{host.id} ({host.ip}): {len(open_ports)} open ports",
                asset=host.id,
                extra={"host": host.id, "open_port_count": len(open_ports)},
            )
        for p in open_ports:
            svc_label = p.service or _ADMIN_PORTS.get(p.port) or _DATA_PORTS.get(p.port) or _ORCH_PORTS.get(p.port) or f"port-{p.port}"
            ev_text = f"{host.id} ({host.ip or host.zone}):{p.port}/{p.proto} {svc_label} {p.banner}".strip()
            bind_addr = (p.bind or host.bind or "").strip()
            exposed_services.append({
                "host": host.id, "ip": host.ip, "zone": host.zone,
                "port": p.port, "proto": p.proto, "service": svc_label,
                "internet_facing": is_untrusted,
            })

            # Loopback-only bindings are never remote exposures
            if bind_addr and _is_loopback_ip(bind_addr):
                continue

            if is_untrusted and p.port in _ORCH_PORTS:
                em.emit(
                    "exposed_container_or_orch_api",
                    title=f"Exposed {_ORCH_PORTS[p.port]} on {host.id}:{p.port}",
                    evidence=ev_text, asset=host.id,
                    extra={"port": p.port, "service": _ORCH_PORTS[p.port]},
                )
            elif is_untrusted and p.port in _DATA_PORTS:
                em.emit(
                    "exposed_database_service",
                    title=f"Exposed {_DATA_PORTS[p.port]} on {host.id}:{p.port}",
                    evidence=ev_text, asset=host.id,
                    extra={"port": p.port, "service": _DATA_PORTS[p.port]},
                )
            elif is_untrusted and p.port in _ADMIN_PORTS:
                em.emit(
                    "exposed_admin_service",
                    title=f"Exposed admin service {_ADMIN_PORTS[p.port]} on {host.id}:{p.port}",
                    evidence=ev_text, asset=host.id,
                    extra={"port": p.port, "service": _ADMIN_PORTS[p.port]},
                )

            if p.port in _CLEARTEXT_PORTS or p.service in ("telnet", "ftp", "tftp", "rsh", "rlogin", "rexec"):
                em.emit(
                    "cleartext_legacy_protocol",
                    title=f"Cleartext protocol {svc_label} open on {host.id}:{p.port}",
                    evidence=ev_text, asset=host.id,
                    extra={"port": p.port, "service": svc_label},
                )

            if p.banner:
                for pat, label in _DEPRECATED_BANNER_RE:
                    if pat.search(p.banner):
                        em.emit(
                            "deprecated_service_banner",
                            title=f"Deprecated banner ({label}) on {host.id}:{p.port}",
                            evidence=ev_text, asset=host.id,
                            extra={"port": p.port, "banner": label},
                        )
                        break

            if p.auth is False or (p.banner and _UNAUTH_BANNER_RE.search(p.banner)):
                em.emit(
                    "unauthenticated_service_indicator",
                    title=f"Unauthenticated service {svc_label} on {host.id}:{p.port}",
                    evidence=ev_text, asset=host.id,
                    extra={"port": p.port, "service": svc_label},
                )

            if bind_addr in ("0.0.0.0", "::") and (
                p.port in _ADMIN_PORTS or p.port in _DATA_PORTS or p.port in _ORCH_PORTS
            ):
                em.emit(
                    "broad_service_binding",
                    title=f"Service {svc_label} bound to {bind_addr} on {host.id}:{p.port}",
                    evidence=ev_text, asset=host.id,
                    extra={"port": p.port, "bind": bind_addr},
                )


def _check_rules(model: _Model, em: _Emitter) -> None:
    if model.fw_enabled is False or model.fw_default_action == "allow":
        em.emit(
            "fw_disabled_or_permissive_policy",
            evidence=f"enabled={model.fw_enabled}, default_action={model.fw_default_action}",
        )

    ordered = _sorted_rules(model.rules)
    seen_prior: List[_Rule] = []
    has_default_deny = model.fw_default_action == "deny"

    for rule in ordered:
        src_any = _is_any_addr(rule.src)
        dst_any = _is_any_addr(rule.dst)
        proto_any = rule.proto == "any"
        port_all = rule.port_range == (0, 65535)
        port_broad = _is_broad_port_range(rule.port_range)

        if rule.action == "deny" and src_any and dst_any and proto_any and port_all:
            has_default_deny = True

        # Shadowing check against earlier rules.
        # An earlier allow overriding a later deny is a security-bypass shadow
        # (LOW/MEDIUM); an earlier deny overriding a later allow is fail-closed
        # and emitted at INFO only so guardrails never create FP noise.
        for prev in seen_prior:
            if (prev.direction in (rule.direction, "both")
                    and _endpoint_supersets(prev.src, rule.src, model.zones)
                    and _endpoint_supersets(prev.dst, rule.dst, model.zones)
                    and _proto_contains(prev.proto, rule.proto)
                    and _port_range_contains(prev.port_range, rule.port_range)):
                if prev.action == "allow" and rule.action == "deny":
                    em.emit(
                        "fw_shadowed_rule",
                        title=f"Deny rule {rule.id} shadowed by earlier allow rule {prev.id}",
                        evidence=f"{prev.id} ({prev.action}) shadows {rule.id} ({rule.action})",
                        severity=Severity.MEDIUM,
                        asset=rule.id,
                        extra={"rule_id": rule.id, "shadowed_by": prev.id, "bypass": True},
                    )
                elif prev.action == "deny" and rule.action == "allow":
                    em.emit(
                        "fw_shadowed_rule",
                        title=f"Allow rule {rule.id} blocked by earlier deny rule {prev.id}",
                        evidence=f"{prev.id} ({prev.action}) blocks {rule.id} ({rule.action})",
                        severity=Severity.INFO,
                        asset=rule.id,
                        extra={"rule_id": rule.id, "shadowed_by": prev.id, "fail_closed": True},
                    )
                break
        seen_prior.append(rule)

        if rule.action != "allow":
            continue

        high_risk = False
        if src_any and dst_any and proto_any and port_all:
            em.emit(
                "fw_any_any_allow",
                title=f"Firewall rule {rule.id} allows any -> any",
                evidence=rule.raw or f"{rule.id}: allow {rule.src} -> {rule.dst}",
                asset=rule.id,
                extra={"rule_id": rule.id},
            )
            high_risk = True
        elif rule.direction == "outbound" and dst_any and (proto_any or port_broad):
            em.emit(
                "fw_unrestricted_egress",
                title=f"Unrestricted egress rule {rule.id} ({rule.src} -> {rule.dst})",
                evidence=rule.raw, asset=rule.id,
                extra={"rule_id": rule.id},
            )
        elif src_any and rule.direction in ("inbound", "both"):
            if port_broad or proto_any:
                em.emit(
                    "fw_internet_allow_all_ports",
                    title=f"Rule {rule.id} allows internet access to wide port range on {rule.dst}",
                    evidence=rule.raw, asset=rule.id,
                    extra={"rule_id": rule.id, "dst": rule.dst, "ports": rule.port_raw},
                )
                high_risk = True
            admin_hits = _port_range_overlaps_set(rule.port_range, _ADMIN_PORTS)
            if admin_hits and (rule.port_range != (0, 65535) or dst_any is False):
                em.emit(
                    "fw_internet_admin_port_allow",
                    title=f"Rule {rule.id} allows internet access to admin port(s) {admin_hits[:4]}",
                    evidence=rule.raw, asset=rule.id,
                    extra={"rule_id": rule.id, "ports": admin_hits[:10]},
                )
                high_risk = True
            data_hits = _port_range_overlaps_set(rule.port_range, set(_DATA_PORTS) | set(_ORCH_PORTS))
            if data_hits and (rule.port_range != (0, 65535) or dst_any is False):
                em.emit(
                    "fw_internet_data_port_allow",
                    title=f"Rule {rule.id} allows internet access to data/orch port(s) {data_hits[:4]}",
                    evidence=rule.raw, asset=rule.id,
                    extra={"rule_id": rule.id, "ports": data_hits[:10]},
                )
                high_risk = True

        if high_risk and rule.log is False:
            em.emit(
                "fw_rule_unlogged",
                title=f"High-risk allow rule {rule.id} has logging disabled",
                evidence=rule.raw, asset=rule.id,
                extra={"rule_id": rule.id},
            )

    if model.inventory_complete and model.rules and not has_default_deny:
        em.emit(
            "fw_missing_default_deny",
            evidence=f"{len(model.rules)} rules evaluated; no explicit default deny",
            confidence="POSSIBLE",
        )


def _check_segmentation_and_reachability(
    model: _Model, em: _Emitter,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    graph, direct_allows = _build_zone_graph(model)
    zones = model.zones
    violations: List[Dict[str, Any]] = []
    cross_zone: List[Dict[str, Any]] = []

    def _by_trust(*trusts: str) -> List[str]:
        tset = set(trusts)
        return sorted(f"zone:{z.id.lower()}" for z in zones.values() if z.trust in tset)

    untrusted = _by_trust("internet", "guest")
    internet_nodes = _by_trust("internet")
    guest_nodes = _by_trust("guest")
    dmz_nodes = _by_trust("dmz")
    data_nodes = _by_trust("data")
    mgmt_nodes = _by_trust("mgmt")
    internal_nodes = _by_trust("internal", "data", "mgmt")
    nonprod_nodes = _by_trust("nonprod")
    prod_nodes = _by_trust("prod")
    ot_nodes = _by_trust("ot")

    for src_z, dst_z, rule in direct_allows:
        st = zones[src_z].trust
        dt = zones[dst_z].trust
        broad = rule.proto == "any" or _is_broad_port_range(rule.port_range)
        cross_zone.append({
            "src_zone": src_z, "src_trust": st,
            "dst_zone": dst_z, "dst_trust": dt,
            "rule_id": rule.id, "proto": rule.proto, "port": rule.port_raw,
        })
        if st == "dmz" and dt in ("internal", "data", "mgmt") and broad:
            violations.append({"check": "dmz_to_internal_broad", "src": src_z, "dst": dst_z})
            em.emit(
                "segmentation_dmz_to_internal_broad",
                title=f"Broad DMZ -> {dst_z} rule ({rule.id})",
                evidence=f"{src_z} -> {dst_z} via {rule.id} ({rule.proto}/{rule.port_raw})",
                asset=dst_z, extra={"rule_id": rule.id, "src": src_z, "dst": dst_z},
            )
        if (st == "nonprod" and dt == "prod") or (st == "prod" and dt == "nonprod"):
            violations.append({"check": "prod_nonprod_bridge", "src": src_z, "dst": dst_z})
            em.emit(
                "segmentation_prod_nonprod_bridge",
                title=f"Non-prod/prod bridge: {src_z} -> {dst_z} ({rule.id})",
                evidence=f"{src_z} ({st}) -> {dst_z} ({dt}) via {rule.id}",
                asset=dst_z, extra={"rule_id": rule.id, "src": src_z, "dst": dst_z},
            )
        if dt == "ot" and st in ("internet", "guest", "internal", "dmz", "nonprod"):
            violations.append({"check": "ot_it_convergence", "src": src_z, "dst": dst_z})
            em.emit(
                "segmentation_ot_it_convergence",
                title=f"IT/untrusted -> OT path: {src_z} -> {dst_z} ({rule.id})",
                evidence=f"{src_z} ({st}) -> {dst_z} (ot) via {rule.id}",
                asset=dst_z, extra={"rule_id": rule.id, "src": src_z, "dst": dst_z},
            )
        if st == "guest" and dt in ("internal", "data", "mgmt", "prod"):
            violations.append({"check": "guest_to_corp", "src": src_z, "dst": dst_z})
            em.emit(
                "segmentation_guest_to_corp",
                title=f"Guest -> {dst_z} path allowed ({rule.id})",
                evidence=f"{src_z} (guest) -> {dst_z} ({dt}) via {rule.id}",
                asset=dst_z, extra={"rule_id": rule.id, "src": src_z, "dst": dst_z},
            )

    # Graph reachability for direct + multi-hop paths
    sensitive_targets = sorted(set(data_nodes) | set(mgmt_nodes) | set(ot_nodes))
    untrusted_sources = sorted(set(untrusted) | set(dmz_nodes))
    reported_paths: List[Dict[str, Any]] = []

    for src_n in untrusted:
        for dst_n in data_nodes:
            paths = graph.shortest_paths(src_n, [dst_n], max_depth=6, max_paths=2)
            for path in paths:
                reported_paths.append(path.to_dict())
                em.emit(
                    "segmentation_untrusted_to_data",
                    title=f"Simulated path {src_n} -> {dst_n} ({path.length} hop(s))",
                    evidence=path.to_text(), asset=dst_n,
                    extra={"hops": path.length, "path": path.to_text()},
                )
        for dst_n in mgmt_nodes:
            paths = graph.shortest_paths(src_n, [dst_n], max_depth=6, max_paths=2)
            for path in paths:
                reported_paths.append(path.to_dict())
                em.emit(
                    "segmentation_untrusted_to_mgmt",
                    title=f"Simulated path {src_n} -> {dst_n} ({path.length} hop(s))",
                    evidence=path.to_text(), asset=dst_n,
                    extra={"hops": path.length, "path": path.to_text()},
                )

    # Multi-hop pivot paths from untrusted/dmz to sensitive targets
    pivot_paths = graph.paths_to_targets(
        sensitive_targets, sources=untrusted_sources,
        max_depth=6, max_paths=MAX_PATHS_REPORTED,
    )
    for path in pivot_paths:
        if path.length >= 2:
            pd = path.to_dict()
            if pd not in reported_paths:
                reported_paths.append(pd)
            em.emit(
                "reachability_multi_hop_pivot",
                title=f"Multi-hop pivot: {path.source} -> {path.target} ({path.length} hops)",
                evidence=path.to_text(), asset=path.target,
                extra={"hops": path.length, "path": path.to_text()},
            )

    # Choke points on paths from untrusted sources to sensitive targets
    chokes = graph.choke_points(
        sensitive_targets, sources=untrusted_sources,
        min_paths_through=2, max_depth=6,
    )
    for choke in chokes[:10]:
        if choke["sources_disconnected_if_removed"] >= 2:
            em.emit(
                "reachability_choke_point",
                title=f"Choke point {choke['node']} disconnects {choke['sources_disconnected_if_removed']} source(s)",
                evidence=f"node={choke['node']} paths_through={choke['paths_through']}",
                asset=choke["node"],
                extra=choke,
            )

    # Flat network check (multiple distinct roles sharing 1 zone/24-bit prefix)
    if len(model.hosts) >= 3:
        buckets: Dict[str, Set[str]] = {}
        for h in model.hosts:
            if h.zone:
                key = f"zone:{h.zone.lower()}"
            elif h.ip:
                net = _parse_network(h.ip)
                key = str(ipaddress.ip_network(f"{h.ip}/24", strict=False)) if (net and net.version == 4) else "default"
            else:
                key = "default"
            role = h.role or "unknown"
            buckets.setdefault(key, set()).add(role)
        for key, roles in sorted(buckets.items()):
            sensitive_roles = roles & {"web", "app", "database", "db", "management", "mgmt", "ot", "plc"}
            if len(sensitive_roles) >= 3:
                em.emit(
                    "segmentation_flat_network",
                    title=f"Flat network {key} mixes roles: {', '.join(sorted(sensitive_roles))}",
                    evidence=f"{key}: roles={sorted(sensitive_roles)}",
                    asset=key, extra={"roles": sorted(sensitive_roles)},
                )

    # East-west lateral filter check (broad subnet allow to admin/data host)
    for rule in _sorted_rules(model.rules):
        if rule.action != "allow":
            continue
        snet = _parse_network(rule.src)
        dnet = _parse_network(rule.dst)
        if not snet or not dnet or snet.version != dnet.version:
            continue
        if snet.prefixlen >= 29 or snet.prefixlen == 0:
            continue
        if dnet.subnet_of(snet) or snet.overlaps(dnet):
            hits = _port_range_overlaps_set(rule.port_range, set(_ADMIN_PORTS) | set(_DATA_PORTS))
            if hits:
                em.emit(
                    "segmentation_missing_east_west_filter",
                    title=f"Broad east-west rule {rule.id} exposes port(s) {hits[:4]} across subnet",
                    evidence=rule.raw or f"{rule.id}: {rule.src} -> {rule.dst}:{rule.port_raw}",
                    asset=rule.id, extra={"rule_id": rule.id, "ports": hits[:8]},
                )

    reachability = {
        "paths": reported_paths[:MAX_PATHS_REPORTED],
        "choke_points": chokes[:25],
        "graph_summary": graph.summary(),
        "tier": "simulated",
    }
    segmentation = {
        "zones": [
            {"id": z.id, "cidr": z.cidr, "trust": z.trust}
            for z in sorted(zones.values(), key=lambda z: z.id.lower())
        ],
        "cross_zone_matrix": cross_zone[:200],
        "violations": violations[:200],
    }
    return reachability, segmentation


def _check_nat_devices_vpn_peering(model: _Model, em: _Emitter) -> None:
    # NAT / port forwards
    for nat in model.nat_rules:
        name = str(nat.get("name") or nat.get("id") or "nat")
        ext_ip = str(nat.get("external_ip") or nat.get("public_ip") or "")
        try:
            in_port = int(nat.get("internal_port") or nat.get("port") or 0)
            ext_port = int(nat.get("external_port") or in_port or 0)
        except (TypeError, ValueError):
            continue
        is_pub = not ext_ip or _is_any_addr(ext_ip) or _is_public_ip(ext_ip)
        sensitive = in_port in _ADMIN_PORTS or in_port in _DATA_PORTS or in_port in _ORCH_PORTS or in_port in _CLEARTEXT_PORTS
        if is_pub and sensitive:
            em.emit(
                "nat_port_forward_sensitive",
                title=f"NAT forward {name}: {ext_ip or '*'}:{ext_port} -> :{in_port}",
                evidence=f"{name} {ext_ip}:{ext_port} -> {nat.get('internal_ip', '')}:{in_port}",
                asset=name,
                extra={"external_port": ext_port, "internal_port": in_port},
            )

    # Devices (routers/switches/firewalls)
    for dev in model.devices:
        name = str(dev.get("name") or dev.get("id") or "device")
        mgmt_exposed = _bool(dev.get("mgmt_exposed"))
        mgmt_acl = _bool(dev.get("mgmt_acl"))
        mgmt_protos = {p.lower() for p in _str_list(dev.get("mgmt_protocols"))}
        weak_protos = sorted(mgmt_protos & _MGMT_WEAK_PROTOS)
        if mgmt_exposed or mgmt_acl is False or weak_protos:
            em.emit(
                "mgmt_plane_exposed",
                title=f"Device {name} management plane exposed or weak protocols ({', '.join(weak_protos) or 'no ACL'})",
                evidence=f"{name}: mgmt_exposed={mgmt_exposed} mgmt_acl={mgmt_acl} protos={sorted(mgmt_protos)}",
                asset=name,
                extra={"weak_protocols": weak_protos},
            )
        snmp_ver = str(dev.get("snmp_version") or "").strip().lower().lstrip("v")
        comm = str(dev.get("snmp_community") or "").strip()
        if snmp_ver in ("1", "2", "2c") or "snmpv1" in mgmt_protos or "snmpv2c" in mgmt_protos or comm:
            em.emit(
                "snmp_weak_config",
                title=f"Weak SNMP configuration on {name} (version={snmp_ver or 'unknown'})",
                evidence=f"{name}: snmp_version={snmp_ver} community={_redact_token(comm) if comm else 'unset'}",
                asset=name,
                extra={
                    "snmp_version": snmp_ver,
                    "default_community": comm.lower() in _DEFAULT_SNMP_COMMS if comm else False,
                },
            )

    # VPNs / tunnels
    for vpn in model.vpns:
        name = str(vpn.get("name") or vpn.get("id") or "vpn")
        proto = str(vpn.get("protocol") or "").strip().lower()
        enc = str(vpn.get("encryption") or "").strip().lower()
        split = _bool(vpn.get("split_tunnel"))
        mfa = _bool(vpn.get("mfa"))
        reasons: List[str] = []
        if proto in _WEAK_VPN_PROTOS:
            reasons.append(f"weak protocol {proto}")
        if any(w in enc.split("-") for w in _WEAK_VPN_ENC) or enc in _WEAK_VPN_ENC:
            reasons.append(f"weak cipher {enc}")
        if split is True and mfa is not True:
            reasons.append("split_tunnel enabled without MFA")
        if reasons:
            em.emit(
                "vpn_weak_or_split_tunnel",
                title=f"VPN {name}: {', '.join(reasons)}",
                evidence=f"{name}: protocol={proto} encryption={enc} split_tunnel={split} mfa={mfa}",
                asset=name,
                extra={"reasons": reasons},
            )

    # Peerings / interconnects
    for peer in model.peerings:
        name = str(peer.get("name") or peer.get("id") or "peering")
        rf = _bool(peer.get("route_filter"))
        lz = str(peer.get("local_zone") or "").strip().lower()
        rz = str(peer.get("remote_zone") or "").strip().lower()
        lt = model.zones[lz].trust if lz in model.zones else _infer_trust(lz)
        rt = model.zones[rz].trust if rz in model.zones else _infer_trust(rz)
        cross_trust = lt != rt and "unknown" not in (lt, rt)
        if rf is False or (cross_trust and rf is not True):
            em.emit(
                "peering_broad_trust",
                title=f"Peering {name} connects {lz} -> {rz} without route filtering",
                evidence=f"{name}: {lz} ({lt}) <-> {rz} ({rt}) route_filter={rf}",
                asset=name,
                extra={"local_zone": lz, "remote_zone": rz, "route_filter": rf},
            )

    # Generic kv flags fallback
    kv = model.kv_flags
    if kv.get("snmp_community"):
        em.emit(
            "snmp_weak_config",
            title="SNMP community string configured in text config",
            evidence=f"snmp_community={_redact_token(kv['snmp_community'])}",
        )
    if _bool(kv.get("telnet_enabled")) is True:
        em.emit(
            "cleartext_legacy_protocol",
            title="Telnet explicitly enabled in config",
            evidence="telnet_enabled=true",
        )
    if _bool(kv.get("default_deny")) is False or _bool(kv.get("firewall_enabled")) is False:
        em.emit(
            "fw_disabled_or_permissive_policy",
            evidence=f"default_deny={kv.get('default_deny')} firewall_enabled={kv.get('firewall_enabled')}",
        )


# ---------------------------------------------------------------------------
# Finalization & public API
# ---------------------------------------------------------------------------


def _catalog_total() -> int:
    from .check_catalog import list_checks
    return len(list_checks(CATEGORY))


_CORPUS_KEYS = ("network_corpus", "network_snapshots",
                "site_snapshots", "vpc_snapshots")
_EVENT_KEYS = ("flow_events", "event_aggregates", "network_events",
               "flow_aggregates")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _EVENT_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def discover_network_corpus(corpus, *, events=()):
    """Corpus discovery over network snapshots + flow-event
    aggregates (app.network_diff, corpus-seeded offline, nothing
    contacted, scanned or probed)."""
    from .network_diff import discover_network_corpus as _discover
    return _discover(corpus, events=events)


def analyze_network_differential(baseline, current):
    """Snapshot differential between two network corpora
    (app.network_diff)."""
    from .network_diff import analyze_network_differential as _diff
    return _diff(baseline, current)


def _split_bundle(data):
    """Split a corpus/differential bundle dict from export data.

    Returns (discovery, differential, extra_findings, rest).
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
        found, discovery = discover_network_corpus(
            corpus if corpus is not None else [],
            events=events if isinstance(events, list) else [events])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_network_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra, bundle


def _finalize(em: _Emitter, model: _Model, sources: List[str],
              reachability: Dict[str, Any], segmentation: Dict[str, Any],
              exposed_services: List[Dict[str, Any]],
              files: int = 1,
              discovery: Optional[Dict[str, Any]] = None,
              differential: Optional[Dict[str, Any]] = None,
              extra_findings: Optional[List[Finding]] = None
              ) -> NetworkInfraAnalysis:
    all_findings = list(em.findings) + list(extra_findings or [])
    by_sev = Counter(f.severity.name for f in all_findings)
    by_check = Counter(
        f.metadata.get("check_id", "")
        for f in all_findings
        if isinstance(f.metadata, dict) and f.metadata.get("check_id")
    )
    # Deterministic ordering: severity desc, check_id, title
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    ordered_findings = sorted(
        all_findings,
        key=lambda f: (sev_order.get(f.severity.name, 9),
                       str(f.metadata.get("check_id", "")),
                       f.title),
    )
    summary = {
        "files": files,
        "zones": len(model.zones),
        "hosts": len(model.hosts),
        "rules": len(model.rules),
        "open_services": len(exposed_services),
        "findings": len(ordered_findings),
        "by_severity": dict(sorted(by_sev.items())),
        "by_check": dict(sorted(by_check.items())),
        "reachable_paths": len(reachability.get("paths", [])),
        "choke_points": len(reachability.get("choke_points", [])),
        "errors": len(model.errors),
        "truncated": em.truncated or model.truncated,
        "checks_total": _catalog_total(),
    }
    return NetworkInfraAnalysis(
        findings=ordered_findings,
        sources=sources,
        errors=list(model.errors),
        reachability=reachability,
        segmentation=segmentation,
        exposed_services=exposed_services,
        summary=summary,
        truncated=em.truncated or model.truncated,
        discovery=discovery or {},
        differential=differential or {},
    )


def analyze_network_infra(data: Any, *, source: str = "<inline>") -> NetworkInfraAnalysis:
    """Analyse provided network infrastructure scan/config data (offline).

    A dict (or JSON string) may also carry ``network_corpus`` /
    ``network_snapshots`` (network snapshots) plus ``flow_events``
    aggregates for Wave 24 corpus discovery, and
    ``baseline_snapshot`` + ``current_snapshot`` for the snapshot
    differential; those keys are analysed by app.network_diff and
    excluded from the export analysis.
    """
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra_findings: List[Finding] = []
    if isinstance(data, bytes) and \
            data[:MAX_FILE_BYTES].lstrip().startswith(b"{"):
        data = data[:MAX_FILE_BYTES].decode("utf-8", errors="ignore")
    if isinstance(data, str) and data.lstrip().startswith("{"):
        res = parse_json_bounded(data, max_bytes=MAX_FILE_BYTES)
        if isinstance(res.value, dict) and any(
                k in res.value
                for k in _CORPUS_KEYS + _BASELINE_KEYS):
            data = res.value
    if isinstance(data, dict) and any(k in data for k in _BUNDLE_KEYS):
        discovery, differential, extra_findings, data = \
            _split_bundle(data)
    model = _parse_input(data, source)
    em = _Emitter(source)
    exposed_services: List[Dict[str, Any]] = []
    _check_hosts(model, em, exposed_services)
    _check_rules(model, em)
    reachability, segmentation = _check_segmentation_and_reachability(model, em)
    _check_nat_devices_vpn_peering(model, em)
    return _finalize(em, model, [source], reachability, segmentation,
                     exposed_services, discovery=discovery,
                     differential=differential,
                     extra_findings=extra_findings)


_RECOGNISED_EXTS = (".json", ".yaml", ".yml", ".xml", ".txt", ".conf", ".cfg", ".acl", ".rules", ".v4", ".v6")
_PRUNE_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", ".tox", "vendor", "target", "dist", "build"}


def analyze_network_infra_paths(paths: Sequence[str]) -> NetworkInfraAnalysis:
    """Analyse provided network infrastructure files/directories (bounded)."""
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
                    if name.lower().endswith(_RECOGNISED_EXTS) and not os.path.islink(full):
                        files.append(full)
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append(path)
        else:
            errors.append(f"{path}: not found")

    all_findings: List[Finding] = []
    sources: List[str] = []
    all_exposed: List[Dict[str, Any]] = []
    merged_paths: List[Dict[str, Any]] = []
    merged_chokes: List[Dict[str, Any]] = []
    merged_zones: List[Dict[str, Any]] = []
    merged_cross: List[Dict[str, Any]] = []
    merged_viols: List[Dict[str, Any]] = []
    total_zones = total_hosts = total_rules = 0
    truncated = False
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    for path in files[:MAX_FILES]:
        res = read_file_bounded(path, max_bytes=MAX_FILE_BYTES)
        if res.errors or res.value is None:
            errors.extend(res.errors)
            truncated = truncated or res.truncated
            continue
        sources.append(path)
        sub = analyze_network_infra(res.value, source=path)
        all_findings.extend(sub.findings)
        discovery = sub.discovery or discovery
        differential = sub.differential or differential
        errors.extend(sub.errors)
        all_exposed.extend(sub.exposed_services)
        merged_paths.extend(sub.reachability.get("paths", []))
        merged_chokes.extend(sub.reachability.get("choke_points", []))
        merged_zones.extend(sub.segmentation.get("zones", []))
        merged_cross.extend(sub.segmentation.get("cross_zone_matrix", []))
        merged_viols.extend(sub.segmentation.get("violations", []))
        total_zones += int(sub.summary.get("zones", 0))
        total_hosts += int(sub.summary.get("hosts", 0))
        total_rules += int(sub.summary.get("rules", 0))
        truncated = truncated or sub.truncated

    by_sev = Counter(f.severity.name for f in all_findings)
    by_check = Counter(
        f.metadata.get("check_id", "")
        for f in all_findings
        if isinstance(f.metadata, dict) and f.metadata.get("check_id")
    )
    summary = {
        "files": len(sources),
        "zones": total_zones,
        "hosts": total_hosts,
        "rules": total_rules,
        "open_services": len(all_exposed),
        "findings": len(all_findings),
        "by_severity": dict(sorted(by_sev.items())),
        "by_check": dict(sorted(by_check.items())),
        "reachable_paths": len(merged_paths),
        "choke_points": len(merged_chokes),
        "errors": len(errors),
        "truncated": truncated,
        "checks_total": _catalog_total(),
    }
    return NetworkInfraAnalysis(
        findings=all_findings[:MAX_FINDINGS],
        sources=sources,
        errors=errors,
        reachability={
            "paths": merged_paths[:MAX_PATHS_REPORTED],
            "choke_points": merged_chokes[:25],
            "tier": "simulated",
        },
        segmentation={
            "zones": merged_zones[:200],
            "cross_zone_matrix": merged_cross[:200],
            "violations": merged_viols[:200],
        },
        exposed_services=all_exposed[:200],
        summary=summary,
        truncated=truncated,
        discovery=discovery,
        differential=differential,
    )


class NetworkInfraScanner:
    """Scanner wrapper matching WebRipper's specialist lane interface."""

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return LANE_ID

    @property
    def description(self) -> str:
        return ("Network infrastructure posture, reachability simulation "
                "and segmentation over provided scan/config data (offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "network_infra_paths", []) or [])
        if not paths:
            result = ScanResult(
                scanner_name=LANE_ID,
                description=self.description,
                metadata={"enabled": False},
            )
            result.scan_time = time.time() - start
            return result
        analysis = analyze_network_infra_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
