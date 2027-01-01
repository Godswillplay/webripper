"""Network-infrastructure corpus discovery + snapshot differential
(Wave 24 D4).

Single-export analysis (``app.network_infra``) scores one scan/ACL/
segmentation export in isolation.  Dedicated network-security posture
platforms also answer two cross-network questions, offline, from data
the operator already holds (network/site/VPC snapshot exports -- site,
environment, owner, exposure/firewall/egress/cleartext/segmentation/
management/SNMP/VPN/peering/NAT posture, firmware support/freshness,
credential fingerprints and the config export itself -- plus flow-event
aggregates):

* **Discovery** -- given a corpus of network snapshots plus flow-event
  aggregates, discover the network/credential graph inside it.  Each
  network's export is run through the real base analyzer, then
  correlated across the corpus: internet-exposed admin/data services,
  any-any allow, unrestricted egress, cleartext protocols,
  unauthenticated services, segmentation breaches, prod/non-prod
  bridges, flat networks, exposed management planes, weak SNMP/VPN,
  broad peering trust, sensitive NAT forwards, disabled firewalls and
  missing default-deny in prod networks, end-of-life/stale firmware on
  critical networks, credential fingerprints shared across networks
  (and between prod and non-prod), egress-policy drift outliers,
  ownerless/terminated-owner/decommissioned-but-enabled networks,
  duplicate identities, stale access reviews, and flow events for
  unknown networks or anonymous admin access.
* **Differential** -- given baseline and current snapshots, prove what
  regressed: internet admin/data exposure, any-any allow, unrestricted
  egress, cleartext protocols, segmentation breaches, exposed
  management, weak SNMP/VPN, sensitive NAT forwards or a disabled
  firewall introduced, peering trust broadened, default-deny removed,
  firmware support ended, credentials newly shared, owners lost,
  decommissioned networks newly enabled, access-review staleness
  crossing threshold, and new shadow flow events.  Identical snapshots
  and improvements produce no findings (twin controls).

Nothing is contacted or changed; credential values are never read
(only operator-supplied fingerprints match); the lane never scans,
probes or connects to a network or device.  Findings are static
observations at POSSIBLE confidence (``tier="observed"``), never
VERIFIED -- flow-event aggregates are provided data, not a live probe
by this lane.  Absence findings require explicit fields: a partial
export that omits exposure, firewall, egress or owner settings invents
nothing.  Discovery is corpus-seeded offline by design: it finds
relationships inside supplied snapshots/events, it does not crawl a
network, and a network absent from the supplied corpus is invisible to
it.  That limit is published in ``app/lane_depth.py`` alongside the D4
rating.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

NETWORK_INTEL_VERSION = "2027-01-01.1"
MAX_NETWORKS = 500
MAX_EVENTS = 20000
ACCESS_REVIEW_STALE_DAYS = 365
FIRMWARE_STALE_DAYS = 365

CHECK_IDS: Tuple[str, ...] = (
    "network.discovery.internet_admin_exposed_prod_network",
    "network.discovery.internet_data_exposed_prod_network",
    "network.discovery.any_any_allow_prod_network",
    "network.discovery.unrestricted_egress_prod_network",
    "network.discovery.cleartext_protocol_prod_network",
    "network.discovery.unauthenticated_service_prod_network",
    "network.discovery.segmentation_breach_prod_network",
    "network.discovery.prod_nonprod_bridge_prod_network",
    "network.discovery.flat_network_prod_network",
    "network.discovery.mgmt_plane_exposed_prod_network",
    "network.discovery.snmp_weak_prod_network",
    "network.discovery.vpn_weak_prod_network",
    "network.discovery.peering_broad_trust_prod_network",
    "network.discovery.nat_sensitive_forward_prod_network",
    "network.discovery.firewall_disabled_prod_network",
    "network.discovery.default_deny_missing_prod_network",
    "network.discovery.firmware_eol_critical_network",
    "network.discovery.stale_firmware_critical_network",
    "network.discovery.credential_fingerprint_shared_across_networks",
    "network.discovery.credential_fingerprint_shared_prod_nonprod",
    "network.discovery.egress_policy_drift_outlier",
    "network.discovery.ownerless_prod_network",
    "network.discovery.terminated_owner_active_network",
    "network.discovery.decommissioned_network_still_enabled",
    "network.discovery.duplicate_network_identity",
    "network.discovery.stale_access_review_critical_network",
    "network.discovery.flow_event_unknown_network",
    "network.discovery.flow_event_anonymous_admin_access",
    "network.diff.internet_admin_exposure_introduced_prod",
    "network.diff.internet_data_exposure_introduced",
    "network.diff.any_any_allow_introduced",
    "network.diff.unrestricted_egress_introduced",
    "network.diff.cleartext_protocol_introduced",
    "network.diff.segmentation_breach_introduced",
    "network.diff.mgmt_plane_exposed_since_baseline",
    "network.diff.snmp_weak_introduced",
    "network.diff.vpn_weak_introduced",
    "network.diff.peering_trust_broadened",
    "network.diff.nat_sensitive_forward_introduced",
    "network.diff.firewall_disabled_since_baseline",
    "network.diff.default_deny_removed",
    "network.diff.firmware_support_ended_since_baseline",
    "network.diff.credential_fingerprint_newly_shared",
    "network.diff.network_became_ownerless_or_terminated",
    "network.diff.decommissioned_network_newly_enabled",
    "network.diff.access_review_staleness_crossed_threshold",
    "network.diff.new_shadow_flow_event",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful event statuses, anonymous actor
# classes, admin-action tokens/ports, end-of-life support tokens,
# default SNMP communities, weak VPN protocols/ciphers, cleartext
# protocols, and first-party network prefixes whose flow events are
# expected even when a network registry export omits them (flow
# collectors / monitoring).
_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox",
            "trial", "demo"}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod",
                "pci", "cde"}
_DECOMMISSIONED = {"decommissioned", "archived", "deprecated",
                   "retired", "sunset", "eol", "closed", "deleted"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "successful", "allowed",
            "completed", "accepted", "applied", "executed",
            "permitted"}
_ANON_ACTORS = {"anonymous", "guest", "unauthenticated", "unknown",
                "external", "anonymousclient", "defaultuser"}
_ADMIN_TOKENS = ("ssh", "rdp", "winrm", "telnet", "snmp", "admin",
                 "management", "vnc", "ipmi", "smb")
_ADMIN_PORTS = {22, 23, 135, 139, 161, 445, 623, 3389, 5900, 5901,
                5985, 5986}
_EOL_TOKENS = {"eol", "endoflife", "endofsale", "unsupported",
               "outofsupport", "discontinued"}
DEFAULT_SNMP_COMMUNITIES = {"public", "private", "community", "snmp",
                            "admin", "read", "write", "manager",
                            "default", "cisco"}
WEAK_VPN_PROTOCOLS = {"pptp", "l2tp", "ikev1", "ipsecke1",
                      "ipsecikev1", "sstplegacy"}
WEAK_VPN_CIPHERS = {"des", "3des", "rc4", "md5", "sha1", "none",
                    "null", "export"}
CLEARTEXT_PROTOCOLS = {"telnet", "ftp", "tftp", "rsh", "rlogin",
                       "rexec", "snmpv1", "snmpv2c", "ldap"}
KNOWN_NETWORK_PREFIXES = (
    "system-", "system_", "platform-", "infra-", "scanner-",
    "monitoring-", "healthcheck-", "flow-collector-", "netflow-",
    "noc-", "collector-",
)


def _known_network(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_NETWORK_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="network_infra", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id,
                  "lane": "network_infra",
                  "mode_lane": "network_infra",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": subject,
                  **({"cwe": cwe} if cwe else {}),
                  **({"attack": attack} if attack else {})})


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "",
            attack: str = "") -> None:
        check_id = f"network.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, attack=attack,
            subject=subject))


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


def _present(entry: Dict[str, Any], *keys: str) -> bool:
    return any(k in entry and entry[k] is not None for k in keys)


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes", "1", "enabled", "on", "required",
                 "allowed", "unrestricted", "public", "anyone", "open"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "notrequired", "restricted", "private", "closed"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(str(value).strip())
    except (TypeError, ValueError, OverflowError):
        return None


def _norm_token(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _merged(raw: Dict[str, Any], *sections: str) -> Dict[str, Any]:
    """Top-level fields overlaid by nested section dicts (nested wins
    only for keys the top level leaves unset)."""
    out = dict(raw)
    for section in sections:
        sub = raw.get(section)
        if isinstance(sub, dict):
            for key, value in sub.items():
                out.setdefault(key, value)
    return out


def _flag(src: Dict[str, Any], *keys: str) -> Optional[bool]:
    for key in keys:
        if key in src and src[key] is not None:
            parsed = _bool(src[key])
            if parsed is not None:
                return parsed
    return None


def _export_of(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    for key in ("export", "config_export", "network_export",
                "artifact", "bundle"):
        value = raw.get(key)
        if isinstance(value, dict) and value:
            return value
    return None


_BUNDLE_KEYS = ("network_corpus", "network_snapshots",
                "site_snapshots", "vpc_snapshots", "flow_events",
                "baseline_snapshot", "current_snapshot")


def _base_kinds(raw: Dict[str, Any]) -> Set[str]:
    """Run the real base analyzer over the nested config export."""
    export = _export_of(raw)
    if not export:
        return set()
    # Never recurse into corpus/differential bundles from an export.
    export = {k: v for k, v in export.items() if k not in _BUNDLE_KEYS}
    if not export:
        return set()
    from .network_infra import analyze_network_infra
    try:
        result = analyze_network_infra(export)
    except Exception:
        return set()
    kinds = set()
    for finding in result.findings:
        check_id = str(finding.metadata.get("check_id", ""))
        kinds.add(check_id.split(".", 1)[-1])
    return kinds


_RANK = {
    "disabled": 0, "blocked": 0, "none": 0, "off": 0, "denied": 0,
    "restricted": 1, "allowlist": 1, "allowlisted": 1,
    "filtered": 1, "routeonly": 1,
    "unrestricted": 2, "allowed": 2, "enabled": 2, "all": 2,
    "any": 2, "open": 2, "public": 2, "anyone": 2,
    "unfiltered": 2, "broad": 2, "fulltrust": 2,
}


def _rank(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return 2 if value else 0
    if value is None:
        return None
    return _RANK.get(_norm_token(value))


def _fingerprints(raw: Dict[str, Any]) -> Set[str]:
    fps: Set[str] = set()
    for key in ("credential_fingerprints", "device_fingerprints",
                "fingerprints", "password_fingerprints",
                "admin_credential_fingerprints"):
        for value in _as_list(raw.get(key)):
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    for cred in _dicts(raw.get("credentials")) + \
            _dicts(raw.get("accounts")):
        for key in ("fingerprint", "credential_fingerprint",
                    "secret_fingerprint"):
            value = cred.get(key)
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    return fps


def _normalise_network(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "policy", "network_posture",
                  "firewall", "segmentation_posture")
    base = _base_kinds(raw)
    name = str(_first(src, "network", "name", "site", "vpc",
                      "segment", "id") or "unnamed-network")
    network_id = str(_first(src, "network_id", "site_id", "vpc_id",
                            "asset_id") or "")
    env = _norm_token(_first(src, "environment", "env", "tier",
                             "zone_class"))
    criticality = _norm_token(_first(src, "criticality", "importance"))
    status = _norm_token(_first(src, "status", "lifecycle",
                                "lifecycle_status"))
    enabled = _flag(src, "enabled", "active", "in_service", "online")
    owner_present = _present(src, "owner", "owning_team", "admin_owner")
    owner = str(_first(src, "owner", "owning_team", "admin_owner")
                or "")
    owner_status = _norm_token(_first(src, "owner_status",
                                      "owner_state"))

    def flag_or_base(keys: Tuple[str, ...], base_kinds: Set[str],
                     invert: bool = False) -> Optional[bool]:
        # A bad fact in the nested config export, or in any
        # synonymous snapshot field, wins over a contradictory
        # summary field.
        if base & base_kinds:
            return True
        seen = False
        for key in keys:
            if key in src and src[key] is not None:
                parsed = _bool(src[key])
                if parsed is None:
                    continue
                seen = True
                if parsed is (not invert):
                    return True
        return False if seen else None

    admin_exposed = flag_or_base(
        ("internet_admin_exposed", "admin_ports_internet_exposed",
         "internet_facing_admin", "wan_admin_exposed"),
        {"exposed_admin_service", "fw_internet_admin_port_allow"})
    data_exposed = flag_or_base(
        ("internet_data_exposed", "data_ports_internet_exposed",
         "internet_facing_database", "wan_data_exposed"),
        {"exposed_database_service",
         "exposed_container_or_orch_api",
         "fw_internet_data_port_allow"})
    any_any = flag_or_base(
        ("any_any_allow", "allow_any_any", "any_to_any_allow"),
        {"fw_any_any_allow"})
    egress = flag_or_base(
        ("unrestricted_egress", "egress_unrestricted",
         "allow_all_egress"),
        {"fw_unrestricted_egress"})
    egress_rank = None
    for key in ("egress", "egress_policy", "outbound_access"):
        rank = _rank(src.get(key))
        if rank is not None:
            egress_rank = rank if egress_rank is None else \
                max(egress_rank, rank)
    if egress_rank is not None:
        egress = egress_rank == 2 or egress is True
    cleartext = flag_or_base(
        ("cleartext_protocols_enabled", "cleartext_protocol",
         "legacy_cleartext_enabled", "telnet_enabled"),
        {"cleartext_legacy_protocol"})
    for pkey in ("management_protocol", "legacy_protocol"):
        proto = _norm_token(src.get(pkey))
        if not proto:
            continue
        if proto in CLEARTEXT_PROTOCOLS:
            cleartext = True
        elif cleartext is None:
            cleartext = False
    unauth = flag_or_base(
        ("unauthenticated_service", "anonymous_service_enabled",
         "unauthenticated_services_exposed"),
        {"unauthenticated_service_indicator"})
    seg_breach = flag_or_base(
        ("segmentation_breach", "untrusted_to_data_allowed",
         "untrusted_to_mgmt_allowed", "guest_to_corp_allowed",
         "ot_it_unfiltered"),
        {"segmentation_untrusted_to_data",
         "segmentation_untrusted_to_mgmt",
         "segmentation_guest_to_corp",
         "segmentation_ot_it_convergence",
         "segmentation_dmz_to_internal_broad",
         "reachability_multi_hop_pivot"})
    if _flag(src, "segmented", "network_segmentation_enabled") \
            is False and _flag(src, "segmentation_breach") is None:
        # Explicitly unsegmented is a breach fact, not an absence.
        seg_breach = True if seg_breach is not False else seg_breach
    bridge = flag_or_base(
        ("prod_nonprod_bridge", "prod_nonprod_connected",
         "nonprod_to_prod_allowed"),
        {"segmentation_prod_nonprod_bridge"})
    flat = flag_or_base(
        ("flat_network", "flat", "no_east_west_filtering"),
        {"segmentation_flat_network",
         "segmentation_missing_east_west_filter"})
    mgmt = flag_or_base(
        ("mgmt_plane_exposed", "management_plane_exposed",
         "device_management_exposed", "mgmt_exposed"),
        {"mgmt_plane_exposed"})
    snmp_weak = flag_or_base(
        ("snmp_weak", "snmp_default_community",
         "default_snmp_community", "weak_snmp"),
        {"snmp_weak_config"})
    snmp_version = _norm_token(_first(src, "snmp_version"))
    if snmp_version in ("v1", "v2", "v2c", "snmpv1", "snmpv2c", "1",
                        "2", "2c"):
        snmp_weak = True
    elif snmp_version and snmp_weak is None:
        snmp_weak = False
    community = str(_first(src, "snmp_community", "community_string")
                    or "").strip().lower()
    if community:
        # Community value itself is never echoed into evidence.
        snmp_weak = community in DEFAULT_SNMP_COMMUNITIES or \
            snmp_weak is True
    vpn_weak = flag_or_base(
        ("vpn_weak", "weak_vpn", "vpn_weak_crypto",
         "split_tunnel_unrestricted"),
        {"vpn_weak_or_split_tunnel"})
    vpn_proto = _norm_token(_first(src, "vpn_protocol",
                                   "tunnel_protocol"))
    if vpn_proto:
        vpn_weak = vpn_proto in WEAK_VPN_PROTOCOLS or \
            vpn_weak is True
    vpn_cipher = _norm_token(_first(src, "vpn_encryption",
                                    "vpn_cipher", "tunnel_cipher"))
    if vpn_cipher:
        vpn_weak = vpn_cipher in WEAK_VPN_CIPHERS or \
            vpn_weak is True
    peering_rank = None
    for key in ("peering_trust", "peering_access", "peering"):
        rank = _rank(src.get(key))
        if rank is not None:
            peering_rank = rank if peering_rank is None else \
                max(peering_rank, rank)
    peering_broad = flag_or_base(
        ("peering_broad_trust", "broad_peering", "peering_unfiltered"),
        {"peering_broad_trust"})
    if peering_rank is not None:
        peering_broad = peering_rank == 2 or peering_broad is True
    nat = flag_or_base(
        ("nat_sensitive_forward", "sensitive_port_forward",
         "port_forward_sensitive"),
        {"nat_port_forward_sensitive"})
    fw_disabled = flag_or_base(
        ("firewall_enabled", "fw_enabled"),
        {"fw_disabled_or_permissive_policy"}, invert=True)
    if _flag(src, "firewall_disabled", "fw_disabled") is True:
        fw_disabled = True
    default_deny_missing = flag_or_base(
        ("default_deny", "default_deny_enabled",
         "explicit_default_deny"),
        {"fw_missing_default_deny"}, invert=True)
    default_action = _norm_token(_first(src, "default_action",
                                        "default_policy"))
    if default_action in ("allow", "accept", "permit"):
        default_deny_missing = True
    elif default_action in ("deny", "drop", "reject") and \
            default_deny_missing is None:
        default_deny_missing = False
    support = _norm_token(_first(src, "support_status",
                                 "vendor_support", "firmware_support"))
    eol = None
    if support:
        eol = support in _EOL_TOKENS
    if _flag(src, "firmware_eol", "vendor_support_ended",
             "end_of_life") is True:
        eol = True
    elif eol is None and _present(src, "firmware_eol",
                                  "vendor_support_ended"):
        eol = False

    def _max_num(*keys: str) -> Optional[float]:
        # Synonymous age fields: the stalest stated value wins over
        # a fresher summary field.
        vals = [v for v in (_num(src.get(k)) for k in keys)
                if v is not None]
        return max(vals) if vals else None

    review_days = _max_num("last_access_review_days_ago",
                           "access_review_days_ago",
                           "days_since_access_review")
    firmware_days = _max_num("days_since_firmware_update",
                             "firmware_age_days",
                             "days_since_patch")
    decommissioned = status in _DECOMMISSIONED
    return {
        "name": name, "key": name.strip().lower(),
        "network_id": network_id,
        "network_type": str(_first(src, "network_type", "type",
                                   "vendor") or ""),
        "env": env, "is_prod": env in _PROD,
        "is_nonprod": env in _NONPROD,
        "is_critical": criticality in _CRITICALITY or env in _PROD,
        "status": status, "decommissioned": decommissioned,
        "enabled": enabled,
        "active": not decommissioned and enabled is not False,
        "owner": owner, "owner_present": owner_present,
        "owner_status": owner_status,
        "admin_exposed": admin_exposed, "data_exposed": data_exposed,
        "any_any": any_any, "egress": egress,
        "egress_rank": egress_rank, "cleartext": cleartext,
        "unauthenticated": unauth, "seg_breach": seg_breach,
        "bridge": bridge, "flat": flat, "mgmt_exposed": mgmt,
        "snmp_weak": snmp_weak, "vpn_weak": vpn_weak,
        "peering_broad": peering_broad, "peering_rank": peering_rank,
        "nat_sensitive": nat, "fw_disabled": fw_disabled,
        "default_deny_missing": default_deny_missing, "eol": eol,
        "policy_group": str(_first(src, "policy_group",
                                   "egress_policy_group") or ""),
        "review_days": review_days, "firmware_days": firmware_days,
        "fingerprints": _fingerprints(src),
        "base_kinds": base,
    }


def _normalise_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    network = str(_first(entry, "network", "site", "vpc",
                         "network_name", "src_network",
                         "source_network") or "")
    action = _norm_token(_first(entry, "action", "event", "type",
                                "operation", "service"))
    port = _num(_first(entry, "dst_port", "port",
                       "destination_port"))
    return {
        "network": network, "key": network.strip().lower(),
        "action": action,
        "status": _norm_token(_first(entry, "status", "result",
                                     "outcome", "disposition",
                                     "decision")),
        "actor_type": _norm_token(_first(entry, "actor_type",
                                         "caller_type", "actor_class",
                                         "actor")),
        "admin": any(tok in action for tok in _ADMIN_TOKENS) or
                 (port is not None and int(port) in _ADMIN_PORTS),
    }


_NETWORK_KEYS = ("networks", "network_corpus", "network_snapshots",
                 "site_snapshots", "vpc_snapshots", "sites", "vpcs")
_EVENT_KEYS = ("flow_events", "event_aggregates", "network_events",
               "flow_aggregates", "events")


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    networks_raw: List[Dict[str, Any]] = []
    events_raw: List[Dict[str, Any]] = []
    if isinstance(data, dict):
        for key in _NETWORK_KEYS:
            if isinstance(data.get(key), list):
                networks_raw = _dicts(data[key])
                break
        if not networks_raw and _present(data, "network", "name",
                                         "site"):
            networks_raw = [data]
        for key in _EVENT_KEYS:
            if isinstance(data.get(key), list):
                events_raw = _dicts(data[key])
                break
    elif isinstance(data, (list, tuple)):
        networks_raw = _dicts(list(data))
    return {
        "networks": [_normalise_network(n)
                     for n in networks_raw[:MAX_NETWORKS]],
        "events": [_normalise_event(e)
                   for e in events_raw[:MAX_EVENTS]],
        "events_present": bool(events_raw),
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    networks = snap["networks"]
    return {
        "networks": len(networks),
        "prod_networks": sum(1 for n in networks if n["is_prod"]),
        "critical_networks": sum(1 for n in networks
                                 if n["is_critical"]),
        "events": len(snap["events"]),
        "intel_version": NETWORK_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }


def _kind(network: Dict[str, Any]) -> str:
    if network["is_prod"]:
        return "prod"
    if network["is_nonprod"]:
        return "nonprod"
    return "standard"


def _fingerprint_holders(snap: Dict[str, Any]
                         ) -> Dict[str, List[Tuple[str, str]]]:
    holders: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    for network in snap["networks"]:
        for fp in network["fingerprints"]:
            holders[fp].append((network["name"], _kind(network)))
    return holders


def _shared_fingerprints(snap: Dict[str, Any]) -> Set[str]:
    return {fp for fp, holders in _fingerprint_holders(snap).items()
            if len({name for name, _ in holders}) >= 2}


def _shadow_events(snap: Dict[str, Any]) -> List[Dict[str, Any]]:
    known = {n["key"] for n in snap["networks"]}
    known |= {n["network_id"].lower() for n in snap["networks"]
              if n["network_id"]}
    return [e for e in snap["events"]
            if e["key"] and e["key"] not in known
            and not _known_network(e["network"])
            and e["status"] in _SUCCESS]


# (field, check, severity, title, remediation, cwe, attack, scope)
# scope: "prod" or "critical".
_PROD_CHECKS = (
    ("admin_exposed",
     "discovery.internet_admin_exposed_prod_network",
     Severity.HIGH, "Internet-exposed admin service in prod network",
     "Restrict admin services to a bastion/VPN management plane "
     "with MFA and source allowlisting.", "CWE-200", "T1133", "prod"),
    ("data_exposed",
     "discovery.internet_data_exposed_prod_network",
     Severity.CRITICAL,
     "Internet-exposed data service in prod network",
     "Isolate data/orchestration services in private subnets with "
     "strict ACLs.", "CWE-200", "T1190", "prod"),
    ("any_any", "discovery.any_any_allow_prod_network",
     Severity.CRITICAL, "Any-any allow rule in prod network",
     "Replace any-any allows with narrow least-privilege rules.",
     "CWE-284", "T1190", "prod"),
    ("egress", "discovery.unrestricted_egress_prod_network",
     Severity.MEDIUM, "Unrestricted egress in prod network",
     "Restrict egress to approved destinations, proxies and ports.",
     "CWE-284", "T1048", "prod"),
    ("cleartext", "discovery.cleartext_protocol_prod_network",
     Severity.HIGH, "Cleartext protocol in prod network",
     "Disable Telnet/FTP/TFTP/r-services/LDAP/SNMPv1-v2c; use "
     "encrypted equivalents.", "CWE-319", "T1040", "prod"),
    ("unauthenticated",
     "discovery.unauthenticated_service_prod_network",
     Severity.HIGH, "Unauthenticated service in prod network",
     "Enable strong authentication; restrict to trusted clients.",
     "CWE-306", "T1078", "prod"),
    ("seg_breach", "discovery.segmentation_breach_prod_network",
     Severity.CRITICAL, "Segmentation breach in prod network",
     "Enforce tier segmentation; mediate via hardened app/API "
     "tiers and jump hosts.", "CWE-284", "T1021", "prod"),
    ("bridge", "discovery.prod_nonprod_bridge_prod_network",
     Severity.HIGH, "Prod/non-prod bridge in prod network",
     "Separate prod and non-prod with explicit deny rules.",
     "CWE-284", "T1021", "prod"),
    ("flat", "discovery.flat_network_prod_network",
     Severity.MEDIUM, "Flat unsegmented prod network",
     "Separate roles into VLANs/subnets with least-privilege ACLs "
     "and east-west filtering.", "CWE-284", "T1021", "prod"),
    ("mgmt_exposed", "discovery.mgmt_plane_exposed_prod_network",
     Severity.HIGH, "Management plane exposed in prod network",
     "Restrict device management to an OOB VLAN with source ACLs; "
     "SSHv2/HTTPS/SNMPv3 only.", "CWE-284", "T1133", "prod"),
    ("snmp_weak", "discovery.snmp_weak_prod_network",
     Severity.HIGH, "Weak SNMP in prod network",
     "SNMPv3 authPriv or disable SNMP; never default communities.",
     "CWE-798", "T1078", "prod"),
    ("vpn_weak", "discovery.vpn_weak_prod_network",
     Severity.HIGH, "Weak VPN in prod network",
     "WireGuard or IPsec IKEv2 with modern ciphers and MFA; "
     "mediate split tunnelling.", "CWE-327", "T1040", "prod"),
    ("peering_broad", "discovery.peering_broad_trust_prod_network",
     Severity.HIGH, "Broad peering trust in prod network",
     "Route filtering and stateful ACLs on peered links; required "
     "flows only.", "CWE-284", "T1021", "prod"),
    ("nat_sensitive",
     "discovery.nat_sensitive_forward_prod_network",
     Severity.HIGH, "Sensitive NAT forward in prod network",
     "Remove public forwards to admin/data services; use TLS "
     "gateways or VPN.", "CWE-200", "T1190", "prod"),
    ("fw_disabled", "discovery.firewall_disabled_prod_network",
     Severity.HIGH, "Firewall disabled in prod network",
     "Enable the firewall with a default-deny baseline.",
     "CWE-276", "T1562.004", "prod"),
    ("default_deny_missing",
     "discovery.default_deny_missing_prod_network",
     Severity.MEDIUM, "Default deny missing in prod network",
     "Add an explicit logged deny catch-all; default action deny.",
     "CWE-276", "T1562.004", "prod"),
    ("eol", "discovery.firmware_eol_critical_network",
     Severity.HIGH, "End-of-life firmware on critical network",
     "Replace or isolate; no vendor patches will come.",
     "CWE-1104", "", "critical"),
)


def discover_network_corpus(
        corpus: Any, *, events: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over network snapshots + flow events.

    ``corpus`` is a list of network snapshots (or a snapshot dict with
    ``networks``/``network_corpus``); ``events`` is flow-event
    aggregates.  Returns (findings, inventory).  Nothing is contacted
    or changed; no network or device is scanned or probed.
    """
    snap = _normalise_snapshot(corpus)
    if events:
        snap["events"] = [_normalise_event(e)
                          for e in list(events)[:MAX_EVENTS]
                          if isinstance(e, dict)]
        snap["events_present"] = True
    c = _Collector()
    networks = snap["networks"]

    # Credential fingerprints shared across networks.
    for fp, holders in sorted(_fingerprint_holders(snap).items()):
        names = {name for name, _ in holders}
        if len(names) < 2:
            continue
        c.add(Severity.HIGH,
              "discovery.credential_fingerprint_shared_"
              "across_networks",
              "Credential fingerprint shared across networks",
              "The same device/admin credential fingerprint appears "
              "in more than one network, so one leaked secret "
              "unlocks every network holding it. Fingerprint match "
              "only; values are never read.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(sorted(names))[:250],
              remediation="One scoped credential per network; rotate "
                          "the shared value everywhere.",
              cwe="CWE-798", attack="T1552")
        kinds = {kind for _, kind in holders}
        if "prod" in kinds and "nonprod" in kinds:
            c.add(Severity.HIGH,
                  "discovery.credential_fingerprint_shared_"
                  "prod_nonprod",
                  "Prod credential fingerprint also in non-prod "
                  "network",
                  "A production network credential is also present "
                  "in a non-production network, where weaker "
                  "controls expose prod management surface.",
                  subject=f"fingerprint:{fp[:32]}",
                  evidence="; ".join(sorted(names))[:250],
                  remediation="Separate prod/non-prod credentials; "
                              "rotate the shared value.",
                  cwe="CWE-798", attack="T1552")

    # Egress-policy drift outliers within a policy group.
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for network in networks:
        if network["active"] and network["policy_group"] \
                and network["egress"] is not None:
            groups[network["policy_group"]].append(network)
    for group, members in sorted(groups.items()):
        bad = [n for n in members if n["egress"] is True]
        good = [n for n in members if n["egress"] is False]
        if len(members) >= 4 and len(bad) == 1 and len(good) >= 3:
            network = bad[0]
            c.add(Severity.MEDIUM,
                  "discovery.egress_policy_drift_outlier",
                  f"Unrestricted egress drift outlier in "
                  f"{network['name']}",
                  "One network in the egress policy group allows "
                  "unrestricted egress while its peers restrict it, "
                  "suggesting local drift from the group baseline.",
                  subject=f"network:{network['key']}",
                  evidence=f"group={group} "
                           f"network={network['name']} "
                           f"peers_restricted={len(good)}",
                  remediation="Re-apply the group egress baseline or "
                              "record an approved exception.",
                  cwe="CWE-284", attack="T1048")

    # Duplicate network identities.
    by_id: Dict[str, Set[str]] = defaultdict(set)
    for network in networks:
        if network["network_id"]:
            by_id[network["network_id"].lower()].add(network["name"])
    for network_id, names in sorted(by_id.items()):
        if len(names) < 2:
            continue
        c.add(Severity.MEDIUM, "discovery.duplicate_network_identity",
              "Duplicate network identity in corpus",
              "Two corpus records carry the same network id under "
              "different names, so posture for that network may be "
              "split or double-counted.",
              subject=f"network-id:{network_id}",
              evidence="; ".join(sorted(names))[:250],
              remediation="Reconcile duplicate registry records.",
              cwe="CWE-1059")

    for network in networks:
        name, subject = network["name"], f"network:{network['key']}"
        if network["decommissioned"] and network["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_network_still_enabled",
                  f"Decommissioned network {name} still enabled",
                  "A decommissioned/archived network remains "
                  "enabled, so its surface stays reachable outside "
                  "the managed estate.",
                  subject=subject,
                  evidence=f"network={name} "
                           f"status={network['status']}",
                  remediation="Disable the network, or un-archive "
                              "it with an owner and baseline policy.",
                  cwe="CWE-862", attack="T1078")
        if not network["active"]:
            continue
        prod, critical = network["is_prod"], network["is_critical"]
        for field, check, sev, title, rem, cwe, attack, scope in \
                _PROD_CHECKS:
            if network[field] is not True:
                continue
            if scope == "prod" and not prod:
                continue
            if scope == "critical" and not critical:
                continue
            c.add(sev, check, f"{title} {name}",
                  "Posture stated in the supplied network snapshot "
                  "or its nested config export.",
                  subject=subject, evidence=f"network={name}",
                  remediation=rem, cwe=cwe, attack=attack)
        if critical and network["firmware_days"] is not None and \
                network["firmware_days"] > FIRMWARE_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_firmware_critical_network",
                  f"Stale firmware on critical network {name}",
                  "Device firmware on a critical network has not "
                  "been updated within a year.",
                  subject=subject,
                  evidence=f"network={name} "
                           f"days={int(network['firmware_days'])}",
                  remediation="Apply vendor firmware updates on a "
                              "maintained cadence.",
                  cwe="CWE-1104")
        if prod and network["owner_present"] and not network["owner"]:
            c.add(Severity.MEDIUM, "discovery.ownerless_prod_network",
                  f"Prod network {name} has no owner",
                  "A production network records no owning team, so "
                  "firewall, credential and exposure changes have "
                  "no accountable holder.",
                  subject=subject, evidence=f"network={name}",
                  remediation="Assign an owning team or disable the "
                              "network.",
                  cwe="CWE-862")
        if network["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_network",
                  f"Active network {name} owned by terminated holder",
                  "The recorded owner has left, so credentials and "
                  "exceptions may be unreviewed.",
                  subject=subject, evidence=f"network={name}",
                  remediation="Reassign ownership and re-review "
                              "credentials/exceptions.",
                  cwe="CWE-613", attack="T1078")
        if critical and network["review_days"] is not None and \
                network["review_days"] > ACCESS_REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_access_review_critical_network",
                  f"Stale access review in critical network {name}",
                  "Firewall/access review on a critical network has "
                  "not happened within a year.",
                  subject=subject,
                  evidence=f"network={name} "
                           f"days={int(network['review_days'])}",
                  remediation="Review firewall rules and access.",
                  cwe="CWE-778")

    # Flow-event aggregates (provided data, never VERIFIED).
    for event in _shadow_events(snap):
        c.add(Severity.HIGH, "discovery.flow_event_unknown_network",
              f"Flow event for unknown network {event['network']}",
              "Successful flow-event aggregates reference a network "
              "absent from the supplied corpus: a shadow network or "
              "an unregistered site/VPC. Aggregates are provided "
              "data, not a live probe.",
              subject=f"network:{event['key']}",
              evidence=f"network={event['network']} "
                       f"action={event['action']}",
              remediation="Register the network in the inventory or "
                          "disconnect it.",
              cwe="CWE-862", attack="T1078")
    known = {n["key"] for n in networks}
    for event in snap["events"]:
        if event["status"] not in _SUCCESS:
            continue
        if event["key"] not in known:
            continue
        if event["actor_type"] in _ANON_ACTORS and event["admin"]:
            c.add(Severity.HIGH,
                  "discovery.flow_event_anonymous_admin_access",
                  f"Anonymous admin access event via "
                  f"{event['network']}",
                  "Flow-event aggregates show a successful admin-"
                  "service flow by an anonymous/guest actor. "
                  "Aggregates are provided data, not a live probe.",
                  subject=f"network:{event['key']}",
                  evidence=f"network={event['network']} "
                           f"actor={event['actor_type']} "
                           f"action={event['action']}",
                  remediation="Require authentication for admin "
                              "services and review the event source.",
                  cwe="CWE-306", attack="T1133")

    return c.findings, _inventory(snap)


def analyze_network_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two network corpora.

    Only regressions fire: identical snapshots and improvements are
    twin controls producing no findings.
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()
    base_by_key = {n["key"]: n for n in base["networks"]}
    cur_by_key = {n["key"]: n for n in cur["networks"]}

    newly_shared = _shared_fingerprints(cur) - \
        _shared_fingerprints(base)
    for fp in sorted(newly_shared):
        holders = sorted({name for name, _ in
                          _fingerprint_holders(cur).get(fp, [])})
        c.add(Severity.HIGH,
              "diff.credential_fingerprint_newly_shared",
              "Credential fingerprint newly shared across networks",
              "A network credential fingerprint that was unique in "
              "the baseline is now shared across networks.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(holders)[:250],
              remediation="One credential per network; rotate.",
              cwe="CWE-798", attack="T1552")

    # (field, check, severity, title, remediation, cwe, attack) for
    # boolean False->True regressions.
    bool_regressions = (
        ("data_exposed", "diff.internet_data_exposure_introduced",
         Severity.CRITICAL, "Internet data exposure introduced",
         "Isolate data/orchestration services in private subnets.",
         "CWE-200", "T1190"),
        ("any_any", "diff.any_any_allow_introduced",
         Severity.CRITICAL, "Any-any allow introduced",
         "Replace any-any allows with narrow least-privilege rules.",
         "CWE-284", "T1190"),
        ("egress", "diff.unrestricted_egress_introduced",
         Severity.MEDIUM, "Unrestricted egress introduced",
         "Restore restricted egress to approved destinations.",
         "CWE-284", "T1048"),
        ("cleartext", "diff.cleartext_protocol_introduced",
         Severity.HIGH, "Cleartext protocol introduced",
         "Disable cleartext protocols; use encrypted equivalents.",
         "CWE-319", "T1040"),
        ("seg_breach", "diff.segmentation_breach_introduced",
         Severity.CRITICAL, "Segmentation breach introduced",
         "Restore tier segmentation and jump-host mediation.",
         "CWE-284", "T1021"),
        ("mgmt_exposed", "diff.mgmt_plane_exposed_since_baseline",
         Severity.HIGH, "Management plane exposed since baseline",
         "Restrict device management to an OOB VLAN with ACLs.",
         "CWE-284", "T1133"),
        ("snmp_weak", "diff.snmp_weak_introduced",
         Severity.HIGH, "Weak SNMP introduced",
         "SNMPv3 authPriv or disable SNMP.",
         "CWE-798", "T1078"),
        ("vpn_weak", "diff.vpn_weak_introduced",
         Severity.HIGH, "Weak VPN introduced",
         "Restore modern VPN protocol/ciphers with MFA.",
         "CWE-327", "T1040"),
        ("nat_sensitive", "diff.nat_sensitive_forward_introduced",
         Severity.HIGH, "Sensitive NAT forward introduced",
         "Remove public forwards to admin/data services.",
         "CWE-200", "T1190"),
        ("fw_disabled", "diff.firewall_disabled_since_baseline",
         Severity.HIGH, "Firewall disabled since baseline",
         "Re-enable the firewall with a default-deny baseline.",
         "CWE-276", "T1562.004"),
        ("default_deny_missing", "diff.default_deny_removed",
         Severity.MEDIUM, "Default deny removed",
         "Restore explicit logged deny catch-all.",
         "CWE-276", "T1562.004"),
        ("eol", "diff.firmware_support_ended_since_baseline",
         Severity.HIGH, "Firmware support ended since baseline",
         "Plan replacement or isolation; no patches will come.",
         "CWE-1104", ""),
    )

    for key, network in sorted(cur_by_key.items()):
        prior = base_by_key.get(key)
        if prior is None:
            continue
        name, subject = network["name"], f"network:{key}"
        if network["is_prod"] and prior["admin_exposed"] is False \
                and network["admin_exposed"] is True:
            c.add(Severity.HIGH,
                  "diff.internet_admin_exposure_introduced_prod",
                  f"Internet admin exposure introduced in prod "
                  f"network {name}",
                  "A production network whose admin services were "
                  "not internet-facing in the baseline now exposes "
                  "them.",
                  subject=subject, evidence=f"network={name}",
                  remediation="Restrict admin services to a "
                              "bastion/VPN management plane.",
                  cwe="CWE-200", attack="T1133")
        for field, check, sev, title, rem, cwe, attack in \
                bool_regressions:
            if prior[field] is False and network[field] is True:
                c.add(sev, check, f"{title} in {name}",
                      "Posture regressed against the baseline "
                      "snapshot for this network.",
                      subject=subject, evidence=f"network={name}",
                      remediation=rem, cwe=cwe, attack=attack)
        peering_broadened = (
            prior["peering_rank"] is not None
            and network["peering_rank"] is not None
            and network["peering_rank"] > prior["peering_rank"]) or (
            prior["peering_broad"] is False
            and network["peering_broad"] is True)
        if peering_broadened:
            c.add(Severity.HIGH, "diff.peering_trust_broadened",
                  f"Peering trust broadened in {name}",
                  "Peering trust broadened against the baseline "
                  "snapshot for this network.",
                  subject=subject, evidence=f"network={name}",
                  remediation="Restore baseline route filtering and "
                              "peering ACLs.",
                  cwe="CWE-284", attack="T1021")
        was_owned = bool(prior["owner"]) and \
            prior["owner_status"] not in _TERMINATED
        now_unowned = (network["owner_present"]
                       and not network["owner"]) or \
            network["owner_status"] in _TERMINATED
        if was_owned and now_unowned:
            c.add(Severity.MEDIUM,
                  "diff.network_became_ownerless_or_terminated",
                  f"Network {name} became ownerless or "
                  f"terminated-owned",
                  "Ownership was lost between snapshots, leaving "
                  "firewall/credentials unaccountable.",
                  subject=subject, evidence=f"network={name}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862")
        if prior["decommissioned"] and prior["enabled"] is False \
                and network["decommissioned"] \
                and network["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_network_newly_enabled",
                  f"Decommissioned network {name} newly enabled",
                  "A decommissioned network that was disabled in "
                  "the baseline is enabled again.",
                  subject=subject, evidence=f"network={name}",
                  remediation="Disable it or un-archive with owner "
                              "and baseline policy.",
                  cwe="CWE-862", attack="T1078")
        if prior["review_days"] is not None and \
                network["review_days"] is not None and \
                prior["review_days"] <= ACCESS_REVIEW_STALE_DAYS < \
                network["review_days"]:
            c.add(Severity.MEDIUM,
                  "diff.access_review_staleness_crossed_threshold",
                  f"Access-review staleness crossed threshold in "
                  f"{name}",
                  "Firewall/access review aged past one year "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"network={name} "
                           f"days={int(network['review_days'])}",
                  remediation="Run the firewall/access review.",
                  cwe="CWE-778")

    base_shadow = {e["key"] for e in _shadow_events(base)}
    for event in _shadow_events(cur):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_flow_event",
              f"New shadow flow event for {event['network']}",
              "Successful flow-event aggregates for a network "
              "absent from the corpus appeared since the baseline: "
              "a shadow network or unregistered site/VPC. "
              "Aggregates are provided data, not a live probe.",
              subject=f"network:{event['key']}",
              evidence=f"network={event['network']} "
                       f"action={event['action']}",
              remediation="Register the network in the inventory or "
                          "disconnect it.",
              cwe="CWE-862", attack="T1078")

    inventory = _inventory(cur)
    inventory["baseline_networks"] = len(base["networks"])
    return c.findings, inventory
