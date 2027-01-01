"""Wave 4: network_infra specialist lane tests (TDD red -> green).

Covers:
- Reachability simulation (ordered ACLs, first-match-wins, explicit deny
  precedence, priority sorting, CIDR containment, port ranges, multi-hop
  BFS graph pivot paths, choke points via app.graph_engine.Graph)
- Segmentation checks (untrusted->data, untrusted->mgmt, dmz->internal,
  prod/non-prod bridge, OT/IT convergence, guest->corp, flat network,
  east-west lateral filter)
- Exposed services & scan parsers (structured JSON/YAML, Nmap XML incl.
  XXE refusal, Nmap greppable/text, Masscan JSON, iptables-save,
  Cisco ACL text, generic kv config)
- NAT/port-forwarding, device management plane, SNMP weak config, VPN
  weak/split-tunnel, peering broad trust
- Clean controls and signature traps (zero false positives)
- Redaction, bounds, determinism, malformed input degradation
- Registry, CLI, worker, universal, MCP, report, catalog, correlator,
  and ground-truth integration
"""
from __future__ import annotations

import json

import pytest


# ---------------------------------------------------------------- fixtures

def _planted_structured() -> dict:
    """Comprehensive planted network_infra scenario covering all check groups."""
    return {
        "inventory_complete": True,
        "zones": [
            {"id": "internet", "cidr": "0.0.0.0/0", "trust_level": "internet"},
            {"id": "guest", "cidr": "10.99.0.0/24", "trust_level": "guest"},
            {"id": "dmz", "cidr": "10.0.1.0/24", "trust_level": "dmz"},
            {"id": "app", "cidr": "10.0.2.0/24", "trust_level": "app"},
            {"id": "corp", "cidr": "10.0.3.0/24", "trust_level": "corp"},
            {"id": "dev", "cidr": "10.10.0.0/16", "trust_level": "dev"},
            {"id": "prod", "cidr": "10.20.0.0/16", "trust_level": "prod"},
            {"id": "data", "cidr": "10.0.4.0/24", "trust_level": "data"},
            {"id": "mgmt", "cidr": "10.0.5.0/24", "trust_level": "management"},
            {"id": "ot", "cidr": "10.50.0.0/24", "trust_level": "ot"},
        ],
        "hosts": [
            {
                "id": "bastion-pub",
                "ip": "203.0.113.10",
                "zone": "internet",
                "internet_facing": True,
                "role": "edge",
                "ports": [
                    {"port": 22, "proto": "tcp", "state": "open",
                     "service": "ssh", "banner": "OpenSSH_7.2p2 Ubuntu"},
                    {"port": 23, "proto": "tcp", "state": "open",
                     "service": "telnet", "banner": "Linux telnetd"},
                    {"port": 5432, "proto": "tcp", "state": "open",
                     "service": "postgresql", "banner": "PostgreSQL 14"},
                    {"port": 2375, "proto": "tcp", "state": "open",
                     "service": "docker", "banner": "Docker Engine API"},
                    {"port": 6379, "proto": "tcp", "state": "open",
                     "service": "redis", "auth": False,
                     "banner": "Redis 6.2 NOAUTH disabled"},
                    {"port": 443, "proto": "tcp", "state": "closed",
                     "service": "https"},
                ],
            },
            {
                "id": "web-01",
                "ip": "10.0.1.10",
                "zone": "dmz",
                "role": "web",
                "bind": "0.0.0.0",
                "ports": [
                    {"port": 443, "proto": "tcp", "state": "open",
                     "service": "https"},
                    {"port": 22, "proto": "tcp", "state": "open",
                     "service": "ssh", "bind": "0.0.0.0"},
                ],
            },
            {
                "id": "app-01",
                "ip": "10.0.2.10",
                "zone": "app",
                "role": "app",
                "ports": [
                    {"port": 8080, "proto": "tcp", "state": "open",
                     "service": "http-alt"},
                ] + [
                    {"port": 3000 + i, "proto": "tcp", "state": "open",
                     "service": f"svc-{i}"}
                    for i in range(16)
                ],
            },
            {
                "id": "db-01",
                "ip": "10.0.4.10",
                "zone": "data",
                "role": "database",
                "ports": [
                    {"port": 5432, "proto": "tcp", "state": "open",
                     "service": "postgresql"},
                ],
            },
            {
                "id": "mgmt-gw",
                "ip": "10.0.5.10",
                "zone": "mgmt",
                "role": "management",
                "ports": [
                    {"port": 22, "proto": "tcp", "state": "open",
                     "service": "ssh"},
                ],
            },
            {
                "id": "plc-01",
                "ip": "10.50.0.20",
                "zone": "ot",
                "role": "plc",
                "ports": [
                    {"port": 502, "proto": "tcp", "state": "open",
                     "service": "modbus"},
                ],
            },
        ],
        "firewall_rules": [
            # Any-any allow rule (shadows later deny rule too!)
            {"id": "r1", "priority": 10, "action": "allow",
             "direction": "inbound", "src": "0.0.0.0/0", "dst": "any",
             "proto": "any", "port": "any", "log": False},
            # Shadowed deny rule
            {"id": "r2", "priority": 50, "action": "deny",
             "direction": "inbound", "src": "0.0.0.0/0",
             "dst": "10.0.4.0/24", "proto": "tcp", "port": 5432},
            # Explicit internet -> all ports & admin & data
            {"id": "r3", "priority": 20, "action": "allow",
             "direction": "ingress", "src": "0.0.0.0/0",
             "dst": "10.0.1.0/24", "proto": "tcp", "port": "1-65535",
             "log": False},
            {"id": "r4", "priority": 21, "action": "allow",
             "direction": "ingress", "src": "0.0.0.0/0",
             "dst": "10.0.5.0/24", "proto": "tcp", "port": 22},
            {"id": "r5", "priority": 22, "action": "allow",
             "direction": "ingress", "src": "0.0.0.0/0",
             "dst": "10.0.4.0/24", "proto": "tcp", "port": 5432},
            # Unrestricted egress
            {"id": "r6", "priority": 30, "action": "allow",
             "direction": "egress", "src": "10.0.2.0/24",
             "dst": "0.0.0.0/0", "proto": "any", "port": "any"},
            # DMZ -> app/corp broad
            {"id": "r7", "priority": 35, "action": "allow",
             "direction": "inbound", "src": "dmz", "dst": "app",
             "proto": "any", "port": "any"},
            # app -> data (creates multi-hop pivot internet -> dmz -> app -> data)
            {"id": "r8", "priority": 36, "action": "allow",
             "direction": "inbound", "src": "app", "dst": "data",
             "proto": "tcp", "port": 5432},
            # prod <-> dev bridge
            {"id": "r9", "priority": 37, "action": "allow",
             "direction": "both", "src": "dev", "dst": "prod",
             "proto": "any", "port": "any"},
            # OT / IT convergence
            {"id": "r10", "priority": 38, "action": "allow",
             "direction": "inbound", "src": "corp", "dst": "ot",
             "proto": "any", "port": "any"},
            # Guest -> corp
            {"id": "r11", "priority": 39, "action": "allow",
             "direction": "inbound", "src": "guest", "dst": "corp",
             "proto": "tcp", "port": "any"},
        ],
        "firewall_policy": {"enabled": False, "default_action": "accept"},
        "nat_rules": [
            {"name": "pub-rdp", "external_ip": "203.0.113.5",
             "external_port": 3389, "internal_ip": "10.0.3.50",
             "internal_port": 3389, "proto": "tcp"},
        ],
        "devices": [
            {"name": "core-rtr-1", "type": "router",
             "mgmt_exposed": True, "mgmt_acl": False,
             "mgmt_protocols": ["telnet", "http", "snmpv2c"],
             "snmp_version": "2c", "snmp_community": "SuperSecretCommStr"},
        ],
        "vpns": [
            {"name": "corp-vpn", "protocol": "PPTP", "encryption": "3DES",
             "split_tunnel": True, "mfa": False,
             "psk": "SuperSecretVpnPsk12345"},
        ],
        "peerings": [
            {"name": "dev-prod-peer", "local_zone": "dev",
             "remote_zone": "prod", "local_cidr": "10.10.0.0/16",
             "remote_cidr": "10.20.0.0/16", "route_filter": False},
        ],
    }


def _clean_structured() -> dict:
    """Hardened, properly segmented network infrastructure (expect 0 >= LOW FP)."""
    return {
        "inventory_complete": True,
        "zones": [
            {"id": "internet", "cidr": "0.0.0.0/0", "trust_level": "internet"},
            {"id": "dmz", "cidr": "10.0.1.0/24", "trust_level": "dmz"},
            {"id": "app", "cidr": "10.0.2.0/24", "trust_level": "app"},
            {"id": "data", "cidr": "10.0.4.0/24", "trust_level": "data"},
            {"id": "mgmt", "cidr": "10.0.5.0/24", "trust_level": "management"},
            {"id": "vpn_admin", "cidr": "10.100.0.0/24", "trust_level": "corp"},
        ],
        "hosts": [
            {
                "id": "web-01", "ip": "10.0.1.10", "zone": "dmz",
                "role": "web", "internet_facing": True,
                "ports": [
                    {"port": 443, "proto": "tcp", "state": "open",
                     "service": "https", "banner": "nginx"},
                    {"port": 22, "proto": "tcp", "state": "closed",
                     "service": "ssh"},
                ],
            },
            {
                "id": "app-01", "ip": "10.0.2.10", "zone": "app",
                "role": "app",
                "ports": [
                    {"port": 8443, "proto": "tcp", "state": "open",
                     "service": "https"},
                ],
            },
            {
                "id": "db-01", "ip": "10.0.4.10", "zone": "data",
                "role": "database",
                "ports": [
                    {"port": 5432, "proto": "tcp", "state": "open",
                     "service": "postgresql", "bind": "10.0.4.10"},
                ],
            },
        ],
        "firewall_policy": {"enabled": True, "default_action": "deny"},
        "firewall_rules": [
            {"id": "r1", "priority": 10, "action": "allow",
             "direction": "inbound", "src": "0.0.0.0/0",
             "dst": "10.0.1.10/32", "proto": "tcp", "port": 443, "log": True},
            {"id": "r2", "priority": 20, "action": "allow",
             "direction": "inbound", "src": "10.0.1.10/32",
             "dst": "10.0.2.10/32", "proto": "tcp", "port": 8443, "log": True},
            {"id": "r3", "priority": 30, "action": "allow",
             "direction": "inbound", "src": "10.0.2.10/32",
             "dst": "10.0.4.10/32", "proto": "tcp", "port": 5432, "log": True},
            {"id": "r4", "priority": 40, "action": "allow",
             "direction": "inbound", "src": "10.100.0.10/32",
             "dst": "10.0.5.0/24", "proto": "tcp", "port": 22, "log": True},
            {"id": "r999", "priority": 999, "action": "deny",
             "direction": "both", "src": "0.0.0.0/0", "dst": "0.0.0.0/0",
             "proto": "any", "port": "any", "log": True},
        ],
        "devices": [
            {"name": "core-rtr-1", "type": "router",
             "mgmt_exposed": False, "mgmt_acl": True,
             "mgmt_protocols": ["ssh", "https", "snmpv3"],
             "snmp_version": "3", "snmp_security": "authPriv"},
        ],
        "vpns": [
            {"name": "corp-vpn", "protocol": "WireGuard",
             "encryption": "ChaCha20-Poly1305",
             "split_tunnel": False, "mfa": True},
        ],
        "peerings": [],
    }


def _check_ids(findings) -> set:
    return {f.metadata.get("check_id") for f in findings
            if isinstance(getattr(f, "metadata", None), dict)}


# ------------------------------------------------------------ core checks

def test_planted_detects_all_check_groups():
    from app.network_infra import CHECK_IDS, analyze_network_infra

    res = analyze_network_infra(_planted_structured(), source="planted.json")
    found = _check_ids(res.findings)
    expected_subset = {
        "network_infra.exposed_admin_service",
        "network_infra.exposed_database_service",
        "network_infra.exposed_container_or_orch_api",
        "network_infra.cleartext_legacy_protocol",
        "network_infra.deprecated_service_banner",
        "network_infra.unauthenticated_service_indicator",
        "network_infra.broad_service_binding",
        "network_infra.excessive_open_ports",
        "network_infra.fw_any_any_allow",
        "network_infra.fw_internet_allow_all_ports",
        "network_infra.fw_internet_admin_port_allow",
        "network_infra.fw_internet_data_port_allow",
        "network_infra.fw_unrestricted_egress",
        "network_infra.fw_shadowed_rule",
        "network_infra.fw_rule_unlogged",
        "network_infra.fw_disabled_or_permissive_policy",
        "network_infra.segmentation_untrusted_to_data",
        "network_infra.segmentation_untrusted_to_mgmt",
        "network_infra.segmentation_dmz_to_internal_broad",
        "network_infra.segmentation_prod_nonprod_bridge",
        "network_infra.segmentation_ot_it_convergence",
        "network_infra.segmentation_guest_to_corp",
        "network_infra.nat_port_forward_sensitive",
        "network_infra.mgmt_plane_exposed",
        "network_infra.snmp_weak_config",
        "network_infra.vpn_weak_or_split_tunnel",
        "network_infra.peering_broad_trust",
    }
    missing = expected_subset - found
    assert not missing, f"missing check_ids: {sorted(missing)}"
    assert found <= set(CHECK_IDS)
    # Never VERIFIED from provided data
    for f in res.findings:
        assert f.confidence != "VERIFIED", f.title
        assert f.tier in ("observed", "simulated")
    # Redaction: secrets must never leak into evidence/metadata
    blob = json.dumps([f.to_dict() for f in res.findings])
    assert "SuperSecretCommStr" not in blob
    assert "SuperSecretVpnPsk12345" not in blob


def test_clean_control_has_zero_non_info_findings():
    from app.network_infra import analyze_network_infra

    res = analyze_network_infra(_clean_structured(), source="clean.json")
    non_info = [f for f in res.findings if f.severity.name != "INFO"]
    assert non_info == [], [
        (f.severity.name, f.metadata.get("check_id"), f.title)
        for f in non_info
    ]


def test_flat_network_and_east_west_and_default_deny_absence():
    from app.network_infra import analyze_network_infra

    data = {
        "inventory_complete": True,
        "hosts": [
            {"id": "web", "ip": "10.0.0.10", "role": "web",
             "ports": [{"port": 443, "state": "open"}]},
            {"id": "app", "ip": "10.0.0.11", "role": "app",
             "ports": [{"port": 8080, "state": "open"}]},
            {"id": "db", "ip": "10.0.0.12", "role": "database",
             "ports": [{"port": 5432, "state": "open"}]},
            {"id": "mgmt", "ip": "10.0.0.13", "role": "management",
             "ports": [{"port": 22, "state": "open"}]},
        ],
        "firewall_rules": [
            {"id": "r1", "action": "allow", "src": "10.0.0.10/32",
             "dst": "10.0.0.11/32", "proto": "tcp", "port": 8080},
            {"id": "r2", "action": "allow", "src": "10.0.0.11/32",
             "dst": "10.0.0.12/32", "proto": "tcp", "port": 5432},
            {"id": "r3", "action": "allow", "src": "10.0.0.0/24",
             "dst": "10.0.0.13/32", "proto": "tcp", "port": 22},
        ],
    }
    res = analyze_network_infra(data, source="flat.json")
    found = _check_ids(res.findings)
    assert "network_infra.segmentation_flat_network" in found
    assert "network_infra.segmentation_missing_east_west_filter" in found
    assert "network_infra.fw_missing_default_deny" in found
    absent = [f for f in res.findings
              if f.metadata.get("check_id") == "network_infra.fw_missing_default_deny"][0]
    assert absent.confidence == "POSSIBLE"


# --------------------------------------------------------- reachability sim

def test_reachability_explicit_deny_wins_by_priority():
    from app.network_infra import simulate_reachability

    data = {
        "zones": [
            {"id": "internet", "cidr": "0.0.0.0/0", "trust_level": "internet"},
            {"id": "data", "cidr": "10.0.4.0/24", "trust_level": "data"},
        ],
        "firewall_rules": [
            {"id": "allow-broad", "priority": 100, "action": "allow",
             "src": "0.0.0.0/0", "dst": "10.0.4.0/24",
             "proto": "tcp", "port": 5432},
            {"id": "deny-first", "priority": 10, "action": "deny",
             "src": "0.0.0.0/0", "dst": "10.0.4.0/24",
             "proto": "tcp", "port": 5432},
        ],
        "firewall_policy": {"default_action": "deny"},
    }
    decision = simulate_reachability(
        data, src="203.0.113.5", dst="10.0.4.10", proto="tcp", port=5432)
    assert decision["allowed"] is False
    assert decision["matched_rule"] == "deny-first"


def test_reachability_multi_hop_and_choke_point():
    from app.network_infra import analyze_network_infra, simulate_reachability

    data = {
        "zones": [
            {"id": "internet", "cidr": "0.0.0.0/0", "trust_level": "internet"},
            {"id": "guest", "cidr": "10.99.0.0/24", "trust_level": "guest"},
            {"id": "pivot", "cidr": "10.0.2.0/24", "trust_level": "app"},
            {"id": "data", "cidr": "10.0.4.0/24", "trust_level": "data"},
        ],
        "firewall_rules": [
            {"id": "a1", "action": "allow", "src": "internet", "dst": "pivot",
             "proto": "tcp", "port": 8080},
            {"id": "a2", "action": "allow", "src": "guest", "dst": "pivot",
             "proto": "tcp", "port": 8080},
            {"id": "a3", "action": "allow", "src": "pivot", "dst": "data",
             "proto": "tcp", "port": 5432},
        ],
        "firewall_policy": {"default_action": "deny"},
    }
    res = analyze_network_infra(data, source="pivot.json")
    found = _check_ids(res.findings)
    assert "network_infra.reachability_multi_hop_pivot" in found
    assert "network_infra.reachability_choke_point" in found
    chokes = res.reachability["choke_points"]
    assert chokes and chokes[0]["node"] == "zone:pivot"

    dec = simulate_reachability(
        data, src="internet", dst="data", proto="tcp", port=5432)
    assert dec["allowed"] is False  # no direct rule
    assert dec["multi_hop_paths"], "expected simulated pivot path"


# ------------------------------------------------------------ traps (zero FP)

@pytest.mark.parametrize("name,data", [
    ("explicit-deny-overrides-allow-star", {
        "zones": [
            {"id": "internet", "cidr": "0.0.0.0/0", "trust_level": "internet"},
            {"id": "data", "cidr": "10.0.4.0/24", "trust_level": "data"},
        ],
        "firewall_policy": {"enabled": True, "default_action": "deny"},
        "firewall_rules": [
            {"id": "d1", "priority": 1, "action": "deny",
             "src": "0.0.0.0/0", "dst": "10.0.4.0/24",
             "proto": "any", "port": "any", "log": True},
            {"id": "a1", "priority": 50, "action": "allow",
             "src": "10.0.2.10/32", "dst": "10.0.4.10/32",
             "proto": "tcp", "port": 5432, "log": True},
        ],
    }),
    ("bastion-scoped-ssh-only", {
        "firewall_policy": {"enabled": True, "default_action": "deny"},
        "firewall_rules": [
            {"id": "ssh-bastion", "action": "allow",
             "src": "10.100.0.10/32", "dst": "10.0.5.0/24",
             "proto": "tcp", "port": 22, "log": True},
            {"id": "deny-all", "action": "deny",
             "src": "0.0.0.0/0", "dst": "0.0.0.0/0",
             "proto": "any", "port": "any", "log": True},
        ],
    }),
    ("closed-and-filtered-ports-ignored", {
        "hosts": [
            {"id": "h1", "ip": "203.0.113.5", "internet_facing": True,
             "ports": [
                 {"port": 22, "state": "closed", "service": "ssh"},
                 {"port": 3389, "state": "filtered", "service": "rdp"},
                 {"port": 5432, "state": "closed", "service": "postgresql"},
             ]},
        ],
    }),
    ("loopback-binding-ignored", {
        "hosts": [
            {"id": "h1", "ip": "127.0.0.1", "zone": "app",
             "ports": [
                 {"port": 6379, "state": "open", "bind": "127.0.0.1",
                  "service": "redis"},
             ]},
        ],
    }),
    ("commented-acl-lines-ignored", (
        "# access-list OUT extended permit ip any any\n"
        "! permit tcp any any eq 3389\n"
        "; ACCEPT tcp -- 0.0.0.0/0 0.0.0.0/0 dpt:22\n"
        "deny ip any any log\n"
    )),
])
def test_signature_traps_zero_fp(name, data):
    from app.network_infra import analyze_network_infra

    res = analyze_network_infra(data, source=f"trap-{name}")
    non_info = [f for f in res.findings if f.severity.name != "INFO"]
    assert non_info == [], f"{name}: {[(f.metadata.get('check_id'), f.title) for f in non_info]}"


# ----------------------------------------------------------- format parsers

def test_nmap_xml_parser_and_xxe_refusal():
    from app.network_infra import analyze_network_infra

    xml = """<?xml version="1.0"?>
    <nmaprun scanner="nmap">
      <host>
        <address addr="203.0.113.20" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh" product="OpenSSH" version="7.1p1"/>
          </port>
          <port protocol="tcp" portid="23">
            <state state="open"/>
            <service name="telnet"/>
          </port>
          <port protocol="tcp" portid="443">
            <state state="closed"/>
            <service name="https"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    res = analyze_network_infra(xml, source="scan.xml")
    found = _check_ids(res.findings)
    assert "network_infra.exposed_admin_service" in found
    assert "network_infra.cleartext_legacy_protocol" in found
    assert "network_infra.deprecated_service_banner" in found

    xxe = ('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
           '<nmaprun>&xxe;</nmaprun>')
    res_xxe = analyze_network_infra(xxe, source="xxe.xml")
    assert res_xxe.errors, "expected XXE refusal error"


def test_masscan_json_and_iptables_and_cisco_acl():
    from app.network_infra import analyze_network_infra

    masscan = json.dumps([
        {"ip": "203.0.113.42", "ports": [
            {"port": 5432, "proto": "tcp", "status": "open",
             "service": {"name": "postgresql"}}]}
    ])
    res_m = analyze_network_infra(masscan, source="masscan.json")
    assert "network_infra.exposed_database_service" in _check_ids(res_m.findings)

    iptables = (
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        "-A INPUT -s 0.0.0.0/0 -d 10.0.5.0/24 -p tcp --dport 22 -j ACCEPT\n"
        "COMMIT\n"
    )
    res_i = analyze_network_infra(iptables, source="rules.v4")
    found_i = _check_ids(res_i.findings)
    assert "network_infra.fw_disabled_or_permissive_policy" in found_i
    assert "network_infra.fw_internet_admin_port_allow" in found_i

    cisco = (
        "access-list OUTSIDE extended permit ip any any\n"
        "access-list OUTSIDE extended permit tcp any host 10.0.4.10 eq 3306\n"
    )
    res_c = analyze_network_infra(cisco, source="asa.acl")
    found_c = _check_ids(res_c.findings)
    assert "network_infra.fw_any_any_allow" in found_c
    assert "network_infra.fw_internet_data_port_allow" in found_c


def test_determinism_and_malformed_input():
    from app.network_infra import analyze_network_infra

    data = _planted_structured()
    r1 = analyze_network_infra(data, source="det.json")
    r2 = analyze_network_infra(data, source="det.json")
    assert [f.title for f in r1.findings] == [f.title for f in r2.findings]
    assert r1.reachability["paths"] == r2.reachability["paths"]

    bad = analyze_network_infra("{not valid json", source="bad.json")
    assert isinstance(bad.errors, list)


# -------------------------------------------- registry / CLI / catalog / GT

def test_network_infra_parity_registry_cli_catalog_mcp_universal(tmp_path):
    from app.check_catalog import list_checks
    from app.cli import build_parser, run_cli
    from app.mcp.server import _handle_list_specialist_lanes
    from app.models import RipperSettings
    from app.network_infra import CHECK_IDS
    from app.specialist_registry import SPECIALIST_MODULES, get_specialist
    from app.universal import run_universal_lanes

    mod = get_specialist("network_infra")
    assert mod is not None
    assert len(SPECIALIST_MODULES) == 29  # Wave6 lanes + Wave7 counterfactual

    parser_flags = {
        opt for action in build_parser()._actions
        for opt in action.option_strings if opt.startswith("--")
    }
    for flag in mod.cli_flags:
        assert flag in parser_flags

    ids = {c.id for c in list_checks()}
    assert set(CHECK_IDS) <= ids
    # Wave24 D4: catalog = 32 base checks + 47 discovery/diff checks
    assert len(list_checks("network_infra")) == len(CHECK_IDS) + 47

    mcp_text = _handle_list_specialist_lanes({})
    assert "network_infra" in mcp_text
    assert "27" in mcp_text

    src = tmp_path / "net.json"
    src.write_text(json.dumps(_planted_structured()), encoding="utf-8")
    out = tmp_path / "report.json"
    rc = run_cli(["--network-infra", str(src), "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["network_infra"]
    cov = {r["id"]: r for r in report["specialist_coverage"]["modules"]}
    assert cov["network_infra"]["status"] == "ran"
    assert cov["network_infra"]["checks_fired"] >= 20
    assert report["specialist_coverage"]["summary"]["total"] == 29

    uni = tmp_path / "uni.json"
    uni.write_text(json.dumps({"network_infra": _planted_structured()}),
                   encoding="utf-8")
    settings = RipperSettings(url="", authorized=True,
                              universal_input_file=str(uni))
    uout = run_universal_lanes(settings)
    assert "network_infra" in {r.scanner_name for r in uout.get("scan_results", [])}


def test_cross_lane_chain_network_infra_to_internal():
    from app.correlator import correlate
    from app.models import Finding, Severity

    def f(cat, check, title):
        return Finding(severity=Severity.HIGH, category=cat, title=title,
                       description="", evidence=title,
                       confidence="LIKELY", tier="simulated",
                       metadata={"check_id": check, "tier": "simulated"})

    findings = [
        f("network_infra", "network_infra.segmentation_untrusted_to_data",
          "Untrusted to data path"),
        f("database", "database.public_bind",
          "Database bound to 0.0.0.0"),
    ]
    chains = correlate(findings)
    assert any("network" in c.name.lower() for c in chains), [c.name for c in chains]
