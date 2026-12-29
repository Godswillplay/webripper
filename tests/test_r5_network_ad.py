"""Round 5 lane 1: network / AD depth over provided data only."""
import json

from app.network_ad import (
    analyze_ad_graph,
    analyze_dns,
    analyze_kerberos,
    analyze_ldap,
    analyze_network_ad_data,
    analyze_smb,
)
from app.models import Severity
from app.universal import UniversalContext, run_universal_lanes


def titles(findings):
    return [f.title for f in findings]


def joined(findings):
    return " | ".join(titles(findings)).lower()


# --- SMB -------------------------------------------------------------------

def test_smb_v1_signing_guest_and_share_permissions():
    findings = analyze_smb("dc01.corp.local", {
        "dialects": ["SMBv1", "SMB 3.1.1"],
        "signing_required": False,
        "null_session": True,
        "guest_enabled": True,
        "shares": [
            {"name": "Finance", "permissions": [
                {"principal": "Everyone", "access": "FullControl"},
                {"principal": "CORP\\Domain Admins", "access": "FullControl"}]},
            {"name": "SYSVOL", "permissions": [
                {"principal": "Authenticated Users", "access": "Write"}]},
            {"name": "Public", "anonymous_access": "read"},
            {"name": "IT", "permissions": [
                {"principal": "CORP\\IT-Admins", "access": "FullControl"}]},
        ],
    })
    text = joined(findings)
    assert "smbv1" in text
    assert "signing not required" in text
    assert "null session" in text
    assert "guest" in text
    assert "finance" in text and "everyone" in text
    assert "sysvol" in text
    assert "public" in text
    assert all(f.tier == "observed" for f in findings)
    assert any(f.severity == Severity.HIGH for f in findings)


def test_smb_hardened_is_silent():
    assert analyze_smb("fs01", {
        "dialect": "SMB 3.1.1", "signing_required": True,
        "encryption_required": True, "null_session": False,
        "guest_enabled": False,
        "shares": [{"name": "IT", "permissions": [
            {"principal": "CORP\\IT-Admins", "access": "FullControl"},
            {"principal": "CORP\\Domain Users", "access": "Read"}]}],
    }) == []


def test_smb_old_max_dialect_and_signing_disabled_string():
    findings = analyze_smb("old01", {
        "max_dialect": "2.1", "signing": "disabled"})
    text = joined(findings)
    assert "signing not required" in text
    assert "dialect" in text


# --- LDAP ------------------------------------------------------------------

def test_ldap_anon_signing_cleartext_and_cert():
    findings = analyze_ldap("dc01", {
        "anonymous_bind": True,
        "signing_required": False,
        "channel_binding": "never",
        "simple_bind_cleartext": True,
        "ldaps_certificate": {
            "expired": True, "self_signed": True,
            "hostname_mismatch": True, "key_bits": 1024,
            "signature_algorithm": "sha1WithRSAEncryption"},
    })
    text = joined(findings)
    assert "anonymous bind" in text
    assert "signing" in text
    assert "channel binding" in text
    assert "cleartext" in text
    assert "certificate" in text
    assert any(f.severity == Severity.HIGH for f in findings)


def test_ldap_hardened_is_silent():
    assert analyze_ldap("dc01", {
        "anonymous_bind": False, "signing_required": True,
        "channel_binding": "always", "simple_bind_cleartext": False,
        "ldaps_certificate": {"expired": False, "self_signed": False,
                              "hostname_mismatch": False, "key_bits": 4096,
                              "signature_algorithm": "sha256WithRSAEncryption",
                              "days_until_expiry": 300},
    }) == []


# --- Kerberos / directory accounts -----------------------------------------

def test_kerberos_preauth_rc4_des_delegation_spn_krbtgt_policy():
    findings = analyze_kerberos({
        "preauth_disabled_accounts": ["legacy.svc"],
        "encryption_types": ["RC4-HMAC", "DES-CBC-MD5", "AES256"],
        "krbtgt_password_age_days": 900,
        "password_policy": {"min_length": 6, "complexity_enabled": False,
                            "lockout_threshold": 0,
                            "max_password_age_days": 0,
                            "reversible_encryption": True},
        "accounts": [
            {"name": "svc-sql", "spns": ["MSSQLSvc/db01:1433"],
             "password_age_days": 800, "password_never_expires": True,
             "admin_count": 1},
            {"name": "web01$", "type": "computer",
             "unconstrained_delegation": True},
            {"name": "dc01$", "type": "computer", "is_domain_controller": True,
             "unconstrained_delegation": True},
            {"name": "svc-web", "constrained_delegation": ["http/app01"],
             "protocol_transition": True},
            {"name": "app01$", "type": "computer",
             "allowed_to_act_on_behalf": ["CORP\\helpdesk"]},
            {"name": "nopass", "password_not_required": True},
        ],
    })
    text = joined(findings)
    for needle in ("pre-auth", "rc4", "des", "krbtgt", "password policy",
                   "spn", "unconstrained delegation",
                   "constrained delegation", "resource-based",
                   "password not required"):
        assert needle in text, needle
    # DC unconstrained delegation is expected, not flagged for dc01$
    assert not any("dc01" in f.title.lower() and
                   "unconstrained" in f.title.lower() for f in findings)
    # observation only: no claim a ticket was obtained/cracked
    blob = json.dumps([f.to_dict() for f in findings]).lower()
    assert "cracked" not in blob and "ticket obtained" not in blob


def test_kerberos_uac_flags_and_hardened_silent():
    # DONT_REQ_PREAUTH = 0x400000
    findings = analyze_kerberos({"accounts": [
        {"name": "old", "user_account_control": 0x400000 | 0x200}]})
    assert "pre-auth" in joined(findings)
    assert analyze_kerberos({
        "encryption_types": ["AES128", "AES256"],
        "krbtgt_password_age_days": 30,
        "password_policy": {"min_length": 14, "complexity_enabled": True,
                            "lockout_threshold": 5,
                            "max_password_age_days": 90,
                            "password_history": 24,
                            "reversible_encryption": False},
        "accounts": [{"name": "svc", "spns": ["HTTP/app01"],
                      "password_age_days": 20}],
    }) == [] or all(f.severity in (Severity.INFO, Severity.LOW)
                    for f in analyze_kerberos({
                        "encryption_types": ["AES256"],
                        "accounts": [{"name": "svc", "spns": ["HTTP/app01"],
                                      "password_age_days": 20}]}))


# --- AD graph ---------------------------------------------------------------

GRAPH = {
    "nodes": [
        {"id": "alice", "type": "user", "tier": 2},
        {"id": "bob", "type": "user", "tier": 2},
        {"id": "carol", "type": "user", "tier": 2},
        {"id": "helpdesk", "type": "group", "tier": 1},
        {"id": "svc-backup", "type": "user", "tier": 1},
        {"id": "ws01", "type": "computer", "tier": 2},
        {"id": "dc01", "type": "computer", "tier": 0},
        {"id": "Domain Admins", "type": "group", "tier": 0,
         "high_value": True},
        {"id": "isolated", "type": "user", "tier": 2},
    ],
    "edges": [
        {"source": "alice", "target": "helpdesk", "type": "MemberOf"},
        {"source": "bob", "target": "helpdesk", "type": "MemberOf"},
        {"source": "carol", "target": "ws01", "type": "AdminTo"},
        {"source": "helpdesk", "target": "svc-backup", "type": "GenericAll"},
        {"source": "svc-backup", "target": "Domain Admins",
         "type": "MemberOf"},
        {"source": "ws01", "target": "svc-backup", "type": "HasSession"},
        {"source": "helpdesk", "target": "dc01", "type": "AdminTo"},
    ],
}


def test_ad_graph_shortest_paths_choke_and_tiering():
    result = analyze_ad_graph(GRAPH)
    paths = {p["source"]: p for p in result["paths"]}
    # Nearest high-value target for alice is the tier-0 DC (2 steps);
    # carol reaches Domain Admins through the GenericAll chain.
    assert paths["alice"]["length"] == 2
    assert paths["alice"]["target"] == "dc01"
    assert "alice -[MemberOf]-> helpdesk" in paths["alice"]["path"]
    assert paths["carol"]["target"] == "Domain Admins"
    assert paths["svc-backup"]["length"] == 1
    assert paths["alice"]["steps"][0]["explanation"]
    assert "isolated" not in paths
    # deterministic: same input -> identical ordering
    assert analyze_ad_graph(GRAPH)["paths"] == result["paths"]
    choke = {c["node"]: c for c in result["choke_points"]}
    assert "svc-backup" in choke or "helpdesk" in choke
    top = result["choke_points"][0]
    assert top["paths_through"] >= 2
    assert top["sources_disconnected_if_removed"] >= 1
    violations = result["tiering_violations"]
    assert any(v["source"] == "helpdesk" and v["target"] == "dc01"
               for v in violations)
    findings = result["findings"]
    assert any(f.tier == "simulated" and "path" in f.title.lower()
               for f in findings)
    assert any("choke" in f.title.lower() for f in findings)
    assert any("tiering" in f.title.lower() for f in findings)


def test_ad_graph_no_path_is_silent_and_unknown_nodes_ignored():
    result = analyze_ad_graph({
        "nodes": [{"id": "u1", "type": "user"},
                  {"id": "Domain Admins", "type": "group"}],
        "edges": [{"source": "u1", "target": "ghost", "type": "GenericAll"},
                  {"source": "u1", "target": "u1", "type": "MemberOf"}],
    })
    assert result["paths"] == []
    assert result["findings"] == []


def test_ad_graph_acl_edge_variants():
    result = analyze_ad_graph({
        "nodes": [{"id": "mallory", "type": "user"},
                  {"id": "gpo-admins", "type": "group"},
                  {"id": "Enterprise Admins", "type": "group"}],
        "edges": [
            {"from": "mallory", "to": "gpo-admins", "relation": "WriteDacl"},
            {"from": "gpo-admins", "to": "Enterprise Admins",
             "relation": "AddMember"},
        ]})
    by_source = {p["source"]: p for p in result["paths"]}
    assert by_source["mallory"]["length"] == 2
    assert by_source["mallory"]["target"] == "Enterprise Admins"
    assert "WriteDacl" in by_source["mallory"]["path"]


# --- DNS --------------------------------------------------------------------

def test_dns_zone_transfer_takeover_email_dnssec_wildcard_resolver():
    result = analyze_dns({
        "domain": "example.com",
        "zone_transfer": {"allowed": True, "servers": ["ns1.example.com"],
                          "records_exposed": 142},
        "wildcard": True,
        "open_resolver": {"recursive": True, "servers": ["ns1.example.com"]},
        "dnssec": {"enabled": False},
        "records": [
            {"name": "example.com", "type": "MX",
             "value": "10 mail.example.com"},
            {"name": "example.com", "type": "TXT",
             "value": "v=spf1 include:_spf.example.com +all"},
            {"name": "_dmarc.example.com", "type": "TXT",
             "value": "v=DMARC1; p=none; pct=50"},
            {"name": "old.example.com", "type": "CNAME",
             "value": "old-bucket.s3.amazonaws.com",
             "target_status": "nxdomain"},
            {"name": "www.example.com", "type": "A", "value": "192.0.2.10"},
        ],
        "dkim": [{"selector": "sel1", "key_bits": 512}],
    })
    text = joined(result["findings"])
    for needle in ("zone transfer", "wildcard", "open resolver", "dnssec",
                   "spf", "dmarc", "dkim", "takeover"):
        assert needle in text, needle
    assert result["inventory"]["counts"]["CNAME"] == 1
    assert result["inventory"]["total"] == 5
    assert all(f.tier == "observed" for f in result["findings"])


def test_dns_missing_spf_dmarc_and_hardened():
    missing = analyze_dns({"domain": "example.org", "records": [
        {"name": "example.org", "type": "MX", "value": "10 mail.example.org"},
        {"name": "example.org", "type": "A", "value": "192.0.2.1"}]})
    text = joined(missing["findings"])
    assert "spf" in text and "dmarc" in text

    hardened = analyze_dns({
        "domain": "example.net",
        "zone_transfer": {"allowed": False},
        "wildcard": False,
        "open_resolver": {"recursive": False},
        "dnssec": {"enabled": True, "ds_present": True},
        "records": [
            {"name": "example.net", "type": "MX",
             "value": "10 mail.example.net"},
            {"name": "example.net", "type": "TXT",
             "value": "v=spf1 include:_spf.example.net -all"},
            {"name": "_dmarc.example.net", "type": "TXT",
             "value": "v=DMARC1; p=reject; rua=mailto:d@example.net"},
            {"name": "example.net", "type": "CAA",
             "value": "0 issue \"letsencrypt.org\""},
            {"name": "www.example.net", "type": "CNAME",
             "value": "example.net", "target_status": "resolves"},
        ],
        "dkim": [{"selector": "s1", "key_bits": 2048}],
    })
    bad = [f for f in hardened["findings"]
           if f.severity not in (Severity.INFO,)]
    assert bad == [], titles(bad)


def test_dns_spf_lookup_limit_and_multiple_records():
    result = analyze_dns({"domain": "x.example", "records": [
        {"name": "x.example", "type": "TXT",
         "value": "v=spf1 " + " ".join(
             f"include:_spf{i}.example" for i in range(11)) + " -all"},
        {"name": "x.example", "type": "TXT", "value": "v=spf1 -all"},
        {"name": "_dmarc.x.example", "type": "TXT",
         "value": "v=DMARC1; p=reject"},
    ]})
    text = joined(result["findings"])
    assert "lookup" in text or "10" in text
    assert "multiple" in text


# --- Combined + wiring + redaction -----------------------------------------

def test_combined_analysis_redacts_secrets():
    secret = "Sup3rSecretPassword!42"
    ntlm = "aad3b435b51404eeaad3b435b51404ee"
    ctx = UniversalContext(mode="audit")
    result = analyze_network_ad_data(ctx, {
        "hosts": [{"host": "dc01", "role": "domain_controller",
                   "smb": {"signing_required": False, "password": secret},
                   "ldap": {"anonymous_bind": True}}],
        "kerberos": {"accounts": [
            {"name": "svc", "spns": ["HTTP/app"], "password": secret,
             "ntlm_hash": ntlm, "password_age_days": 900}]},
        "ad_graph": GRAPH,
        "dns": {"domain": "example.com",
                "zone_transfer": {"allowed": True}},
    })
    assert result.scanner_name == "network_ad"
    blob = json.dumps(result.to_dict())
    assert secret not in blob and ntlm not in blob
    assert result.metadata["ad_graph"]["paths"]
    assert result.metadata["dns"]["inventory"] is not None
    tiers = {f.tier for f in result.findings}
    assert "observed" in tiers and "simulated" in tiers


def test_universal_input_wiring(tmp_path):
    payload = {"network_ad": {
        "hosts": [{"host": "dc01", "smb": {"dialect": "SMBv1"}}],
        "ad_graph": GRAPH,
        "dns": {"domain": "example.com",
                "zone_transfer": {"allowed": True}}}}
    path = tmp_path / "input.json"
    path.write_text(json.dumps(payload))

    class Settings:
        mode = "audit"
        redteam = False
        authorized = False
        universal_input_file = str(path)
        snapshot_dir = ""
        scope_hosts = ""
        audit_log_path = ""
        kill_switch_file = ""
        kill_switch = False
        approval_decider = "operator"
        beacon_count = 5
        beacon_interval = 0.05
        beacon_jitter = 0.0
        evasion_payload = ""
        evasion_target_url = ""
        live_redteam = False
        live_cleanup = False

    out = run_universal_lanes(Settings())
    names = {r.scanner_name for r in out["scan_results"]}
    assert "network_ad" in names
    lane = [r for r in out["scan_results"]
            if r.scanner_name == "network_ad"][0]
    assert lane.findings


def test_kerberos_preauth_required_true_is_not_flagged():
    assert analyze_kerberos({"accounts": [
        {"name": "ok", "kerberos_preauth_required": True}]}) == []
    flagged = analyze_kerberos({"accounts": [
        {"name": "bad", "kerberos_preauth_required": False}]})
    assert "pre-auth" in joined(flagged)
