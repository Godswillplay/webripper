"""Unified registry of WebRipper's specialist (provided-data) modules.

Historically each specialist lane (cloud, mobile, supply chain, ...) was
wired into the CLI, worker, scan plan and report by hand, and the wiring
drifted: cloud/network_ad were reachable only through ``--universal-input``,
crypto_tls had no CLI input at all, several lanes had no report field or
scan-plan family, and giving two specialist inputs without a target silently
ran only the first.

This module is the single source of truth describing every lane.  It is
deliberately dependency-free (no imports from the rest of ``app``) so
``models``, ``cli``, ``worker``, ``scan_plan`` and ``report`` can all consume
it without import cycles.  Entry points are named, not imported, here; the
owning module implements them.

Coverage accounting: :func:`build_specialist_coverage` classifies every lane
for a finished (or partial) report as

* ``ran``      -- a scan result (or populated report section) exists;
* ``skipped``  -- input was provided or the lane was explicitly requested
  (``--scanners``) but no result was produced;
* ``no-input`` -- nothing was provided for the lane in this run.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class SpecialistModule:
    """Static description of one specialist lane."""

    id: str
    title: str
    module: str                      # dotted module implementing the lane
    entry_point: str                 # public callable / scanner class name
    input_kind: str                  # what the operator provides
    cli_flags: Tuple[str, ...]       # primary input flag(s), aliases incl.
    settings_fields: Tuple[str, ...]  # RipperSettings fields carrying input
    report_field: str                # ReconReport attribute / JSON key
    scanner_names: Tuple[str, ...]   # ScanResult.scanner_name values
    aliases: Tuple[str, ...] = ()    # --scanners aliases resolving to id
    universal_keys: Tuple[str, ...] = ()  # --universal-input JSON keys
    scan_plan_family: str = "passive"
    embedded_in: Tuple[str, ...] = ()  # scanners that also exercise this lane

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "module": self.module,
            "entry_point": self.entry_point,
            "input_kind": self.input_kind,
            "cli_flags": list(self.cli_flags),
            "settings_fields": list(self.settings_fields),
            "report_field": self.report_field,
            "scanner_names": list(self.scanner_names),
            "aliases": list(self.aliases),
            "universal_keys": list(self.universal_keys),
            "scan_plan_family": self.scan_plan_family,
            "embedded_in": list(self.embedded_in),
        }


SPECIALIST_MODULES: Tuple[SpecialistModule, ...] = (
    SpecialistModule(
        id="cloud", title="Cloud posture (AWS/Azure/GCP)",
        module="app.cloud", entry_point="CloudScanner",
        input_kind="posture JSON/YAML file, snapshot/IaC directory or Terraform plan JSON, "
                   "or live cloud endpoint URL (authorized, dry-run default); "
                   "Wave 29 D4: offline corpus discovery over cloud "
                   "account/tenant snapshots + activity/audit aggregates + "
                   "snapshot differential (app.cloud_diff, corpus-seeded, "
                   "aggregates never VERIFIED, no live cloud calls or "
                   "credentials)",
        cli_flags=("--cloud", "--cloud-posture", "--cloud-ciem",
                   "--live-cloud-target"),
        settings_fields=("cloud_paths", "cloud_ciem_paths",
                         "live_cloud_targets"),
        report_field="cloud",
        scanner_names=("cloud_posture", "cloud", "cloud_ciem"),
        aliases=("cloud-posture", "aws", "azure", "gcp", "ciem",
                 "cloud-ciem"),
        universal_keys=("cloud", "cloud_ciem"),
    ),
    SpecialistModule(
        id="mobile", title="Mobile app static analysis",
        module="app.mobile", entry_point="MobileScanner",
        input_kind="Android/iOS package, directory, or config file, "
                   "or live app domain URL (authorized, dry-run default); "
                   "Wave 3 depth: DEX/bundle/SDK inventory, signing, "
                   "privacy manifest (app.mobile_deep); Wave 13 D4: "
                   "offline corpus discovery + version differential "
                   "(app.mobile_diff, corpus-seeded, no store crawl)",
        cli_flags=("--mobile-artifact", "--mobile", "--live-mobile-target"),
        settings_fields=("mobile_artifact", "live_mobile_targets"),
        report_field="mobile", scanner_names=("mobile",),
        aliases=("apk", "ipa"),
    ),
    SpecialistModule(
        id="supply_chain", title="Supply chain / SBOM",
        module="app.supply_chain", entry_point="analyse_supply_chain",
        input_kind="manifest/lockfile directory (or mirrored crawl files); "
                   "Wave 3 depth: vulnerability reachability triage, "
                   "provenance/attestation, SBOM/VEX ingest, registry-live "
                   "rails (offline/dry-run default); "
                   "Wave 30 D4: offline corpus discovery over package/"
                   "registry/build-artifact/SBOM snapshots + download/"
                   "install/publish aggregates + snapshot differential "
                   "(app.supply_diff, corpus-seeded, aggregates never "
                   "VERIFIED, no registry calls or credentials)",
        cli_flags=("--supply-chain", "--supply-chain-dir",
                   "--supply-source-dir", "--supply-metadata"),
        settings_fields=("scan_supply_chain", "supply_chain_dir",
                         "supply_chain_source_dir",
                         "supply_chain_metadata"),
        report_field="supply_chain", scanner_names=("supply_chain",),
        aliases=("supply-chain", "sbom", "deps"),
    ),
    SpecialistModule(
        id="network_ad", title="Network / Active Directory posture",
        module="app.network_ad", entry_point="NetworkAdScanner",
        input_kind="SMB/LDAP/Kerberos/AD-graph/DNS JSON or YAML export; "
                   "Wave 32 D4: offline corpus discovery over "
                   "directory/domain/DC snapshots + auth/directory-"
                   "event aggregates + snapshot differential "
                   "(app.network_ad_diff, corpus-seeded, aggregates "
                   "never VERIFIED, no directory calls, binds or "
                   "credentials)",
        cli_flags=("--network-ad", "--ad"),
        settings_fields=("network_ad_paths",),
        report_field="network_ad", scanner_names=("network_ad",),
        aliases=("network-ad", "ad", "kerberos", "ldap", "smb"),
        universal_keys=("network_ad", "ad_graph", "directory_graph", "dns"),
    ),
    SpecialistModule(
        id="container_k8s", title="Container & Kubernetes audit",
        module="app.container_k8s", entry_point="ContainerK8sScanner",
        input_kind="Dockerfile/image-config/compose/K8s manifest file or "
                   "directory, or live Docker/kubelet/registry/K8s API URL "
                   "(authorized, dry-run default); "
                   "Wave 31 D4: offline corpus discovery over cluster/"
                   "workload/image/registry snapshots + admission/deploy/"
                   "pull aggregates + snapshot differential "
                   "(app.container_diff, corpus-seeded, aggregates never "
                   "VERIFIED, no cluster/registry calls or credentials)",
        cli_flags=("--container-k8s-dir", "--container-dir",
                   "--container-image", "--live-container-target"),
        settings_fields=("container_k8s_dir", "container_image_paths",
                         "live_container_targets"),
        report_field="container_k8s",
        scanner_names=("container_k8s", "container_image"),
        aliases=("container-k8s", "k8s", "kubernetes", "container",
                 "container-image", "image-sbom", "rbac-graph"),
    ),
    SpecialistModule(
        id="crypto_tls", title="Cryptography & TLS posture",
        module="app.crypto_tls", entry_point="CryptoTlsScanner",
        input_kind="certificate (PEM/DER), TLS posture JSON, config or source file/directory, "
                   "or live TLS endpoint URL (authorized, dry-run default); "
                   "Wave 25 D4: offline corpus discovery over TLS endpoint/cert "
                   "snapshots + handshake-event aggregates + snapshot "
                   "differential (app.crypto_diff, corpus-seeded, aggregates "
                   "never VERIFIED, no probing beyond existing authorized live)",
        cli_flags=("--crypto-tls", "--crypto", "--live-crypto-tls-target"),
        settings_fields=("crypto_tls_paths", "live_crypto_tls_targets"),
        report_field="crypto_tls", scanner_names=("crypto_tls",),
        aliases=("crypto-tls", "crypto", "tls-posture"),
        universal_keys=("crypto_tls", "crypto"),
        embedded_in=("tls", "whitebox"),
    ),
    SpecialistModule(
        id="forensics", title="Forensics / incident response",
        module="app.forensics", entry_point="ForensicsScanner",
        input_kind="log/event/artifact-listing file or directory; "
                   "Wave 5 depth: Windows EVTX/XML, binary artifacts "
                   "(PE/ELF/LNK/Prefetch), Sigma YAML rules, cross-source "
                   "correlation (offline, observed tier); "
                   "Wave 27 D4: offline corpus discovery over evidence-"
                   "source snapshots + event aggregates + snapshot "
                   "differential (app.forensics_diff, corpus-seeded, "
                   "aggregates never VERIFIED, no live collection)",
        cli_flags=("--forensics",),
        settings_fields=("forensics_paths",),
        report_field="forensics", scanner_names=("forensics",),
        aliases=("ir", "dfir"),
        universal_keys=("forensics",),
    ),
    SpecialistModule(
        id="iot_ot", title="IoT / embedded / OT",
        module="app.iot_ot", entry_point="IoTOtScanner",
        input_kind="firmware/update image (zip/tar/cpio/squashfs/uImage), rootfs/config/MQTT/UPnP artifact or OT protocol pack (S7/DNP3/BACnet/Modbus/EtherNet-IP/IEC104) file or directory; Wave 6 depth: bounded in-memory firmware unpacking + update-signature posture (offline, observed tier); Wave 23 D4: offline corpus discovery over device snapshots + device-event aggregates + snapshot differential (app.iot_diff, corpus-seeded, never probes devices)",
        cli_flags=("--iot-ot",),
        settings_fields=("iot_ot_paths",),
        report_field="iot_ot", scanner_names=("iot_ot",),
        aliases=("iot", "ot", "embedded", "firmware"),
        universal_keys=("iot_ot",),
    ),
    SpecialistModule(
        id="wireless", title="Wireless / RF",
        module="app.wireless", entry_point="WirelessScanner",
        input_kind="Wi-Fi survey/config, pcap/pcapng capture, Bluetooth/BLE or Zigbee/Z-Wave/Thread/Matter/LoRaWAN/NFC-RFID file or directory; Wave 6 depth: bounded pcap correlation (handshake/PMKID, deauth flood, rogue-AP timeline; no TX, offline, observed tier); "
                   "Wave 26 D4: offline corpus discovery over wireless system/AP snapshots + client-event aggregates + snapshot "
                   "differential (app.wireless_diff, corpus-seeded, aggregates "
                   "never VERIFIED, passive only, no live capture/probing)",
        cli_flags=("--wireless",),
        settings_fields=("wireless_paths",),
        report_field="wireless", scanner_names=("wireless",),
        aliases=("wifi", "wi-fi", "bluetooth", "ble", "rf"),
        universal_keys=("wireless",),
    ),
    SpecialistModule(
        id="osint_defense", title="OSINT / social-engineering defense",
        module="app.osint_defense", entry_point="OsintDefenseScanner",
        input_kind="artifact file or directory (defensive only; "
                   "sitemap/robots/corpus files feed offline "
                   "seed-corpus discovery + snapshot differential), "
                   "or live domain/CT target (authorized, dry-run default)",
        cli_flags=("--osint-defense", "--live-osint-target",
                   "--live-ct-endpoint"),
        settings_fields=("osint_defense_paths", "live_osint_targets",
                         "live_ct_endpoint"),
        report_field="osint_defense", scanner_names=("osint_defense",),
        aliases=("osint-defense", "phishing-defense", "impersonation"),
    ),
    SpecialistModule(
        id="physical", title="Physical / hardware security",
        module="app.physical", entry_point="PhysicalScanner",
        input_kind="badge/USB/BIOS/disk-encryption/endpoint export file or directory; "
                   "Wave 6 facility depth: CCTV/NVR, alarm panels, visitor "
                   "management, tailgating/door controls, elevator/HVAC/BMS, "
                   "key management; Wave 17 D4: offline corpus discovery "
                   "over facility snapshots + badge-event aggregates + "
                   "snapshot differential (app.physical_diff, "
                   "corpus-seeded, no site/controller crawl)",
        cli_flags=("--physical",),
        settings_fields=("physical_paths",),
        report_field="physical", scanner_names=("physical",),
        aliases=("hardware", "badge", "access-control", "bios", "usb"),
        universal_keys=("physical",),
    ),
    SpecialistModule(
        id="privacy", title="Privacy / compliance surface",
        module="app.privacy", entry_point="PrivacyScanner",
        input_kind="dataset/page/cookie/retention/policy/HAR/SDK-manifest/DSAR-export file or directory; "
                   "Wave 33 D4: offline corpus discovery over "
                   "processing-system snapshots + data-activity "
                   "aggregates + snapshot differential "
                   "(app.privacy_diff, corpus-seeded, aggregates "
                   "never VERIFIED, PII masked only, no "
                   "consent-flow crawl or third-party contact)",
        cli_flags=("--privacy",),
        settings_fields=("privacy_paths",),
        report_field="privacy", scanner_names=("privacy",),
        aliases=("gdpr", "ccpa", "consent", "pii"),
        universal_keys=("privacy",),
    ),
    SpecialistModule(
        id="web3", title="Blockchain / Web3",
        module="app.web3", entry_point="Web3Scanner",
        input_kind="smart-contract source, wallet/key or node RPC config file or directory; "
                   "Wave 3 depth: Solidity AST checks + local fork-simulation tier; "
                   "Wave 34 D4: offline corpus discovery over "
                   "contract/deployment snapshots + contract-"
                   "activity aggregates + snapshot differential "
                   "(app.web3_diff, corpus-seeded, aggregates "
                   "never VERIFIED, key material redacted/hashed "
                   "only, no chain contact)",
        cli_flags=("--web3", "--blockchain"),
        settings_fields=("web3_paths",),
        report_field="web3", scanner_names=("web3",),
        aliases=("blockchain", "smart-contract", "smart_contract", "solidity"),
        universal_keys=("web3", "blockchain"),
    ),
    SpecialistModule(
        id="database", title="Database security",
        module="app.database", entry_point="DatabaseScanner",
        input_kind="DB config/scan/query-log/backup file or directory (never connects); "
                   "Wave 3 depth: privilege-graph paths, choke points, "
                   "RLS/masking/audit/TDE gaps (app.database_graph); "
                   "Wave 35 D4: offline corpus discovery over "
                   "database snapshots + activity aggregates + "
                   "snapshot differential (app.database_diff, "
                   "corpus-seeded, aggregates never VERIFIED, "
                   "credential fingerprints hashed only, never "
                   "connects to a database)",
        cli_flags=("--database",),
        settings_fields=("database_paths",),
        report_field="database", scanner_names=("database",),
        aliases=("db", "sql", "nosql"),
        universal_keys=("database",),
    ),
    SpecialistModule(
        id="email_security", title="Email / messaging security",
        module="app.email_security", entry_point="EmailSecurityScanner",
        input_kind="mail/chat config, DNS records, headers/messages file or "
                   "directory, or live domain/SMTP target "
                   "(authorized, dry-run default); Wave 14 D4: offline "
                   "corpus discovery over domain snapshots + DMARC "
                   "aggregate reports + snapshot differential "
                   "(app.email_diff, corpus-seeded, no DNS crawl)",
        cli_flags=("--email-security", "--messaging-security",
                   "--live-email-target", "--live-smtp-target"),
        settings_fields=("email_security_paths", "live_email_targets",
                         "live_smtp_targets"),
        report_field="email_security", scanner_names=("email_security",),
        aliases=("email-security", "messaging-security", "messaging", "bec", "mail"),
        universal_keys=("email_security", "messaging_security"),
    ),
    SpecialistModule(
        id="identity_sso", title="Identity / SSO (IdP, SAML, OIDC, SCIM, MFA)",
        module="app.identity_sso", entry_point="IdentitySsoScanner",
        input_kind="IdP export (Entra/Okta/Google/Keycloak/Auth0), SAML "
                   "metadata XML, OIDC discovery or SCIM config, "
                   "tenant-snapshot corpus + sign-in aggregates for "
                   "offline corpus discovery/differential "
                   "(app.identity_diff, corpus-seeded, no directory "
                   "crawl), file/directory, or live IdP issuer/base "
                   "URL for OIDC/SAML metadata discovery (authorized, "
                   "dry-run default)",
        cli_flags=("--identity-sso", "--sso", "--live-identity-sso-target"),
        settings_fields=("identity_sso_paths", "live_identity_sso_targets"),
        report_field="identity_sso", scanner_names=("identity_sso",),
        aliases=("identity-sso", "sso", "saml", "oidc-idp", "scim", "idp"),
        universal_keys=("identity_sso", "sso"),
    ),
    SpecialistModule(
        id="host_endpoint", title="Host / endpoint hardening & EDR posture",
        module="app.host_endpoint", entry_point="HostEndpointScanner",
        input_kind="osquery/GPO/Intune/Jamf/EDR export, sshd/sudoers/sysctl/"
                   "auditd/service/task listing file or directory; "
                   "Wave 18 D4: offline corpus discovery over fleet "
                   "snapshots + auth-event aggregates + snapshot "
                   "differential (app.host_endpoint_diff, "
                   "corpus-seeded, no network/directory crawl)",
        cli_flags=("--host-endpoint", "--host"),
        settings_fields=("host_endpoint_paths",),
        report_field="host_endpoint", scanner_names=("host_endpoint",),
        aliases=("host-endpoint", "endpoint", "host", "edr", "cis-host"),
        universal_keys=("host_endpoint", "host"),
    ),
    SpecialistModule(
        id="cicd_pipeline", title="CI/CD pipeline & build integrity",
        module="app.cicd_pipeline", entry_point="CicdPipelineScanner",
        input_kind="GitHub Actions/GitLab CI/Jenkins/Azure DevOps pipeline "
                   "definitions, branch-protection/CODEOWNERS/OIDC-trust "
                   "exports file or directory; "
                   "Wave 20 D4: offline corpus discovery over "
                   "pipeline snapshots + run-event aggregates + "
                   "snapshot differential (app.cicd_pipeline_diff, "
                   "corpus-seeded, no forge crawl)",
        cli_flags=("--cicd-pipeline", "--cicd"),
        settings_fields=("cicd_pipeline_paths",),
        report_field="cicd_pipeline", scanner_names=("cicd_pipeline",),
        aliases=("cicd-pipeline", "cicd", "ci-cd", "pipeline",
                 "github-actions"),
        universal_keys=("cicd_pipeline", "cicd"),
    ),
    SpecialistModule(
        id="api_security", title="API security (schema, auth matrix, lifecycle)",
        module="app.api_security_lane", entry_point="ApiSecurityLaneScanner",
        input_kind="OpenAPI/AsyncAPI/WSDL/gRPC schema, auth-matrix, "
                   "API-key/webhook/rate-limit config, service-corpus "
                   "snapshots + gateway-traffic aggregates for offline "
                   "corpus discovery/differential, file or directory, "
                   "or live API base URL for schema/shadow discovery "
                   "(authorized, dry-run default; read-only GET)",
        cli_flags=("--api-security", "--api-security-paths", "--api-schema",
                   "--live-api-security-target"),
        settings_fields=("scan_api_security", "api_security_paths",
                         "live_api_security_targets"),
        report_field="api_security", scanner_names=("api_security", "cold_proof", "spa_catalog"),
        aliases=("api-security", "api-schema", "openapi"),
        universal_keys=("api_security",),
    ),
    SpecialistModule(
        id="saas_posture", title="SaaS posture (M365/Workspace/Salesforce/GitHub-org/Slack)",
        module="app.saas_posture", entry_point="SaasPostureScanner",
        input_kind="admin API / CIS SaaS benchmark export file or directory "
                   "(provided data; identity_sso owns auth, email owns mail flow); "
                   "Wave 21 D4: offline corpus discovery over "
                   "tenant snapshots + sharing/consent activity "
                   "aggregates + snapshot differential "
                   "(app.saas_posture_diff, corpus-seeded, no "
                   "live tenant collection)",
        cli_flags=("--saas-posture", "--saas"),
        settings_fields=("saas_posture_paths",),
        report_field="saas_posture", scanner_names=("saas_posture",),
        aliases=("saas-posture", "saas", "sspm", "m365", "salesforce"),
        universal_keys=("saas_posture", "saas"),
    ),
    SpecialistModule(
        id="iac", title="Infrastructure as code (Terraform/CFN/ARM/Pulumi/Ansible)",
        module="app.iac", entry_point="IacScanner",
        input_kind="Terraform HCL/plan/state, CloudFormation, ARM, Pulumi "
                   "or Ansible file or directory (shared parser library; "
                   "cloud/container keep resource checks, dedup by asset_id); "
                   "Wave 36 D4: offline corpus discovery over stack "
                   "snapshots + activity aggregates + snapshot "
                   "differential (app.iac_diff, corpus-seeded, "
                   "aggregates never VERIFIED, secret fingerprints "
                   "hashed only, no backend/registry/cloud contact)",
        cli_flags=("--iac",),
        settings_fields=("iac_paths",),
        report_field="iac", scanner_names=("iac",),
        aliases=("terraform", "cloudformation", "ansible", "pulumi"),
        universal_keys=("iac",),
    ),
    SpecialistModule(
        id="sast_whitebox", title="SAST white-box taint analysis",
        module="app.sast_whitebox", entry_point="SastWhiteboxScanner",
        input_kind="provided source file or directory (Python AST + "
                   "JS/TS/Go/Java/PHP dataflow, sanitizer-aware, offline, "
                   "POSSIBLE ceiling; distinct from --source-dir whitebox "
                   "route/guard/sink candidates); "
                   "Wave 19 D4: offline corpus discovery over "
                   "repository snapshots + scan-event aggregates + "
                   "snapshot differential (app.sast_whitebox_diff, "
                   "corpus-seeded, no forge crawl)",
        cli_flags=("--sast", "--sast-whitebox"),
        settings_fields=("sast_whitebox_paths",),
        report_field="sast_whitebox", scanner_names=("sast_whitebox",),
        # "whitebox" is deliberately NOT an alias: it is the existing
        # --source-dir scanner name, and aliasing it here would hijack
        # --scanners whitebox and mark this lane ran on whitebox runs.
        aliases=("sast", "sast-whitebox"),
        universal_keys=("sast_whitebox", "sast"),
    ),
    SpecialistModule(
        id="network_infra",
        title="Network infrastructure (reachability, segmentation, exposed services)",
        module="app.network_infra", entry_point="NetworkInfraScanner",
        input_kind="Nmap XML/text, Masscan JSON, iptables/Cisco ACL, or "
                   "zones/hosts/rules/NAT/device/VPN/peering JSON/YAML export "
                   "(offline; never connects); Wave 24 D4: offline corpus "
                   "discovery over network snapshots + flow-event aggregates "
                   "+ snapshot differential (app.network_diff, corpus-seeded, "
                   "never scans or probes)",
        cli_flags=("--network-infra", "--net-infra"),
        settings_fields=("network_infra_paths",),
        report_field="network_infra", scanner_names=("network_infra",),
        aliases=("network-infra", "net-infra", "netinfra", "segmentation",
                 "reachability", "firewall"),
        universal_keys=("network_infra", "net_infra"),
    ),
    SpecialistModule(
        id="detection_soc",
        title="Detection engineering & SOC posture (coverage, rule quality, alert tuning)",
        module="app.detection_soc", entry_point="DetectionSocScanner",
        input_kind="Sigma/YARA/SPL/KQL/JSON/YAML detection rules, alert/disposition "
                   "exports, log-source inventories, suppression lists and SOC "
                   "pipeline configs (offline; never connects); "
                   "Wave 28 D4: offline corpus discovery over detection "
                   "rule/sensor snapshots + alert aggregates + snapshot "
                   "differential (app.detection_diff, corpus-seeded, "
                   "aggregates never VERIFIED, no live SIEM collection)",
        cli_flags=("--detection-soc", "--soc"),
        settings_fields=("detection_soc_paths",),
        report_field="detection_soc", scanner_names=("detection_soc",),
        aliases=("detection-soc", "soc", "siem", "sigma", "detection"),
        universal_keys=("detection_soc", "soc"),
    ),
    SpecialistModule(
        id="binary_malware",
        title="Binary & malware static triage",
        module="app.binary_malware", entry_point="BinaryMalwareScanner",
        input_kind="PE/ELF/Mach-O binary, script, directory, or custom "
                   ".yar/.yara rule file (static only; never executes); "
                   "Wave 37 D4: offline corpus discovery over "
                   "binary/sample/artifact snapshots + analysis "
                   "aggregates + snapshot differential "
                   "(app.binary_malware_diff, corpus-seeded, "
                   "aggregates never VERIFIED, signer fingerprints "
                   "hashed only, no execution/detonation/network)",
        cli_flags=("--binary-malware", "--binary-triage"),
        settings_fields=("binary_malware_paths",),
        report_field="binary_malware", scanner_names=("binary_malware",),
        aliases=("binary-malware", "binary-triage", "malware", "binary",
                 "yara"),
        universal_keys=("binary_malware", "binary_triage"),
    ),
    SpecialistModule(
        id="backup_resilience",
        title="Backup & disaster-recovery resilience",
        module="app.backup_resilience", entry_point="BackupResilienceScanner",
        input_kind="backup, DR, snapshot, replication, immutability/WORM, "
                   "encryption, retention, restore-drill, or BCP/RTO/RPO "
                   "config/export file or directory (offline; never "
                   "connects); Wave 38 D4: offline corpus discovery "
                   "over backup/vault/repository/job snapshots + "
                   "backup/restore/delete activity aggregates + "
                   "snapshot differential (app.backup_diff, "
                   "corpus-seeded, aggregates never VERIFIED, "
                   "credential fingerprints hashed only, no "
                   "backup/restore/delete/network)",
        cli_flags=("--backup-resilience", "--backup"),
        settings_fields=("backup_resilience_paths",),
        report_field="backup_resilience", scanner_names=("backup_resilience",),
        aliases=("backup-resilience", "backup", "dr", "disaster-recovery",
                 "resilience"),
        universal_keys=("backup_resilience", "backup", "dr"),
    ),
    SpecialistModule(
        id="ai_llm_mcp",
        title="AI / LLM / MCP security (prompt injection, RAG, tool poisoning, guardrails)",
        module="app.ai_llm_mcp", entry_point="AiLlmMcpScanner",
        input_kind="MCP server/tool JSON, LLM app/agent/RAG config, system "
                   "prompt, guardrail policy, or AI/SSE transcript file or "
                   "directory (provided data; offline, never VERIFIED; "
                   "live probing stays in llmapp/mcptarget); Wave 39 D4: "
                   "offline corpus discovery over agent/model/MCP/RAG/"
                   "guardrail deployment snapshots + activity aggregates "
                   "+ snapshot differential (app.ai_llm_mcp_diff, "
                   "corpus-seeded, aggregates never VERIFIED, secret/"
                   "tool-policy fingerprints hashed only, no LLM/MCP/"
                   "network contact)",
        cli_flags=("--ai-llm-mcp", "--ai-security", "--mcp-config"),
        settings_fields=("ai_llm_mcp_paths",),
        report_field="ai_llm_mcp", scanner_names=("ai_llm_mcp",),
        # "llmapp" / "mcptarget" / "llm" / "mcp" stay bound to the live
        # active-probe scanners so --scanners llmapp/mcptarget is unhijacked.
        aliases=("ai-llm-mcp", "ai-security", "ai", "llm-security",
                 "mcp-config", "mcp-security"),
        universal_keys=("ai_llm_mcp", "ai_security", "mcp_config"),
        embedded_in=("llmapp", "mcptarget"),
    ),
    SpecialistModule(
        id="voip_uc",
        title="VoIP / UC (SIP/RTP/SRTP, registrar/SBC, PBX, Teams/Zoom/Webex)",
        module="app.voip_uc", entry_point="VoipUcScanner",
        input_kind="SIP/RTP/SRTP, registrar/proxy, SBC, PBX dialplan, "
                   "voicemail, phone-provisioning or UC (Teams/Zoom/Webex) "
                   "config/export file or directory (provided data only; "
                   "offline, never VERIFIED, never registers or calls); "
                   "Wave 22 D4: offline corpus discovery over "
                   "voice-system snapshots + call/CDR aggregates + "
                   "snapshot differential (app.voip_diff, "
                   "corpus-seeded, never registers/calls/probes)",
        cli_flags=("--voip-uc", "--voip"),
        settings_fields=("voip_uc_paths",),
        report_field="voip_uc", scanner_names=("voip_uc",),
        aliases=("voip-uc", "voip", "sip", "uc", "pbx", "sbc",
                 "unified-communications"),
        universal_keys=("voip_uc", "voip", "sip"),
    ),
    SpecialistModule(
        id="counterfactual",
        title="Counterfactual authorization experiments "
              "(twin-calibrated canary proof)",
        module="app.counterfactual", entry_point="CounterfactualScanner",
        input_kind="disposable identity-universe JSON spec "
                   "(owner/stranger/anonymous sessions by source, "
                   "private-twin/shared/public/deleted canary objects; "
                   "never credentials), or no spec: the universe is "
                   "auto-discovered from the target OpenAPI spec / "
                   "captured session / SPA catalog surface (incl. "
                   "lesson-catalog profile resources) and disposable "
                   "accounts/objects are manufactured canaried; "
                   "dry-run plan by default, "
                   "execution needs --counterfactual-execute + "
                   "--authorized + allowlist + active-probe and "
                   "state-changing approval (multi-operation "
                   "write/delete only on disposable objects with "
                   "verified rollback; one hard budget covers spec "
                   "fetch, manufacture, probes and cleanup; kill "
                   "switch, audit); Wave 40 D4: offline corpus "
                   "discovery over experiment/authorization-test "
                   "snapshots + activity aggregates + snapshot "
                   "differential (app.counterfactual_diff, "
                   "corpus-seeded, aggregates never VERIFIED, "
                   "session/secret fingerprints hashed only, no "
                   "target/network contact or probes; bundle keys "
                   "in the spec or --counterfactual-corpus files)",
        cli_flags=("--counterfactual", "--counterfactual-execute",
                   "--counterfactual-spec", "--counterfactual-budget",
                   "--counterfactual-budget-ceiling",
                   "--no-counterfactual-severity-probe",
                   "--no-counterfactual-auto",
                   "--counterfactual-max-resources",
                   "--no-counterfactual-live-recon",
                   "--counterfactual-corpus"),
        settings_fields=("counterfactual", "counterfactual_execute",
                         "counterfactual_spec",
                         "counterfactual_spec_json",
                         "counterfactual_auto",
                         "counterfactual_max_resources",
                         "counterfactual_live_recon",
                         "counterfactual_corpus_paths"),
        report_field="counterfactual_experiments",
        scanner_names=("counterfactual",),
        aliases=("counterfactual-authz",),
        scan_plan_family="authz",
    ),
)

_BY_ID: Dict[str, SpecialistModule] = {m.id: m for m in SPECIALIST_MODULES}


def get_specialist(module_id: str) -> Optional[SpecialistModule]:
    return _BY_ID.get((module_id or "").strip().lower())


def resolve_specialist_name(name: str) -> Optional[str]:
    """Map a scanner name / alias to its specialist id, or None."""
    key = (name or "").strip().lower()
    if key in _BY_ID:
        return key
    for m in SPECIALIST_MODULES:
        if key in m.scanner_names or key in m.aliases:
            return m.id
    return None


def specialist_alias_map() -> Dict[str, str]:
    """alias/scanner-name -> canonical id (for --scanners filtering)."""
    out: Dict[str, str] = {}
    for m in SPECIALIST_MODULES:
        for name in (*m.scanner_names, *m.aliases):
            if name != m.id:
                out[name] = m.id
    return out


def valid_specialist_scanner_names() -> set:
    """Every name --scanners may use for a specialist lane."""
    names = set()
    for m in SPECIALIST_MODULES:
        names.add(m.id)
        names.update(m.scanner_names)
        names.update(m.aliases)
    return names


def report_fields() -> List[str]:
    return [m.report_field for m in SPECIALIST_MODULES]


def _value(source: Any, field_name: str) -> Any:
    if source is None:
        return None
    if isinstance(source, dict):
        return source.get(field_name)
    return getattr(source, field_name, None)


def _truthy_input(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return bool(value)


def input_provided(module: SpecialistModule, settings: Any) -> bool:
    """True when *settings* (object or dict) carries input for the lane."""
    return any(_truthy_input(_value(settings, f))
               for f in module.settings_fields)


def provided_specialists(settings: Any) -> List[SpecialistModule]:
    """Lanes with operator-provided input in *settings*, registry order."""
    return [m for m in SPECIALIST_MODULES if input_provided(m, settings)]


def _requested_ids(settings: Any,
                   requested: Optional[Iterable[str]]) -> set:
    names: List[str] = list(requested or [])
    active = _value(settings, "active_scanners")
    if isinstance(active, (list, tuple, set)):
        names.extend(str(a) for a in active)
    elif isinstance(active, str):
        names.extend(p for p in active.split(",") if p.strip())
    return {sid for sid in (resolve_specialist_name(n) for n in names) if sid}


def build_specialist_coverage(report: Any = None,
                              settings: Any = None,
                              requested: Optional[Iterable[str]] = None,
                              ) -> Dict[str, Any]:
    """Coverage summary: which specialist modules ran / were skipped /
    had no input, for *report* (ReconReport-like or None).

    ``settings`` defaults to ``report.settings`` (dict or object).  A lane
    counts as ``ran`` when a scan result carries one of its scanner names
    (or an embedding scanner's name, e.g. the TLS scanner exercising
    crypto_tls) or its report section is populated.
    """
    if settings is None and report is not None:
        settings = _value(report, "settings")
    requested_ids = _requested_ids(settings, requested)

    results = list(_value(report, "scan_results") or []) if report else []
    findings_by_name: Dict[str, int] = {}
    check_ids_by_name: Dict[str, set] = {}
    no_input_names: set = set()
    for sr in results:
        name = str(_value(sr, "scanner_name") or "").strip().lower()
        if name:
            # A lane that ran over zero recognised input (e.g. cicd
            # with no pipeline files) reports status="no-input" in
            # its summary; it must not count as ran/clean.
            meta = _value(sr, "metadata")
            summary = meta.get("summary") if isinstance(meta, dict) \
                else None
            if isinstance(summary, dict) and summary.get(
                    "status") == "no-input":
                no_input_names.add(name)
            findings = _value(sr, "findings") or []
            findings_by_name[name] = findings_by_name.get(name, 0) + len(
                findings)
            ids = check_ids_by_name.setdefault(name, set())
            for f in findings:
                meta = _value(f, "metadata")
                if isinstance(meta, dict) and meta.get("check_id"):
                    ids.add(str(meta["check_id"]))
    # Check-level coverage (Wave 0 catalog): checks that fired / catalog
    # total per lane.  Catalog import is lazy + failure-tolerant so the
    # registry stays dependency-free at import time.
    try:
        from .check_catalog import list_checks as _list_checks
        catalog_by_lane: Dict[str, set] = {}
        mapped_cwe: Dict[str, int] = {}
        mapped_attack: Dict[str, int] = {}
        for c in _list_checks():
            catalog_by_lane.setdefault(c.lane, set()).add(c.id)
            if c.cwe:
                mapped_cwe[c.lane] = mapped_cwe.get(c.lane, 0) + 1
            if c.attack:
                mapped_attack[c.lane] = mapped_attack.get(c.lane, 0) + 1
    except Exception:
        catalog_by_lane = {}
        mapped_cwe = {}
        mapped_attack = {}
    # Depth ratings + benchmark frameworks (Wave 6 audit); lazy and
    # failure-tolerant like the catalog import above.
    try:
        from .benchmark_mapping import LANE_FRAMEWORKS, mapping_summary
        from .lane_depth import LANE_DEPTH
        benchmark_mapping = mapping_summary()
    except Exception:
        LANE_FRAMEWORKS = {}
        LANE_DEPTH = {}
        benchmark_mapping = {}

    rows: List[Dict[str, Any]] = []
    counts = {"ran": 0, "skipped": 0, "no-input": 0}
    for m in SPECIALIST_MODULES:
        ran_names = [n for n in m.scanner_names if n in findings_by_name]
        embedded = [n for n in m.embedded_in if n in findings_by_name]
        section = _value(report, m.report_field) if report else None
        provided = input_provided(m, settings)
        if any(n in no_input_names for n in m.scanner_names) \
                and not embedded:
            status = "no-input"
            reason = ("input provided but no recognised input files "
                      "were analysed (zero-input result, not clean)")
        elif ran_names or embedded or _truthy_input(section):
            status = "ran"
            if ran_names:
                reason = f"scan result: {', '.join(ran_names)}"
            elif embedded:
                reason = f"exercised via embedded scanner: {', '.join(embedded)}"
            else:
                reason = "report section populated"
        elif provided or m.id in requested_ids:
            status = "skipped"
            reason = ("input provided but lane produced no result"
                      if provided else
                      "explicitly requested but lane produced no result")
        else:
            status = "no-input"
            reason = f"no input provided ({m.cli_flags[0]})"
        counts[status] += 1
        rows.append({
            "id": m.id,
            "title": m.title,
            "status": status,
            "reason": reason,
            "input_provided": provided,
            "requested": m.id in requested_ids,
            "findings": sum(findings_by_name.get(n, 0)
                            for n in m.scanner_names),
            "checks_total": len(catalog_by_lane.get(m.id, ())),
            "checks_fired": len(
                set().union(*(check_ids_by_name.get(n, set())
                              for n in m.scanner_names))
                & catalog_by_lane.get(m.id, set()))
            if m.scanner_names else 0,
            "cli_flags": list(m.cli_flags),
            "report_field": m.report_field,
            "depth_rating": (LANE_DEPTH[m.id].rating
                             if m.id in LANE_DEPTH else "unrated"),
            "frameworks": list(LANE_FRAMEWORKS.get(m.id, ())),
            "checks_mapped_cwe": mapped_cwe.get(m.id, 0),
            "checks_mapped_attack": mapped_attack.get(m.id, 0),
        })
    return {
        "modules": rows,
        "summary": {**counts, "total": len(rows),
                    "benchmark_mapping": benchmark_mapping},
    }
