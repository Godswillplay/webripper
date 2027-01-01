"""Per-lane depth ratings (D1-D5), published in the README.

Scale (specialist plan section 1.2): D1 = pattern/config checks on
provided text; D2 = structured multi-format parsing + cross-field
correlation; D3 = D2 + graph/path analysis, live checks, or
differential proof; D4 = dedicated-tool parity (own discovery, own
intel, own ground truth >= 100 planted cases); D5 = measurably better
than the reference tool.  Half steps mark lanes part-way to the next
rung.  Twenty-nine lanes are D4 today: osint_defense (Wave 12) -- own
offline seed-corpus discovery + permutation watchlist, own
takeover/exfil intel, snapshot differential proof, authorized live
DNS/CT checks, and 104 planted GT cases; mobile (Wave 13) -- own
offline corpus discovery over app snapshots/artifacts, own
SDK/permission intel, version differential proof, authorized live
app-link checks, and 104 planted GT cases; and email_security
(Wave 14) -- own offline corpus discovery over domain-portfolio
snapshots + DMARC aggregate reports, own shared-MX/sender intel,
snapshot differential proof, authorized live DNS/SMTP checks, and
104 planted GT cases; api_security (Wave 15) -- own offline
corpus discovery over service-contract snapshots + gateway-traffic
aggregates, own managed-gateway/deprecated-auth intel, snapshot
differential proof, authorized live schema/shadow checks, and 104
planted GT cases; and identity_sso (Wave 16) -- own offline
corpus discovery over tenant snapshots + sign-in aggregates, own
privileged-role/high-privilege-scope/weak-auth intel, snapshot
differential proof, authorized live OIDC/JWKS/SAML metadata
checks, and 104 planted GT cases; and physical (Wave 17) -- own
offline corpus discovery over facility snapshots + badge-event
aggregates, own weak-credential/zone-classification intel,
snapshot differential proof, and 104 planted GT cases (no live
controller/site checks); and host_endpoint (Wave 18) -- own
offline corpus discovery over fleet snapshots + auth-event
aggregates, own EOL-OS/critical-role/cleartext-protocol intel,
snapshot differential proof, and 104 planted GT cases (no live
host collection); and sast_whitebox (Wave 19) -- own offline
corpus discovery over repository snapshots + scan-event
aggregates, own supported/unsupported-language and
security-ruleset intel, snapshot differential proof, and 104
planted GT cases (no forge crawl); and cicd_pipeline (Wave 20) --
own offline corpus discovery over pipeline snapshots + run-event
aggregates, own trusted-action-owner/hosted-runner/system-pipeline
intel, snapshot differential proof, and 104 planted GT cases (no
forge crawl); saas_posture (Wave 21) -- own offline corpus
discovery over tenant snapshots + sharing/consent activity
aggregates, own consumer-domain/broad-scope/system-tenant intel,
snapshot differential proof, and 104 planted GT cases (no live
tenant collection); and voip_uc (Wave 22) -- own offline corpus
discovery over voice-system snapshots + call/CDR aggregates, own
premium-prefix/system-trunk intel, snapshot differential proof,
and 104 planted GT cases (never registers, calls or probes live
SIP); and iot_ot (Wave 23) -- own offline corpus discovery over
device snapshots + device-event aggregates, own EOL/default-
community/known-device intel, snapshot differential proof, and
104 planted GT cases (no protocol fuzzing or live OT probing);
and network_infra (Wave 24) -- own offline corpus discovery over
network snapshots + flow-event aggregates, own EOL/default-
community/known-network intel, snapshot differential proof, and
104 planted GT cases (no scanning or live network probing); and
crypto_tls (Wave 25) -- own offline corpus discovery over TLS
endpoint/certificate snapshots + handshake-event aggregates, own
EOL-protocol/weak-cipher/weak-CA intel, snapshot differential
proof, authorized live TLS probing, and 104 planted GT cases (no
probing beyond the existing authorized live lane); and wireless
(Wave 26) -- own offline corpus discovery over wireless system/AP
snapshots + client-event aggregates, own weak-EAP/default-SSID/
known-system intel, snapshot differential proof, and 104 planted
GT cases (passive only, no live capture or probing); and
forensics (Wave 27) -- own offline corpus discovery over
evidence-source snapshots + event aggregates, own known-source/
collector intel, snapshot differential proof, and 104 planted
GT cases (no memory/disk forensics, no live collection); and
detection_soc (Wave 28) -- own offline corpus discovery over
detection rule/sensor snapshots + alert aggregates, own
known-system/sensor intel, snapshot differential proof, and
104 planted GT cases (no live SIEM/SOAR/EDR collection); and
cloud (Wave 29) -- own offline corpus discovery over cloud
account/tenant snapshots + activity/audit aggregates, own
public-exposure/privileged-action/external-access/EOL-runtime/
weak-encryption intel, snapshot differential proof, authorized
live anonymous-exposure checks, and 104 planted GT cases (no
live cloud calls or credentials in discovery/differential); and
supply_chain (Wave 30) -- own offline corpus discovery over
package/registry/build-artifact/SBOM snapshots +
download/install/publish aggregates, own floating-version/
public-registry/weak-hash/install-script/privileged-publish
intel, snapshot differential proof, and 104 planted GT cases
(no registry calls or credentials in discovery/differential);
and container_k8s (Wave 31) -- own offline corpus discovery
over cluster/workload/image/registry snapshots +
admission/deploy/pull aggregates, own floating-tag/public-
registry/dangerous-capability/EOL-base-image/privileged-deploy
intel, snapshot differential proof, authorized live anonymous-
exposure checks, and 104 planted GT cases (no cluster/registry
calls or credentials in discovery/differential); and
network_ad (Wave 32) -- own offline corpus discovery over
directory/domain/DC snapshots + auth/directory-event
aggregates, own weak-Kerberos/delegation/roastable/DCSync/
ADCS-ESC/legacy-auth/privileged-action intel, snapshot
differential proof, and 104 planted GT cases (no live
directory collection, binds or credentials in
discovery/differential); privacy (Wave 33) -- own
offline corpus discovery over processing-system snapshots +
data-activity aggregates, own sensitive-category/children's/
sensitive-export/known-source intel, snapshot differential
proof, and 104 planted GT cases (no live consent-flow
crawling or third-party contact in discovery/differential,
raw personal data never shown); web3 (Wave 34) -- own
offline corpus discovery over contract/deployment snapshots
+ contract-activity aggregates, own privileged-action/
weak-custody/spot-oracle/known-source intel, snapshot
differential proof, and 104 planted GT cases (no chain,
node, RPC or wallet contact in discovery/differential, key
material redacted/hashed only); database (Wave 35) --
own offline corpus discovery over database snapshots +
activity aggregates, own privileged-action/dangerous-feature/
known-source intel, snapshot differential proof, and 104
planted GT cases (never connects to a database in
discovery/differential, credential fingerprints hashed
only); iac (Wave 36) -- own offline corpus discovery
over stack snapshots + activity aggregates, own
privileged-action/unpinned-source/known-source intel,
snapshot differential proof, and 104 planted GT cases (no
backend, registry or cloud contact in
discovery/differential, secret fingerprints hashed only);
binary_malware (Wave 37) -- own offline corpus
discovery over binary/sample/artifact snapshots + analysis
aggregates, own privileged-action/import-risk/packer/
known-source intel, snapshot differential proof, and 104
planted GT cases (no execution, detonation or network
contact in discovery/differential, signer/cert/hash
fingerprints hashed only); backup_resilience
(Wave 38) -- own offline corpus discovery over
backup/vault/repository/job snapshots + backup/restore/
delete activity aggregates, own privileged-action/
known-source intel, snapshot differential proof, and 104
planted GT cases (no backup, restore, delete or network
contact in discovery/differential, credential
fingerprints hashed only); ai_llm_mcp (Wave 39) --
own offline corpus discovery over agent/model/MCP/RAG/
guardrail deployment snapshots + activity aggregates, own
privileged-action/dangerous-tool/known-source intel,
snapshot differential proof, and 104 planted GT cases
(no LLM, MCP or network contact in
discovery/differential, secret/tool-policy fingerprints
hashed only); and counterfactual (Wave 40, final lane) --
own offline corpus discovery over experiment/
authorization-test snapshots + activity aggregates, own
privileged-action/dangerous-operation/known-source intel,
snapshot differential proof, authorized live twin-
calibrated canary proof, and 104 planted GT cases
(no target or network contact and no probes in
discovery/differential, session/secret fingerprints
hashed only).  All twenty-nine specialist lanes are D4.
All D4 discoveries are
corpus-seeded offline, not internet/store/DNS-wide.

``gt_planted`` / ``gt_traps`` are a snapshot of
``tests/groundtruth_specialists.py``; catalog check counts are derived
live from the check catalog in :func:`depth_table_rows`.  The Wave 6
guard test compares the snapshot against the harness, so landing a
new lane or new GT cases fails the guard until this table (and the
README table generated from it) is reconciled -- by design.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Tuple


@dataclass(frozen=True)
class LaneDepth:
    lane: str
    rating: str                 # "D2", "D2.5", ...
    gt_planted: int
    gt_traps: int
    features: Tuple[str, ...]   # D3-qualifying: graph/live/taint/sim/diff
    rationale: str

    @property
    def rating_value(self) -> float:
        return float(self.rating[1:])


def _d(lane, rating, planted, traps, features, rationale):
    return LaneDepth(lane, rating, planted, traps, tuple(features),
                     rationale)


LANE_DEPTH: Dict[str, LaneDepth] = {entry.lane: entry for entry in [
    _d("cloud", "D4", 104, 12,
       ("live", "discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (cloud account/tenant "
       "snapshots + activity/audit aggregates -> account/"
       "credential/policy graph, real base analyzer per export: "
       "audit logging, threat detection, account public-access "
       "block, encryption by default, MFA enforcement, key "
       "rotation and config recording off, short log retention, "
       "stale credentials and admin sprawl in prod accounts, "
       "public-exposure/wildcard-admin/external-access/weak-"
       "encryption/metadata-service indicators in prod accounts, "
       "end-of-life runtimes and silent or stale-reviewed "
       "critical accounts, credential fingerprints shared "
       "across accounts or prod/non-prod, policy fingerprints "
       "shared across accounts, posture-policy drift outliers, "
       "ownerless/terminated-owner/decommissioned-but-enabled "
       "accounts, duplicate identities, unknown-account and "
       "privileged-action activity aggregates) with public-"
       "exposure/privileged-action/external-access/EOL-runtime/"
       "weak-encryption/known-account intel, snapshot "
       "differential proof (audit/threat-detection/public-"
       "access-block/encryption/MFA/key-rotation/config "
       "regressions, retention/credential-age/admin-count "
       "threshold crossings, exposure indicators appearing, "
       "runtime support ending, credential newly shared, "
       "owner/decommissioned/review regressions, new shadow "
       "activity sources), CIEM effective-permission/path "
       "analysis plus authorized live anonymous-exposure "
       "checks; discovery is corpus-seeded offline, not a cloud "
       "organisation crawl, activity aggregates are provided "
       "data (never VERIFIED), accounts absent from supplied "
       "snapshots are invisible, and discovery/differential "
       "make no live cloud calls and use no credentials."),
    _d("mobile", "D4", 104, 13,
       ("live", "discovery", "differential", "intel"),
       "Own offline corpus discovery (app snapshots/artifact paths -> package/signer/scheme/domain/endpoint/SDK graph: lookalike packages, multi-signer packages and App-Link domains, scheme/authority/component collisions, foreign credential and cleartext endpoints, signer-family permission outliers, SDK version skew) with SDK-vulnerability and dangerous-permission intel, version differential proof (exported-component, permission, SDK-level, signer/scheme, endpoint, tracker-SDK, network-config and posture regressions), APK/IPA + DEX/bundle/SDK inventory and authorized live app-link checks; discovery is corpus-seeded offline, not a store crawl, and there is still no bytecode taint or dynamic lane."),
    _d("supply_chain", "D4", 104, 12,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery "
       "(package/registry/build-artifact/SBOM snapshots + "
       "download/install/publish aggregates -> "
       "package/signing/policy graph, real base analyzer per "
       "export: attestation, signature, hash integrity, "
       "namespace isolation, trusted publishing, install-script "
       "policy and SBOM generation off, short provenance "
       "retention, stale signing credentials and publisher "
       "sprawl in prod packages, "
       "unpinned-version/dependency-confusion/weak-integrity/install-script/vulnerable-component "
       "indicators in prod packages, end-of-support and silent "
       "or stale-reviewed critical packages, signing "
       "fingerprints shared across packages or prod/non-prod, "
       "build-policy fingerprints shared across packages, "
       "posture-policy drift outliers, "
       "ownerless/terminated-owner/decommissioned-but-enabled "
       "packages, duplicate identities, unknown-package and "
       "privileged-publish activity aggregates) with "
       "floating-version/public-registry/weak-hash/install-script/privileged-publish/known-package "
       "intel, snapshot differential proof "
       "(attestation/signature/hash/namespace/trusted-publishing/install-script-policy/SBOM "
       "regressions, retention/signing-age/publisher-count "
       "threshold crossings, exposure indicators appearing, "
       "support ending, signing credential newly shared, "
       "owner/decommissioned/review regressions, new shadow "
       "activity sources), SBOM (CycloneDX/SPDX) generation and "
       "ingest, offline CVE/KEV matching, reachability triage "
       "and provenance checks; discovery is corpus-seeded "
       "offline, not a registry crawl, activity aggregates are "
       "provided data (never VERIFIED), packages absent from "
       "supplied snapshots are invisible, and "
       "discovery/differential make no registry calls and use no "
       "credentials."),
    _d("network_ad", "D4", 104, 12,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery "
       "(directory/domain/DC snapshots + auth/directory-event "
       "aggregates -> domain/forest/credential/policy graph, "
       "real base analyzer per export: SMB signing/encryption, "
       "LDAP signing/channel binding and audit logging off, "
       "anonymous LDAP bind, short audit retention, weak "
       "password policy and privileged-group sprawl in prod "
       "domains, "
       "Kerberos-RC4/DES/unconstrained-delegation/AS-REP-"
       "roastable/Kerberoastable-SPN/stale-privileged/DCSync-"
       "shadow-credential/ADCS-ESC/tiering-attack-path/DNS-"
       "zone-transfer-unsigned/NTLMv1-LLMNR-NBT-NS indicators "
       "in prod domains, silent or stale-reviewed critical "
       "domains, credential fingerprints shared across domains "
       "or prod/non-prod, posture-policy drift outliers, "
       "ownerless/terminated-owner/decommissioned-but-active "
       "domains, duplicate identities, unknown-domain and "
       "privileged-auth activity aggregates) with "
       "weak-Kerberos/delegation/roastable/DCSync/ADCS-ESC/"
       "legacy-auth/privileged-action/known-source intel, "
       "snapshot differential proof "
       "(SMB/LDAP/audit-logging regressions, anonymous bind "
       "enabled, retention/privileged-count threshold "
       "crossings, password policy weakened, exposure "
       "indicators appearing, credential newly shared, "
       "owner/decommissioned/review regressions, new shadow "
       "activity sources), SMB/LDAP/Kerberos posture, ADCS ESC "
       "family, DCSync/shadow-credential holders and attack-"
       "path/choke-point analysis on exports; discovery is "
       "corpus-seeded offline, not live directory collection, "
       "activity aggregates are provided data (never "
       "VERIFIED), domains absent from supplied snapshots are "
       "invisible, and discovery/differential contact no "
       "directory/DC/DNS service, attempt no bind or "
       "authentication and use no credentials."),
    _d("container_k8s", "D4", 104, 12,
       ("live", "discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery "
       "(cluster/workload/image/registry snapshots + "
       "admission/deploy/pull aggregates -> "
       "workload/namespace/credential/policy graph, real base "
       "analyzer per export: image signature verification, "
       "admission policy, Pod Security enforcement, "
       "NetworkPolicy default-deny, runtime monitoring, "
       "registry scanning and audit logging off, short audit "
       "retention, stale service-account tokens and namespace "
       "sprawl in prod workloads, "
       "unpinned-image/privileged-container/root-user/host-namespace/EOL-base-image/vulnerable-image "
       "indicators in prod workloads, silent or stale-reviewed "
       "critical workloads, image-pull-secret fingerprints "
       "shared across namespaces or prod/non-prod, "
       "admission-policy fingerprints shared across workloads, "
       "posture-policy drift outliers, "
       "ownerless/terminated-owner/decommissioned-but-running "
       "workloads, duplicate identities, unknown-workload and "
       "privileged-deploy activity aggregates) with "
       "floating-tag/public-registry/dangerous-capability/EOL-base-image/privileged-deploy/known-workload "
       "intel, snapshot differential proof "
       "(signature/admission/Pod-Security/default-deny/runtime-monitoring/registry-scanning/audit-logging "
       "regressions, retention/token-age/namespace-count "
       "threshold crossings, exposure indicators appearing, "
       "support ending, pull secret newly shared, "
       "owner/decommissioned/review regressions, new shadow "
       "activity sources), manifest/RBAC/NetworkPolicy audit, "
       "image config/SBOM lane and authorized live "
       "Docker/kubelet/registry/K8s anonymous-exposure checks; "
       "discovery is corpus-seeded offline, not a cluster or "
       "registry crawl, activity aggregates are provided data "
       "(never VERIFIED), workloads absent from supplied "
       "snapshots are invisible, and discovery/differential "
       "make no cluster/registry calls and use no "
       "credentials."),
    _d("crypto_tls", "D4", 104, 12,
       ("live", "discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (TLS endpoint/certificate "
       "snapshots + handshake-event aggregates -> endpoint/key "
       "graph, real base posture/cert analyzers per export: "
       "end-of-life protocol, weak cipher, no forward secrecy, "
       "cleartext HTTP, expired/self-signed/weak-signature/"
       "weak-key/SAN-mismatch/broad-wildcard/weak-CA/incomplete-"
       "chain certificates, compression, insecure renegotiation, "
       "weak DH/curve, missing HSTS/OCSP stapling in prod "
       "endpoints, expiring-soon critical certificates, key "
       "fingerprints shared across endpoints or prod/non-prod, "
       "TLS-policy drift outliers, ownerless/terminated-owner/"
       "decommissioned-but-enabled endpoints, duplicate "
       "identities, stale certificate reviews, unknown-endpoint "
       "and weak-negotiated handshake events) with EOL-protocol/"
       "weak-cipher/weak-CA intel, snapshot differential proof "
       "(EOL-protocol/weak-cipher/cleartext/self-signed/weak-"
       "signature/weak-key/SAN/weak-CA/chain/compression/"
       "renegotiation introduction, forward-secrecy/HSTS/OCSP "
       "loss, certificate expiry, key newly shared, owner/"
       "decommissioned/review regressions, new shadow handshake "
       "events), cert-chain/weak-alg/batch-GCD/PQC analysis plus "
       "authorized live TLS probing; discovery is corpus-seeded "
       "offline, not a DNS/CT/internet crawl, handshake aggregates "
       "are provided data (never VERIFIED), endpoints absent from "
       "supplied snapshots are invisible, and there is no probing "
       "beyond the existing authorized live lane and no HSM depth."),
    _d("forensics", "D4", 104, 12,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (evidence-source snapshots "
       "+ event aggregates -> source/credential/indicator graph, "
       "real base analyzer per export: audit logging, central "
       "forwarding, integrity chaining, evidence encryption, "
       "tamper protection and process/command-line/script-block "
       "logging off, short retention and large clock skew in "
       "prod sources, log-cleared/auth-compromise/persistence/"
       "credential-access/artifact-tampering indicators in prod "
       "sources, end-of-life collectors and silent or stale-"
       "reviewed critical sources, credential fingerprints "
       "shared across sources or prod/non-prod, indicator "
       "fingerprints shared across sources, collection-policy "
       "drift outliers, ownerless/terminated-owner/"
       "decommissioned-but-enabled sources, duplicate "
       "identities, unknown-source and log-cleared event "
       "aggregates) with known-source/collector intel, snapshot "
       "differential proof (audit/forwarding/integrity/"
       "encryption/tamper/process/command-line/script-block "
       "regressions, retention/clock-skew threshold crossings, "
       "compromise indicators appearing, collector support "
       "ending, credential newly shared, owner/decommissioned/"
       "review regressions, new shadow event sources), "
       "EVTX/binary-artifact parsers, Sigma-rule subset and "
       "cross-source correlation; discovery is corpus-seeded "
       "offline, not a host/SIEM crawl, event aggregates are "
       "provided data (never VERIFIED), sources absent from "
       "supplied snapshots are invisible, and there is no "
       "memory/disk forensics or live collection."),
    _d("iot_ot", "D4", 104, 11,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (device snapshots + "
       "device-event aggregates -> device/credential graph, real "
       "base analyzer per export: internet-exposed, "
       "cleartext-management, default-credential, "
       "authentication-disabled, unsigned-update, "
       "cleartext-update, debug-interface, anonymous-MQTT, "
       "unauthenticated OT-protocol, unsegmented, UPnP "
       "port-mapping, weak-crypto, default-SNMP-community and "
       "unrestricted remote-access prod devices, writable safety "
       "registers and end-of-life/stale firmware on critical "
       "devices, credential fingerprints shared across devices "
       "or prod/non-prod, management-policy drift outliers, "
       "ownerless/terminated-owner/decommissioned-but-enabled "
       "devices, duplicate identities, stale access reviews, "
       "unknown-device and unauthenticated-control events) with "
       "EOL/default-community/known-device intel, snapshot "
       "differential proof "
       "(internet-exposure/cleartext-management/default-credential/authentication/unsigned-update/debug/MQTT/OT-protocol/segmentation/UPnP/weak-crypto/SNMP "
       "regressions, remote-access broadening, firmware-support "
       "end, credential newly shared, owner/archived/review "
       "regressions, new shadow device events), bounded "
       "in-memory firmware unpacking (zip/tar/cpio listing, "
       "squashfs/uImage headers) plus OT protocol packs "
       "(S7/DNP3/BACnet/Modbus/EtherNet-IP/IEC 104); discovery "
       "is corpus-seeded offline, not a "
       "network/broker/controller crawl, device-event aggregates "
       "are provided data (never VERIFIED), devices absent from "
       "supplied snapshots are invisible, and there is no "
       "protocol fuzzing or live OT probing."),
    _d("wireless", "D4", 104, 12,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (wireless system/AP "
       "snapshots + client-event aggregates -> system/SSID/"
       "credential graph, real base analyzer per export: open/"
       "WEP/legacy-WPA-TKIP networks, WPS, PMF disabled, WPA3-"
       "transition downgrade, weak PSK, EAP without CA/server-"
       "name validation or with weak methods, default SSIDs, "
       "802.11r PMKID exposure, OWE transition open leg, client "
       "isolation off, exposed controller management, rogue-AP "
       "detection off and end-of-life firmware in prod/critical "
       "systems, credential fingerprints shared across systems "
       "or prod/non-prod, policy drift outliers, evil-twin SSID "
       "candidates, ownerless/terminated-owner/decommissioned-"
       "but-enabled systems, duplicate identities, stale "
       "reviews, unknown-system and weak-association client "
       "events) with weak-EAP/default-SSID/known-system intel, "
       "snapshot differential proof (open/WEP/legacy/WPS/PMF/"
       "transition/weak-PSK/EAP/default-SSID/isolation/"
       "management/rogue-detection/firmware regressions, "
       "credential newly shared, owner/decommissioned/review "
       "regressions, evil twin appearing, new shadow client "
       "events), Wi-Fi/BLE/Zigbee/Z-Wave survey and config "
       "analysis plus pcap/pcapng correlation (deauth, evil-"
       "twin, PMF, probe leakage); discovery is corpus-seeded "
       "offline, not an RF scan, client aggregates are provided "
       "data (never VERIFIED), systems absent from supplied "
       "snapshots are invisible, and it is passive only by "
       "design: no live capture, transmission or probing."),
    _d("osint_defense", "D4", 104, 10,
       ("live", "discovery", "differential", "intel"),
       "Own offline seed-corpus discovery (CT/zone/sitemap/robots/"
       "crawl corpus -> asset graph, discovered lookalikes, "
       "mail-capable lookalikes, takeover-prone CNAMEs) with a "
       "generated permutation watchlist and takeover/exfil intel, "
       "snapshot differential proof (new assets + mail-auth "
       "regressions), phishing-kit/lookalike/email-auth analysis "
       "plus authorized live DNS/CT checks; defensive only, "
       "nothing generated for deception, discovery is "
       "corpus-seeded offline, not internet-wide."),
    _d("physical", "D4", 104, 13,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (facility snapshots + "
       "badge-event aggregates -> site/zone/door/controller graph: "
       "weak-credential and badge-only restricted doors, "
       "uncontrolled public-to-restricted paths, controllers in "
       "public zones or ownerless/unknown, controller credentials "
       "shared across sites or critical/non-critical, dormant/"
       "terminated/visitor/clearance-mismatched badges, single-"
       "controller blast radius, restricted doors without camera "
       "coverage or with alarms disabled, fail-open restricted "
       "doors, uncontrolled master keys, wildcard access levels, "
       "unknown-badge and impossible-travel badge events) with "
       "weak-credential/zone-classification intel, snapshot "
       "differential proof (restricted-grant/visitor/terminated-"
       "badge/door-auth/credential/anti-passback/alarm/schedule/"
       "fail-mode/camera/master-key/visitor/alarm/CCTV/elevator "
       "regressions, new shared controller credentials and shadow "
       "badge events), badge/USB/BIOS/disk-encryption plus facility "
       "systems (CCTV/NVR, alarm, visitor management, tailgating, "
       "elevator/HVAC/BMS, key management); discovery is "
       "corpus-seeded offline, not a site/controller crawl, "
       "badge-event aggregates are provided data (never VERIFIED), "
       "doors/badges/controllers absent from supplied snapshots "
       "are invisible, and there are no live controller or site "
       "checks."),
    _d("privacy", "D4", 104, 12,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (processing-system snapshots "
       "+ data-activity aggregates -> system/subject/policy graph, "
       "real base analyzer per export: consent default/auto-"
       "granted, pre-consent and post-reject/withdrawal tracking, "
       "GPC not honoured, consent dark patterns, "
       "indefinite/excessive retention, absent deletion/DSR "
       "mechanisms, sale/share without opt-out, "
       "sensitive/children's data without limit-use/parental "
       "consent, biometric/emotion/inferred-sensitive processing, "
       "session replay/fingerprinting, tracker sprawl/ungated "
       "SDKs, international transfer without safeguard, personal-"
       "data egress/bulk-dataset, re-identification risk, overdue "
       "DSAR response and precise-geolocation/advertising-ID "
       "indicators in prod systems, silent or stale-reviewed "
       "critical systems, subject-identifier fingerprints shared "
       "across systems or prod/non-prod, posture-policy drift "
       "outliers, ownerless/terminated-owner/decommissioned-but-"
       "active systems, duplicate identities, unknown-system and "
       "sensitive-export activity aggregates) with sensitive-"
       "category/children's/sensitive-export/known-source intel, "
       "snapshot differential proof (consent/tracking/GPC/dark-"
       "pattern regressions, retention/tracker threshold "
       "crossings, rights-mechanism/DSAR, sale-share, "
       "sensitive/children's, biometric, replay, transfer, egress "
       "and re-identification indicators appearing, subject "
       "fingerprint newly shared, owner/decommissioned/review "
       "regressions, new shadow activity sources), checksum-"
       "validated PII, tracker/consent differential analysis and "
       "retention checks; discovery is corpus-seeded offline, not "
       "live consent-flow crawling, activity aggregates are "
       "provided data (never VERIFIED), systems absent from "
       "supplied snapshots are invisible, raw personal data is "
       "masked only and never shown, and discovery/differential "
       "contact no third party."),
    _d("web3", "D4", 104, 16,
       ("discovery", "differential", "intel", "graph",
        "correlation", "taint", "sim"),
       "Own offline corpus discovery (contract/deployment "
       "snapshots + contract-activity aggregates -> contract/"
       "admin/key graph, real base analyzer per export: "
       "unprotected upgrade and pause/mint/privileged "
       "functions, single-EOA admin, weak multisig threshold, "
       "absent/short timelock, stale/spot oracle, proxy-admin/"
       "logic-owner overlap, unverified/unaudited "
       "implementation, exposed/test key material, open or "
       "privileged-API RPC, weak key custody, weak governance "
       "quorum, unprotected initializer, absent pause "
       "mechanism, contract-vulnerability, signature-auth and "
       "DeFi-economic indicators in prod contracts, silent or "
       "stale-reviewed critical contracts, admin-key "
       "fingerprints shared across contracts or prod/non-prod, "
       "posture-policy drift outliers, ownerless/terminated-"
       "owner/decommissioned-but-active contracts, duplicate "
       "identities, unknown-contract and privileged-action "
       "activity aggregates) with privileged-action/weak-"
       "custody/spot-oracle/known-source intel, snapshot "
       "differential proof (admin became single EOA, threshold "
       "lowered, timelock removed/shortened, pause protection "
       "lost, oracle became spot/stale, upgrade authority "
       "gained, implementation became unverified, exposure "
       "indicators appearing, admin-key fingerprint newly "
       "shared, owner/decommissioned/review regressions, new "
       "shadow activity sources), Solidity AST checks plus "
       "local fork-simulation tier and key/RPC exposure; "
       "discovery is corpus-seeded offline, not live chain "
       "collection, activity aggregates are provided data "
       "(never VERIFIED), contracts absent from supplied "
       "snapshots are invisible, key material is redacted/"
       "hashed only and never shown, and discovery/"
       "differential contact no chain, node, RPC endpoint or "
       "wallet."),
    _d("database", "D4", 104, 13,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (database snapshots + "
       "activity aggregates -> instance/credential graph, real "
       "base analyzer per export: public/auth-disabled/default-"
       "credential/TLS/encryption/audit/backup/restore/RLS-"
       "masking/app-superuser/public-grant/dangerous-feature/"
       "EOL/admin-UI/config indicators in prod, credential "
       "fingerprints shared across databases or prod/non-prod, "
       "policy drift outliers, ownerless/terminated-owner/"
       "decommissioned-but-active databases, duplicate "
       "identities, stale/silent critical databases, unknown "
       "and privileged activity aggregates) with privileged-"
       "action/dangerous-feature/known-source intel, snapshot "
       "differential proof, multi-engine posture plus "
       "privilege-graph paths/choke points and RLS/masking/"
       "audit/TDE gaps; discovery is corpus-seeded offline, "
       "aggregates are provided data (never VERIFIED), "
       "instances absent from supplied snapshots are invisible, "
       "credential fingerprints are hashed only, and it never "
       "connects to a database."),
    _d("email_security", "D4", 104, 13,
       ("live", "discovery", "differential", "intel"),
       "Own offline corpus discovery (domain-portfolio snapshots + "
       "DMARC aggregate reports -> sender/dependency graph: "
       "unauthorised and known-but-misaligned senders, forwarders, "
       "SPF-only senders, DKIM key reuse, dedicated MX serving "
       "foreign domains, parked mail-capable domains, subdomain "
       "DMARC gaps, stale SPF includes, unauthorised report "
       "recipients, MX without STARTTLS, BIMI without enforcement) "
       "with shared-MX provider intel, snapshot differential proof "
       "(DMARC/SPF/DKIM/MX/MTA-STS/TLS-RPT/BIMI/CAA/report-recipient/"
       "transport regressions, parked activation, new unauthorised "
       "senders), mail/chat config, header forensics and BEC "
       "heuristics plus authorized live DNS/SMTP checks; never sends "
       "mail, discovery is corpus-seeded offline, not a DNS crawl, "
       "and senders absent from supplied reports are invisible."),
    _d("identity_sso", "D4", 104, 10,
       ("live", "discovery", "differential", "intel", "graph"),
       "Own offline corpus discovery (tenant snapshots + sign-in "
       "aggregates -> identity graph: guests/dormant/weak-MFA "
       "privileged accounts, service principals holding directory "
       "roles, orphaned and unverified-publisher high-privilege "
       "apps, credentials shared across tenants or prod/non-prod, "
       "stale app credentials, group-owner/dynamic-group escalation "
       "paths, federation MFA-claim trust, foreign redirect hosts, "
       "legacy/privileged-without-MFA/unknown/disabled/high-risk "
       "successful sign-ins) with privileged-role/high-privilege-"
       "scope/weak-auth intel, snapshot differential proof "
       "(privilege/consent/MFA/legacy-auth/guest/password/session/"
       "CA/federation/group/app/SAML-OIDC regressions, new shadow "
       "sign-in principals), IdP/SAML/OIDC/SCIM/MFA/consent posture "
       "plus authorized live OIDC/JWKS/SAML metadata checks; "
       "discovery is corpus-seeded offline, not a directory crawl, "
       "sign-in aggregates are provided data (never VERIFIED), and "
       "principals absent from supplied snapshots are invisible."),
    _d("host_endpoint", "D4", 104, 9,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (fleet snapshots + auth-event "
       "aggregates -> device/policy/credential graph: critical "
       "hosts with absent/unhealthy EDR, unmanaged devices in "
       "sensitive segments, end-of-life OS still active, critical "
       "hosts missing KEV patches, local-admin credentials shared "
       "across hosts or prod/non-prod, dormant local admins, "
       "terminated-owner/ownerless critical hosts, duplicate "
       "device identities, policy-drift outliers, broad EDR "
       "exclusions, any/any firewall and internet-exposed remote "
       "access on critical hosts, cleartext management, disk-"
       "encryption/platform/credential-protection/audit gaps, "
       "writable privileged service paths, unknown-host/disabled-"
       "account/impossible-travel auth events) with EOL-OS/"
       "critical-role/cleartext-protocol intel, snapshot "
       "differential proof (local-admin/EDR/firewall/encryption/"
       "credential/remote-access/cleartext/KEV/exclusion/audit/"
       "platform/policy/shared-credential/unmanaged/privesc/EOL "
       "regressions, new shadow-host events), host hardening/EDR "
       "posture; discovery is corpus-seeded offline, not a "
       "network/directory crawl, auth-event aggregates are "
       "provided data (never VERIFIED), devices absent from "
       "supplied snapshots are invisible, and there is no live "
       "host collection."),
    _d("cicd_pipeline", "D4", 104, 10,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (pipeline snapshots + "
       "run-event aggregates -> pipeline/runner/secret graph, real "
       "base analyzer per definition: dangerous triggers and "
       "script injection in prod/release pipelines, unpinned "
       "actions shared across pipelines, untrusted actions handed "
       "secrets in prod, secret fingerprints shared across "
       "pipelines or prod/non-prod, self-hosted runner pools "
       "shared prod/non-prod, wildcard/shared OIDC trust subjects, "
       "branch-protection/review/security-gate/signing gaps on "
       "prod/critical/release pipelines, token-permission drift "
       "outliers, ownerless public and terminated-owner pipelines, "
       "archived-but-enabled pipelines, duplicate identities, "
       "stale successful runs, PR-controlled cache keys, "
       "curl-pipe-shell and untrusted package indexes in "
       "prod/release pipelines, unknown-pipeline and fork-PR "
       "privileged run events) with trusted-action-owner/"
       "hosted-runner/system-pipeline intel, snapshot differential "
       "proof (dangerous-trigger/script-injection/cache/"
       "untrusted-install introduction, action-pin weakening, "
       "untrusted-action secrets, newly shared secrets/runner "
       "pools, OIDC broadening, protection/review/gate/signing/"
       "permission regressions, owner/archived/staleness "
       "regressions, new shadow run events), workflow/pipeline "
       "integrity checks (pwn-request, script injection, OIDC "
       "scope, runner exposure); discovery is corpus-seeded "
       "offline, not a forge crawl, run-event aggregates are "
       "provided data (never VERIFIED), pipelines absent from "
       "supplied snapshots are invisible, and the POSSIBLE "
       "ceiling holds."),
    _d("api_security", "D4", 104, 8,
       ("live", "discovery", "differential", "intel", "graph"),
       "Own offline corpus discovery (service-contract snapshots + "
       "gateway-traffic aggregates -> service/consumer graph: "
       "undocumented trafficked endpoints, deprecated/zombie "
       "surface still trafficked, anonymous sensitive traffic, "
       "unregistered clients, credentials shared across services "
       "or prod/non-prod, stale active credentials, unused "
       "privileged scopes, internal operations/private hosts in "
       "public contracts, route auth conflicts, deprecated auth "
       "and unknown hosts in traffic, cleartext traffic) with "
       "managed-gateway/deprecated-auth intel, snapshot "
       "differential proof (auth/scheme/rate/CORS/pagination/"
       "upload/body-limit/token/webhook/GraphQL/key regressions, "
       "sensitive/privileged field additions, new shadow and "
       "anonymous traffic), schema/auth-matrix analysis and "
       "authorized live schema/shadow checks; discovery is "
       "corpus-seeded offline, not a gateway/internet crawl, "
       "traffic aggregates are provided data (never VERIFIED), "
       "and active API probing stays in the web lane."),
    _d("saas_posture", "D4", 104, 10,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (tenant snapshots + "
       "sharing/consent activity aggregates -> tenant/app/"
       "credential graph, real base analyzer per export: "
       "anyone-link/external sharing, unrestricted guests, public "
       "invites and marketplace installs in prod tenants, "
       "broad-scope OAuth apps shared across tenants, unverified "
       "apps in prod, broad domain-wide delegation, app-credential "
       "fingerprints shared across tenants or prod/non-prod, "
       "consumer domains in critical allowlists, MFA/SSO "
       "enforcement off in prod/critical tenants, audit disabled "
       "or short-retained, DLP not enforced, retention absent "
       "(explicit fields only), admin sprawl in prod, "
       "sharing-policy drift outliers, ownerless/terminated-owner/"
       "archived-but-enabled tenants, duplicate identities, stale "
       "access reviews, unknown-tenant and guest external-share "
       "activity events) with consumer-domain/broad-scope/"
       "system-tenant intel, snapshot differential proof "
       "(anyone-link introduction, sharing/guest broadening, "
       "marketplace/OAuth/credential/allowlist regressions, "
       "MFA/SSO/audit removal, audit-retention/DLP/retention/"
       "admin/owner/archived/review regressions, new shadow "
       "activity events), M365/Workspace/Salesforce/GitHub-org/"
       "Slack tenant posture checks; discovery is corpus-seeded "
       "offline, not a tenant crawl, activity aggregates are "
       "provided data (never VERIFIED), tenants absent from "
       "supplied snapshots are invisible, MFA/SSO are export "
       "enforcement switches (IdP policy stays in identity_sso), "
       "and there is no live tenant collection."),
    _d("iac", "D4", 104, 13,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (stack snapshots + "
       "activity aggregates -> stack/secret graph, real base "
       "analyzer per export: public/unencrypted/unlocked state, "
       "hardcoded-secret, unpinned module/provider, approval/"
       "plan-review/policy/drift/auto-apply/destroy-protection/"
       "sensitive-output/insecure-default/long-lived-backend-"
       "credential/config indicators in prod, secret "
       "fingerprints shared across stacks or prod/non-prod, "
       "policy drift outliers, ownerless/terminated-owner/"
       "decommissioned-but-active stacks, duplicate "
       "identities, stale/silent critical stacks, unknown and "
       "privileged activity aggregates) with privileged-"
       "action/unpinned-source/known-source intel, snapshot "
       "differential proof, Terraform/CFN/ARM/Pulumi/Ansible "
       "parser library plus state/backend/pinning/plan checks; "
       "discovery is corpus-seeded offline, aggregates are "
       "provided data (never VERIFIED), stacks absent from "
       "supplied snapshots are invisible, secret fingerprints "
       "are hashed only, and no backend, registry or cloud is "
       "contacted."),
    _d("sast_whitebox", "D4", 104, 11,
       ("taint", "discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (repository snapshots + "
       "scan-event aggregates -> service/scan-coverage graph, real "
       "taint engine per repo: taint flows in internet-facing "
       "services, identical vulnerable files shared across "
       "services or prod/non-prod, hardcoded-secret fingerprints "
       "shared across repos, unsupported-language coverage gaps, "
       "shell-string/TLS-off findings in critical/internet "
       "services, SAST disabled or non-blocking on critical "
       "services, severity-gate drift outliers, broad/expired/"
       "unjustified suppressions, source-tree scan exclusions, "
       "absent security rulesets, ownerless/terminated-owner/"
       "archived-but-exposed services, duplicate identities, "
       "stale scans, unknown-repo/aged/suppressed-no-expiry scan "
       "events) with supported/unsupported-language and "
       "security-ruleset intel, snapshot differential proof "
       "(new/introduced taint, newly exposed tainted service, "
       "newly shared vulnerable file/secret, SAST/gate/ruleset/"
       "suppression/exclusion/owner/archived/staleness "
       "regressions, new shadow scan events), multi-language "
       "AST/taint source-to-sink analysis with sanitizer "
       "awareness plus sink-only shell-string/TLS-verify-off "
       "checks; discovery is corpus-seeded offline, not a forge "
       "crawl, scan-event aggregates are provided data (never "
       "VERIFIED), repos absent from supplied snapshots are "
       "invisible, and the POSSIBLE ceiling holds."),
    _d("network_infra", "D4", 104, 11,
       ("discovery", "differential", "intel", "graph",
        "correlation", "sim"),
       "Own offline corpus discovery (network snapshots + "
       "flow-event aggregates -> network/credential graph, real "
       "base analyzer per export: internet-exposed admin/data, "
       "any-any allow, unrestricted egress, cleartext-protocol, "
       "unauthenticated-service, segmentation-breach, prod/"
       "non-prod bridge, flat, management-plane-exposed, weak-"
       "SNMP, weak-VPN, broad-peering, sensitive-NAT-forward, "
       "firewall-disabled and default-deny-missing prod "
       "networks, end-of-life/stale firmware on critical "
       "networks, credential fingerprints shared across networks "
       "or prod/non-prod, egress-policy drift outliers, "
       "ownerless/terminated-owner/decommissioned-but-enabled "
       "networks, duplicate identities, stale access reviews, "
       "unknown-network and anonymous-admin flow events) with "
       "EOL/default-community/known-network intel, snapshot "
       "differential proof (admin/data exposure, any-any, "
       "egress, cleartext, segmentation, management, SNMP, VPN, "
       "NAT, firewall, default-deny and firmware-support "
       "regressions, peering broadening, credential newly "
       "shared, owner/archived/review regressions, new shadow "
       "flow events), reachability simulation (ordered ACL "
       "evaluation), multi-hop pivot/choke-point graph and "
       "segmentation checks on exports; discovery is "
       "corpus-seeded offline, not a network scan/crawl, "
       "flow-event aggregates are provided data (never "
       "VERIFIED), networks absent from supplied snapshots are "
       "invisible, and there is no live network probing."),
    _d("detection_soc", "D4", 104, 12,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (detection rule/sensor "
       "snapshots + alert aggregates -> system/credential/rule "
       "graph, real base analyzer per export: detection engine, "
       "alert routing, heartbeat monitoring, tamper protection, "
       "telemetry ingestion, correlation and rule-testing/CI "
       "off, short retention, high ingest lag and high drop "
       "rate in prod systems, overly-broad-rule/disabled-"
       "critical-coverage/high-false-positive/auto-close/"
       "overbroad-suppression indicators in prod systems, "
       "end-of-life sensors and silent or stale-reviewed "
       "critical systems, credential fingerprints shared "
       "across systems or prod/non-prod, rule fingerprints "
       "shared across systems, detection-policy drift "
       "outliers, ownerless/terminated-owner/decommissioned-"
       "but-enabled systems, duplicate identities, unknown-"
       "system and critical-unactioned alert aggregates) with "
       "known-system/sensor intel, snapshot differential proof "
       "(detection/routing/heartbeat/tamper/telemetry/"
       "correlation/rule-testing regressions, retention/lag/"
       "drop-rate threshold crossings, rule/alert indicators "
       "appearing, sensor support ending, credential newly "
       "shared, owner/decommissioned/review regressions, new "
       "shadow alert sources), ATT&CK coverage mapping, "
       "rule-quality and alert-tuning analysis; discovery is "
       "corpus-seeded offline, not a SIEM/sensor-fleet crawl, "
       "alert aggregates are provided data (never VERIFIED), "
       "systems absent from supplied snapshots are invisible, "
       "and there is no live SIEM/SOAR/EDR collection."),
    _d("binary_malware", "D4", 104, 16,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (binary/sample/artifact "
       "snapshots + analysis aggregates -> sample/signer "
       "graph, real base analyzer per export: unsigned/"
       "expired/revoked/weak-algorithm signing, unreviewed "
       "packer/entropy, injection/credential/downloader-exec/"
       "crypto import-table risk, RWX sections, overlay "
       "anomalies, debug/PDB leakage, ASLR/DEP/CFG absent, "
       "timestamp anomalies and analysis indicators in prod, "
       "signer/cert/hash fingerprints shared across samples "
       "or prod/non-prod, policy drift outliers, ownerless/"
       "terminated-owner/decommissioned-but-active samples, "
       "duplicate identities, stale/silent critical samples, "
       "unknown and privileged activity aggregates) with "
       "privileged-action/import-risk/packer/known-source "
       "intel, snapshot differential proof, PE/ELF/Mach-O "
       "static triage with YARA-like rule evaluation; "
       "discovery is corpus-seeded offline, aggregates are "
       "provided data (never VERIFIED), samples absent from "
       "supplied snapshots are invisible, signer/cert/hash "
       "fingerprints are hashed only, and nothing is "
       "executed, detonated or contacted over the network."),
    _d("backup_resilience", "D4", 104, 15,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (backup/vault/repository/"
       "job snapshots + backup/restore/delete activity "
       "aggregates -> backup/credential graph, real base "
       "analyzer per export: encryption disabled/weak, key "
       "colocation, immutability/WORM/Object-Lock weakness, "
       "public exposure, unrestricted sharing, isolation/"
       "3-2-1/air-gap and replication gaps, weak retention, "
       "versioning/MFA-delete off, restore testing unverified, "
       "stale/failed backups, cleartext transport, "
       "overprivileged delete authority, integrity/alerting "
       "off and config indicators in prod, credential "
       "fingerprints shared across backups or prod/non-prod, "
       "policy drift outliers, ownerless/terminated-owner/"
       "decommissioned-but-active backups, duplicate "
       "identities, stale/silent critical backups, unknown "
       "and privileged activity aggregates) with "
       "privileged-action/known-source intel, snapshot "
       "differential proof, backup/DR posture (immutability, "
       "isolation, restore-test evidence); discovery is "
       "corpus-seeded offline, aggregates are provided data "
       "(never VERIFIED), backups absent from supplied "
       "snapshots are invisible, credential fingerprints are "
       "hashed only, and nothing is backed up, restored, "
       "deleted or contacted over the network."),
    _d("ai_llm_mcp", "D4", 104, 15,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (agent/model/MCP/RAG/"
       "guardrail deployment snapshots + activity aggregates "
       "-> deployment/tool/credential graph, real base "
       "analyzer per export: guardrails/moderation/injection-"
       "defense off, auth off, auto-approve, tool allowlist "
       "off, tenant isolation off, raw prompt logging, "
       "training on user data, rate/token budgets off, "
       "trust_remote_code/pickle loading, stale model/prompt "
       "versions, privileged-tool sprawl, dangerous tools, "
       "unpinned MCP launchers, plaintext remote MCP, weak "
       "retention and config indicators in prod, secret/"
       "tool-policy fingerprints shared across deployments "
       "or prod/non-prod, policy drift outliers, ownerless/"
       "terminated-owner/decommissioned-but-active "
       "deployments, duplicate identities, stale/silent "
       "critical deployments, unknown-agent and privileged "
       "tool-call activity aggregates) with privileged-"
       "action/dangerous-tool/known-source intel, snapshot "
       "differential proof, MCP tool/server config, RAG, "
       "prompt-injection and guardrail posture; discovery is "
       "corpus-seeded offline, aggregates are provided data "
       "(never VERIFIED), deployments absent from supplied "
       "snapshots are invisible, secret/tool-policy "
       "fingerprints are hashed only, no LLM, MCP server or "
       "network is contacted, and live probing stays in the "
       "llm/mcp-target lanes."),
    _d("voip_uc", "D4", 104, 10,
       ("discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (voice-system snapshots + "
       "call/CDR aggregates -> system/trunk/credential graph, real "
       "base analyzer per export: cleartext SIP, SRTP off, "
       "anonymous calling, open registrar, unrestricted "
       "international/premium/external-forwarding dialling in prod, "
       "trunk credential fingerprints shared across systems or "
       "prod/non-prod, emergency calling missing in prod or "
       "location stale in critical systems, recording unencrypted/"
       "access unrestricted, UC guest access unrestricted and "
       "meeting passcodes off in prod, SBC management exposed, "
       "rate limiting off, STIR/SHAKEN off, cleartext provisioning "
       "in prod, transport-policy drift outliers, ownerless/"
       "terminated-owner/decommissioned-but-enabled systems, "
       "duplicate identities, stale access reviews, unknown-system "
       "and anonymous-external call events) with premium-prefix/"
       "system-trunk intel, snapshot differential proof (cleartext "
       "SIP introduction, SRTP/anonymous/open-registrar/premium/"
       "emergency/recording/passcode/management/rate-limit/"
       "STIR-SHAKEN regressions, dialling/forwarding/guest "
       "broadening, credential newly shared, owner/archived/review "
       "regressions, new shadow call events), SIP/RTP/SRTP, "
       "registrar/proxy and SBC posture, PBX dialplan/toll-fraud, "
       "voicemail and phone provisioning, Teams/Zoom/Webex UC "
       "policy and emergency calling checks; discovery is "
       "corpus-seeded offline, not a registrar/PBX crawl, call "
       "aggregates are provided data (never VERIFIED), systems "
       "absent from supplied snapshots are invisible, and it never "
       "registers, calls or probes live SIP."),
    _d("counterfactual", "D4", 104, 28,
       ("live", "discovery", "differential", "intel", "graph",
        "correlation"),
       "Own offline corpus discovery (experiment/authorization-"
       "test snapshots + activity aggregates -> experiment/"
       "identity/session graph, real spec parser + pricer per "
       "nested export: twin/negative control disabled, canary "
       "absent, rollback disabled, budget caps off, approval "
       "off, allowlist off, anonymous/stranger identities "
       "missing, write/delete without rollback reserve, "
       "residue cleanup off, pricing/baseline absent, stale "
       "experiments, identity sprawl, dangerous operation "
       "kinds, audit/kill-switch off and config indicators in "
       "prod, session/secret fingerprints shared across "
       "experiments or prod/non-prod, policy drift outliers, "
       "ownerless/terminated-owner/decommissioned-but-active "
       "experiments, duplicate identities, stale/silent "
       "critical experiments, unknown-experiment and "
       "privileged-operation activity aggregates) with "
       "privileged-action/dangerous-operation/known-source "
       "intel, snapshot differential proof, twin-calibrated "
       "counterfactual authorization experiments: universe "
       "auto-discovered from OpenAPI/captured surface and "
       "manufactured canaried (or operator spec), manufactured "
       "expected access matrix per operation kind "
       "(read/write/delete) over a disposable identity universe, "
       "exact decision-tree probe pricing with shared session "
       "calibration and measured request economy vs baselines, "
       "write/delete proofs verified by owner read-back with "
       "guaranteed rollback, patched-twin negative control "
       "gating proof tier, container+child+catalog "
       "multi-resource graph and lesson-catalog profile "
       "experiments over form-auth session identities, and "
       "delete-operation auto-discovery from empty recon "
       "(OpenAPI/REST/catalog shapes plus twin-calibrated "
       "inferred candidate); discovery is corpus-seeded "
       "offline, aggregates are provided data (never "
       "VERIFIED), experiments absent from supplied snapshots "
       "are invisible, session/secret fingerprints are hashed "
       "only, and discovery/differential contact no target or "
       "network and send no probes -- live canary proof stays "
       "behind the execution rails."),
]}


def depth_table_rows() -> List[Dict[str, Any]]:
    """README depth-table rows, in registry order, counts derived."""
    from collections import Counter

    from .check_catalog import list_checks
    from .specialist_registry import SPECIALIST_MODULES

    catalog = Counter(c.lane for c in list_checks())
    rows: List[Dict[str, Any]] = []
    for module in SPECIALIST_MODULES:
        entry = LANE_DEPTH.get(module.id)
        if entry is None:
            # A lane landed without a rating: surface it loudly in the
            # table instead of silently omitting it.
            rows.append({
                "lane": module.id, "rating": "unrated",
                "catalog_checks": catalog.get(module.id, 0),
                "gt_planted": 0, "gt_traps": 0, "features": (),
                "rationale": "No depth rating yet -- reconcile "
                             "app/lane_depth.py.",
            })
            continue
        rows.append({
            "lane": entry.lane, "rating": entry.rating,
            "catalog_checks": catalog.get(entry.lane, 0),
            "gt_planted": entry.gt_planted, "gt_traps": entry.gt_traps,
            "features": entry.features, "rationale": entry.rationale,
        })
    return rows


def format_depth_table() -> str:
    """Markdown depth table exactly as published in the README."""
    lines = [
        "| Lane | Depth | Catalog checks | GT planted | GT traps | "
        "Basis |",
        "|---|---|---:|---:|---:|---|",
    ]
    for row in depth_table_rows():
        lines.append(
            f"| `{row['lane']}` | {row['rating']} | "
            f"{row['catalog_checks']} | {row['gt_planted']} | "
            f"{row['gt_traps']} | {row['rationale']} |")
    return "\n".join(lines)
