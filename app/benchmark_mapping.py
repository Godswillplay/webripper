"""Benchmark / CWE / MITRE ATT&CK mapping for catalogued checks.

Wave 6 final audit.  Honesty rules:

* ``benchmark`` names the framework family a lane is audited against
  (CIS / OWASP / NIST / IETF / SLSA ...).  Clause numbers are never
  invented: a check is mapped to a benchmark, not to a fabricated
  control id.  Check-id prefixes refine the family where the prefix
  itself names the platform (``aws.`` -> CIS AWS Foundations, ...).
* ``cwe`` from the seed catalog always wins.  Missing CWEs are filled
  only by the conservative keyword rules below, matched on check id +
  title; checks no rule honestly covers (e.g. pure inventory or
  attack-indicator detections) stay blank rather than being stretched.
* ``attack`` (MITRE ATT&CK technique) is filled only where the check
  name describes the technique or the exact weakness it exploits.

Coverage is measurable via :func:`mapping_summary`; the guard test
(``tests/test_wave6_final_audit.py``) ratchets it.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

# Lane -> framework families (no clause numbers, by design).
LANE_FRAMEWORKS: Dict[str, Tuple[str, ...]] = {
    "cloud": ("CIS AWS/Azure/GCP Foundations Benchmarks", "NIST SP 800-53"),
    "mobile": ("OWASP MASVS",),
    "supply_chain": ("NIST SSDF", "SLSA"),
    "network_ad": ("MITRE ATT&CK", "CIS Controls"),
    "container_k8s": ("CIS Docker Benchmark", "CIS Kubernetes Benchmark",
                      "NSA/CISA Kubernetes Hardening Guide"),
    "crypto_tls": ("NIST SP 800-52", "NIST SP 800-57"),
    "forensics": ("MITRE ATT&CK", "NIST SP 800-86"),
    "iot_ot": ("NIST SP 800-82", "IEC 62443", "OWASP IoT Top 10"),
    "wireless": ("NIST SP 800-153", "CIS Controls"),
    "osint_defense": ("IETF SPF/DKIM/DMARC RFCs", "NIST SP 800-53"),
    "physical": ("CIS Controls", "NIST SP 800-53"),
    "privacy": ("GDPR", "CCPA/CPRA", "NIST Privacy Framework"),
    "web3": ("OWASP Smart Contract Top 10", "SWC Registry"),
    "database": ("CIS Database Benchmarks", "NIST SP 800-53"),
    "email_security": ("IETF SPF/DKIM/DMARC RFCs", "NIST SP 800-177"),
    "identity_sso": ("NIST SP 800-63", "OWASP ASVS"),
    "host_endpoint": ("CIS Benchmarks", "CIS Controls", "MITRE ATT&CK"),
    "cicd_pipeline": ("OWASP CI/CD Top 10", "SLSA", "NIST SSDF"),
    "api_security": ("OWASP API Security Top 10",),
    "saas_posture": ("CIS Microsoft 365/Google Workspace Benchmarks",
                     "NIST SP 800-53"),
    "iac": ("CIS Benchmarks", "NIST SP 800-53"),
    "sast_whitebox": ("OWASP ASVS", "CWE Top 25"),
    "network_infra": ("CIS Controls", "NIST SP 800-53", "MITRE ATT&CK"),
    "detection_soc": ("MITRE ATT&CK", "NIST SP 800-53"),
    "binary_malware": ("MITRE ATT&CK", "NIST SP 800-83"),
    "backup_resilience": ("NIST SP 800-34", "CIS Controls"),
    "ai_llm_mcp": ("OWASP LLM Top 10", "MITRE ATLAS"),
    "voip_uc": ("NIST SP 800-58", "IETF SIP/SRTP/STIR-SHAKEN RFCs",
                "CIS Controls"),
    "counterfactual": ("OWASP API Security Top 10", "OWASP ASVS"),
}

_PREFIX_FRAMEWORKS: Tuple[Tuple[str, str], ...] = (
    ("aws.", "CIS AWS Foundations Benchmark; NIST SP 800-53"),
    ("azure.", "CIS Azure Foundations Benchmark; NIST SP 800-53"),
    ("gcp.", "CIS GCP Foundations Benchmark; NIST SP 800-53"),
    ("k8s.", "CIS Kubernetes Benchmark"),
    ("compose.", "CIS Docker Benchmark"),
    ("netpol.", "CIS Kubernetes Benchmark"),
    ("mobile.", "OWASP MASVS"),
    ("api_security.", "OWASP API Security Top 10"),
    ("ai_llm_mcp.", "OWASP LLM Top 10; MITRE ATLAS"),
)


_MAX_ID_CHARS = 512


def _bounded_text(value: Any) -> str:
    """Coerce to a bounded string; wrong types / huge inputs stay cheap
    (the keyword rules below run ~60 regexes over this text)."""
    if not isinstance(value, str):
        return ""
    return value[:_MAX_ID_CHARS]


def benchmark_for(check_id: str, lane: str) -> str:
    check_id = _bounded_text(check_id)
    for prefix, framework in _PREFIX_FRAMEWORKS:
        if check_id.startswith(prefix):
            return framework
    return "; ".join(LANE_FRAMEWORKS.get(_bounded_text(lane), ("CWE",)))


# Ordered keyword rules: first match wins.  Patterns match the
# normalised "id title" text (lowercase, [-.] -> space).
_CWE_RULES: List[Tuple[str, str]] = [
    (r"default (credential|password|key|pin|community|ssid|device name|setup|trust center|network key|card key)|known test (key|mnemonic)|hardcoded pairing pin|static pairing|default ssid", "CWE-1392"),
    (r"empty password|blank password|nopass|no requirepass|passwd empty|empty_password", "CWE-258"),
    (r"hardcoded|mnemonic|private key|secret (in|echoed|variable plain|to untrusted)|secrets (echoed|in artifact|in cache|to untrusted)|credential in config|credentials in|token exposed|webhook exposed|bot token|client secret in|token in config|key in env|env not gitignored|unmasked variable|plaintext (password|credential)|credential plaintext|password plaintext|shadow readable|passwd hash|hash exposed|retained secret|insecure key storage|recovery key plaintext", "CWE-798"),
    (r"reentrancy|sim reentrancy", "CWE-841"),
    (r"tx origin", "CWE-291"),
    (r"signature replay", "CWE-294"),
    (r"integer overflow", "CWE-190"),
    (r"unchecked (call )?return|erc20 unchecked|transferfrom no allowance|approve race", "CWE-252"),
    (r"delegatecall", "CWE-829"),
    (r"nosql|operator injection", "CWE-943"),
    (r"regex injection", "CWE-1333"),
    (r"script injection|command injection|shell with credentials|curl pipe shell|extension os exec|privilege path os exec", "CWE-78"),
    (r"sql|query string concatenation|injection pattern|db eval|redis eval|elasticsearch query", "CWE-89"),
    (r"code injection|eval", "CWE-94"),
    (r"traversal", "CWE-22"),
    (r"redirect uri (wildcard|http)", "CWE-601"),
    (r"token (lifetime long|long lived|no expiry)|access token lifetime|refresh (reuse|rotation)|deprovisioning", "CWE-613"),
    (r"signature malleability|unsigned assertion|saml .*unsigned|authn request unsigned|jwt (alg|no verify|no alg)|smb signing|pkce (not required|plain)|assertion encryption absent|metadata no signing|weak signing", "CWE-347"),
    (r"dkim|dmarc|spf|bimi|mta sts|tls rpt", "CWE-347"),
    (r"spoof|lookalike|impersonation|phishing|bec indicators|evil twin|display name|header .*mismatch|sender mismatch|reply to mismatch|return path mismatch", "CWE-290"),
    (r"cert (expired|expiring|self signed|san|wildcard|validity|not yet|old version|eku|ku|ca|leaf)|chain |tls verify|trust all|no ca validation|no server name|eap .*no ca|insecure tls|tls cert|metadata cert|san mismatch", "CWE-295"),
    (r"weak (key|signature|serial)|cert weak|dkim weak key|weak key generation", "CWE-326"),
    (r"weak hash|hash security|fast password hash|weak password hash|password hash params|static salt|cipher md5", "CWE-328"),
    (r"weak (cipher|crypto|tls|eap|algorithm|random)|cipher |wep|tkip|legacy wpa|smbv1|ecb|static iv|insecure rng|weak randomness|weak crypto|mifare|prox 125|wiegand 26|legacy pairing|just works|sae hunting|owe transition|wpa3 transition|encryption downgrade|zwave legacy|lorawan abp|devnonce reuse|frame counter", "CWE-327"),
    (r"weak (password|psk|pin|secret|radius secret|commissioning)|password (policy|complexity|length|weak)|banned passwords|smart lockout|wps|weak eap password|no password|screen lock no password|bios .*password (absent|unset|not required)|controller default password", "CWE-521"),
    (r"mfa|legacy auth|phishing resistant|push without|sms voice|card only|uid only|rfid uid", "CWE-308"),
    (r"audit (logging|log|trail)|logging (disabled|absent|off)|log cleared|auditd|retention discovery off|alerting .*disabled|break glass unmonitored|door (forced|held) alarm|tamper alarm|chassis intrusion|auto close risk", "CWE-778"),
    (r"unencrypted|encryption (disabled|incomplete|off)|disk (protection off|suspended|encryption)|tde disabled|backup .*unencrypted|unencrypted backup|backup weak encryption|encryption key colocated|tde key colocated|backup key colocated|recovery key not escrowed|bitlocker|disk auto unlock|unencrypted volume", "CWE-311"),
    (r"cleartext|plaintext (traffic|listener|protocol|credentials|mailbox)|starttls disabled|tls disabled|no secure channel|wiegand (plaintext|unencrypted)|osdp no|unencrypted traffic|winrm http|redirect uri http|pii egress cleartext|bacnet cleartext|snmp cleartext|mqtt plaintext|auth cleartext|cleartext auth", "CWE-319"),
    (r"unpinned|unsigned (update|artifact)|artifact signing absent|signing absent|untrusted (action|package|owner|index)|dependency confusion|cache poisoning|remote include unpinned|insecure update|cleartext update|update channel", "CWE-494"),
    (r"vulnerable dependency|old component|firmware below|patch stale|old solidity|deprecated service|outdated|version banner|banner version|mail banner", "CWE-1104"),
    (r"adcs esc|dcsync|shadow credential|attack path|choke point|tiering violation|privilege (path|choke|anonymous|dangerous|database|global|grant|public|superuser|wildcard)|ownership escalation|redis acl privilege|excessive privileges|standing privileged|too many .*admin|admin (sprawl|bypass)|local admins excess|sudo nopasswd|global admin|role assignable|consent .*high privilege|service connection broad|id token write broad|permissions (write all|default permissive)|broad (scope|grants|access)|wildcard (host|scope|principal|member|write|topic)|public member|public grant|grant option|superuser|dangerous global|database all|global all", "CWE-269"),
    (r"writable|world writable|unquoted service|docker sock|privileged|host (network|namespace|root|sensitive)|dangerous capability|allow privilege escalation|security opt unconfined|seccomp|apparmor|selinux|root user|run as root|runs as root|setuid|setgid|devices|sudo writable|writable (cron|scheduled|service)|autorun user writable|udev world", "CWE-250"),
    (r"anonymous|unauthenticated|auth (disabled|bypass|not configured|cleartext)|authentication disabled|no auth|no authentication|open relay|anonymous access|access control gap|unprotected (initialize|upgrade)|uups authorize unguarded|initializer not disabled|governance no timelock|rpc (no auth|open|admin|debug|miner|personal|unlocked)|modbus (unauthenticated|writable|safety|write)|dnp3|s7 (no protection|put get)|mqtt (anonymous|no auth)|gatt .*no auth|descriptor write no auth|jenkins (anonymous|script console)|script console|auto login|guest account|screen lock (absent|disabled)|anti passback|no conditional access|report only policy|consent (unrestricted|user consent|admin consent workflow disabled)|federation any|guest access broad|cross tenant|implicit flow|public client with secret|shared runner|self hosted runner public|pwn request|persist credentials|secrets to untrusted|branch protection|required reviews|force push|codeowners|unprotected (branch|variables)|allow failure security|docker privileged ci|docker socket in ci", "CWE-862"),
    (r"weak auth|trust authentication|auth method|any idp|federation|nameid|idp initiated|saml|oidc|scim token broad|token broad scope", "CWE-287"),
    (r"firewall|netpol|segmentation|allow all (egress|ingress)|public ingress|metadata egress|sensitive port exposure|service (exposure|external ips)|ingress wildcard|bind all|wide host|wildcard host|exposed|exposure|internet exposed|admin ui|rdp exposed|ot web server|upnp|mqtt (acl|wildcard|sys topic)|acl (absent|wildcard)|public (invite|channel|sensitive|backup|ingress)|external guest|everyone mention|usb (allow|hid|mass|mtp|no allowlist)|usbguard|thunderbolt dma|boot external|legacy boot|kiosk escape|offline grant|debug interface|firmware debug|webview javascript|rpc cors|rpc vhosts|engine no jwt|oracle (spot|stale)|flashloan|slippage|deadline unprotected|governance quorum|multisig|proxy admin|storage layout|timestamp dependence|eip712|erc20 fee|selfdestruct|signature malleability|sim access control", "CWE-284"),
    (r"pii|sensitive (data|category|field|inference|query|topic|service)|childrens|geolocation|payment card|cvv|gov id|passport|iban|date of birth|profiling|fingerprinting|tracking|tracker|consent|dsar|dsr|erasure|deletion|opt out|sale share|retention|anonymis|reidentification|ad id|advertising|emotion recognition|discriminatory|inferred minor|excessive collection|policy (absent|missing|stale)|transfer no safeguard|sdk sensitive|session replay|hashed identifier|precise location|third party (cookie|tracker)|cookie|gpc|gpp|tcf|pre consent|post reject|backup retention|log retention|soft delete|chat sensitive|document metadata|email (address|pattern) exposure|employee role|internal hostname|project codename|credential (form|exfil)|sensitive field harvest|obfuscated exfil", "CWE-359"),
    (r"error leakage|pii in log|sensitive query logging|whole object passthrough|redis keys star|full table scan|slow query|graph truncated|elasticsearch role depth|masking policy|rls policy|config include unresolved|pg hba shadowed|dangerous feature|backup (credentials|deletable|excessive|file present|in webroot|no retention|restore untested|single|stale)|public backup|backup .*exposed|restore untested|airgap|321 violation|alerting monitoring|encryption disabled|key colocated", "CWE-693"),
    (r"edr|asr|gatekeeper|sip disabled|tamper protection|kernel lockdown|module signing|secure boot|tpm|pmf (disabled|optional)|bss transition|roaming without pmf|sae without pmf|mac acl|hidden ssid|dfu service|uart service|permit join|install codes|network key rotation|insecure rejoin|s2 unauthenticated|commissioning|border commissioning|nfc .*writable|anti passback|screen lock timeout|ctrl alt del|firmware .*symlink|passwd (backdoor|uid0)|root login|root remote|sudo shell|sysctl|systemd exposure|macos tcc|smb signing|sshd (agent|tcp) forwarding|jenkins agent|gitlab shared runner|persist|cache poisoning", "CWE-693"),
    (r"lsass|wdigest|cached logons|credential guard|sam restrictions|explicit credential", "CWE-522"),
    (r"sshd (password auth|root login)|password auth|root login enabled", "CWE-521"),
    (r"vrfy|expn|version disclosure|banner|discoverable|advertisement identifier|static address tracking|default device name|identity leak|eap identity", "CWE-200"),
]

_ATTACK_RULES: List[Tuple[str, str]] = [
    (r"lsass|process access lsass", "T1003.001"),
    (r"dcsync", "T1003.006"),
    (r"kerberoast|as rep|shadow credential|adcs esc", "T1558"),
    (r"password spray|auth failure burst|invalid user probing|success after failures|scanner then auth|impossible travel|rapid country|brute", "T1110"),
    (r"default (credential|password|key|pin|community)|known test|weak (password|psk)|empty password|blank password|no mfa|legacy auth|mfa|anonymous|unauthenticated|auth disabled|open relay|guest account|auto login", "T1078"),
    (r"hardcoded|secret|credential|private key|mnemonic|token exposed|webhook|shadow|passwd hash|wdigest|cached logons|sam restrictions|explicit credential|unmasked|plaintext password", "T1552"),
    (r"saas (discovery|diff).*(anyone link|external sharing|consumer domain|external share)", "T1567"),
    (r"saas (discovery|diff).*(oauth|marketplace|domain wide delegation|guest access|public invite|sso)", "T1078"),
    (r"saas (discovery|diff).*audit (log disabled|logging disabled)", "T1562.001"),
    (r"saas diff tenant became ownerless", "T1098"),
    (r"voip (discovery|diff).*(anonymous|open registrar|guest access|unknown voice system|shadow call)", "T1078"),
    (r"voip (discovery|diff).*(cleartext|provisioning cleartext|srtp)", "T1040"),
    (r"voip (discovery|diff).*credential fingerprint", "T1552"),
    (r"voip (discovery|diff).*(stir|caller)", "T1566"),
    (r"voip (discovery|diff).*rate limiting", "T1498"),
    (r"voip diff system became ownerless", "T1098"),
    (r"iot (discovery|diff).*(anonymous|unauthenticated|authentication disabled|unknown device|shadow device)", "T0859"),
    (r"iot (discovery|diff).*(cleartext|weak crypto)", "T1040"),
    (r"iot (discovery|diff).*(default credential|default snmp|credential fingerprint)", "T0812"),
    (r"iot (discovery|diff).*(unsigned|firmware support|stale firmware)", "T0857"),
    (r"iot (discovery|diff).*(internet exposed|unsegmented|segmentation|upnp|remote access)", "T0883"),
    (r"iot diff device became ownerless", "T1098"),
    (r"network (discovery|diff).*(anonymous|unauthenticated|unknown network|shadow flow)", "T1078"),
    (r"network (discovery|diff).*(cleartext|weak vpn)", "T1040"),
    (r"network (discovery|diff).*(weak snmp|credential fingerprint)", "T1078"),
    (r"network (discovery|diff).*(egress|drift outlier)", "T1048"),
    (r"network (discovery|diff).*(segmentation|bridge|flat|peering)", "T1021"),
    (r"network (discovery|diff).*(firewall disabled|default deny)", "T1562.004"),
    (r"network diff network became ownerless", "T1098"),
    (r"crypto (discovery|diff).*(unknown endpoint|shadow handshake)", "T1078"),
    (r"crypto (discovery|diff).*(eol protocol|weak cipher|forward secrecy|cleartext|compression|weak negotiated|weak dh)", "T1040"),
    (r"crypto (discovery|diff).*(key fingerprint)", "T1552"),
    (r"crypto (discovery|diff).*(expired|self signed|weak signature|weak key|san mismatch|wildcard|weak ca|chain incomplete|renegotiation|hsts)", "T1557"),
    (r"crypto diff endpoint became ownerless", "T1098"),
    (r"wireless (discovery|diff).*(unknown system|shadow client)", "T1078"),
    (r"wireless (discovery|diff).*(open network|wep|legacy wpa|weak association|pmkid|owe transition)", "T1040"),
    (r"wireless (discovery|diff).*(credential fingerprint)", "T1552"),
    (r"wireless (discovery|diff).*(evil twin|pmf|transition downgrade|eap|ca validation|server name)", "T1557"),
    (r"wireless (discovery|diff).*(wps|weak psk)", "T1110"),
    (r"wireless (discovery|diff).*(management exposed)", "T1133"),
    (r"wireless (discovery|diff).*(client isolation)", "T1021"),
    (r"wireless diff system became ownerless", "T1098"),
    (r"forensics (discovery|diff).*(log cleared)", "T1070.001"),
    (r"forensics (discovery|diff).*(credential access)", "T1003.001"),
    (r"forensics (discovery|diff).*(credential fingerprint)", "T1552"),
    (r"forensics (discovery|diff).*(persistence)", "T1547"),
    (r"forensics (discovery|diff).*(auth compromise|unknown source|shadow event)", "T1078"),
    (r"forensics (discovery|diff).*(audit logging|log forwarding|integrity chain|tamper|process logging|commandline|scriptblock|collector|silent|stale review|drift outlier)", "T1562.001"),
    (r"forensics (discovery|diff).*(artifact tampering|clock skew)", "T1070.006"),
    (r"forensics diff source became ownerless", "T1098"),
    (r"detection soc (discovery|diff).*(unknown system|shadow alert)", "T1078"),
    (r"detection soc (discovery|diff).*(credential fingerprint)", "T1552"),
    (r"detection soc (discovery|diff).*(detection engine|alert routing|heartbeat|tamper|telemetry|correlation|rule testing|broad rule|disabled critical|high fp|auto close|suppression|sensor|silent|stale review|drift outlier|drop rate|ingest lag|critical unactioned|rule fingerprint)", "T1562.001"),
    (r"detection soc diff system became ownerless", "T1098"),
    (r"cloud (discovery|diff).*(unknown account|shadow activity)", "T1078.004"),
    (r"cloud (discovery|diff).*(credential fingerprint|stale credential|key rotation|credential age)", "T1552.004"),
    (r"cloud (discovery|diff).*(public exposure|public access block|encryption by default)", "T1537"),
    (r"cloud (discovery|diff).*(external access)", "T1199"),
    (r"cloud (discovery|diff).*(weak encryption)", "T1040"),
    (r"cloud (discovery|diff).*(metadata service)", "T1552.005"),
    (r"cloud (discovery|diff).*(audit logging|config recording|silent|drift outlier|retention)", "T1562.008"),
    (r"cloud (discovery|diff).*(threat detection)", "T1562.001"),
    (r"cloud (discovery|diff).*(runtime)", "T1190"),
    (r"cloud (discovery|diff).*(duplicate account identity)", "T1036"),
    (r"cloud (discovery|diff).*(wildcard admin|admin sprawl|admin count|privileged action|mfa enforcement|policy fingerprint|stale review|review staleness|terminated owner|decommissioned)", "T1078.004"),
    (r"cloud diff account became ownerless", "T1098"),
    (r"supply chain (discovery|diff).*(unknown package|shadow activity|privileged publish)", "T1195.002"),
    (r"supply chain (discovery|diff).*(signing fingerprint|stale signing|signing credential age)", "T1552"),
    (r"supply chain (discovery|diff).*(duplicate package identity)", "T1036"),
    (r"supply chain (discovery|diff).*(support eol|support ended)", "T1190"),
    (r"supply chain (discovery|diff).*(silent|stale review|review staleness|policy drift outlier|short provenance retention|retention crossed)", "T1562.001"),
    (r"supply chain diff package became ownerless", "T1098"),
    (r"supply chain (discovery|diff)", "T1195.002"),
    (r"container k8s (discovery|diff).*(unknown workload|shadow activity|privileged deploy)", "T1611"),
    (r"container k8s (discovery|diff).*(pull secret fingerprint|stale service account token|token age)", "T1552.007"),
    (r"container k8s (discovery|diff).*(duplicate workload identity)", "T1036"),
    (r"container k8s (discovery|diff).*(eol base image|vulnerable image|registry scanning|support ended)", "T1190"),
    (r"container k8s (discovery|diff).*(silent|stale review|review staleness|policy drift outlier|short audit retention|retention crossed|audit logging|runtime monitoring)", "T1562.001"),
    (r"container k8s (discovery|diff).*(default deny)", "T1021"),
    (r"container k8s diff workload became ownerless", "T1098"),
    (r"container k8s (discovery|diff)", "T1611"),
    (r"privacy (discovery|diff).*(egress|bulk|sale share|sensitive export|transfer)", "T1048"),
    (r"privacy (discovery|diff).*(subject fingerprint|retention|reidentification|sensitive|childrens|rights|dsar|deletion)", "T1005"),
    (r"privacy (discovery|diff).*(duplicate system identity)", "T1036"),
    (r"privacy (discovery|diff).*(silent|stale review|review staleness|policy drift outlier)", "T1562.001"),
    (r"privacy diff system became ownerless", "T1098"),
    (r"privacy (discovery|diff).*(ownerless|terminated owner|decommissioned|unknown system|shadow activity)", "T1078"),
    (r"privacy (discovery|diff)", "T1119"),
    (r"web3 (discovery|diff).*(key material|key custody|admin key fingerprint|key exposure)", "T1552"),
    (r"web3 (discovery|diff).*(duplicate contract identity)", "T1036"),
    (r"web3 (discovery|diff).*(silent|stale audit|review staleness|policy drift outlier)", "T1562.001"),
    (r"web3 diff contract became ownerless", "T1098"),
    (r"web3 (discovery|diff).*(ownerless|terminated holder|decommissioned|unknown contract|shadow activity|single eoa|multisig|signature auth)", "T1078"),
    (r"web3 (discovery|diff).*(upgrade|pause mint|timelock|proxy admin|quorum|initializer|privileged)", "T1548"),
    (r"web3 (discovery|diff)", "T1190"),
    (r"database (discovery|diff).*(credential fingerprint|default credentials)", "T1552"),
    (r"database (discovery|diff).*(duplicate database identity)", "T1036"),
    (r"database (discovery|diff).*(silent|stale review|policy drift outlier|audit logging)", "T1562.001"),
    (r"database diff database became ownerless", "T1098"),
    (r"database (discovery|diff).*(ownerless|terminated owner|decommissioned|unknown database|shadow activity|public|auth disabled|admin ui)", "T1078"),
    (r"database (discovery|diff).*(superuser|grant option|dangerous feature|privileged)", "T1548"),
    (r"database (discovery|diff)", "T1190"),
    (r"iac (discovery|diff).*(secret fingerprint|hardcoded secret|long lived backend|insecure variable)", "T1552"),
    (r"iac (discovery|diff).*(duplicate stack identity)", "T1036"),
    (r"iac (discovery|diff).*(silent|stale review|policy drift outlier|drift detection|policy checks)", "T1562.001"),
    (r"iac diff stack became ownerless", "T1098"),
    (r"iac (discovery|diff).*(ownerless|terminated owner|decommissioned|unknown stack|shadow activity|state public|state became public|auto apply|apply without approval)", "T1078"),
    (r"iac (discovery|diff).*(destroy protection|privileged)", "T1548"),
    (r"iac (discovery|diff)", "T1195.002"),
    (r"binary malware (discovery|diff).*(signer fingerprint)", "T1552"),
    (r"binary malware (discovery|diff).*(duplicate sample identity)", "T1036"),
    (r"binary malware (discovery|diff).*(silent|stale review|policy drift outlier)", "T1562.001"),
    (r"binary malware diff sample became ownerless", "T1098"),
    (r"binary malware (discovery|diff).*(injection imports)", "T1055"),
    (r"binary malware (discovery|diff).*(credential access imports)", "T1003"),
    (r"binary malware (discovery|diff).*(downloader exec imports|packer entropy|overlay|analysis indicator)", "T1204"),
    (r"binary malware (discovery|diff).*(unsigned|signing|debug pdb|timestamp)", "T1036"),
    (r"binary malware (discovery|diff).*(ownerless|terminated owner|decommissioned|unknown sample|shadow activity)", "T1078"),
    (r"binary malware (discovery|diff).*(privileged)", "T1548"),
    (r"binary malware (discovery|diff)", "T1190"),
    (r"backup resilience (discovery|diff).*(credential fingerprint)", "T1552"),
    (r"backup resilience (discovery|diff).*(duplicate backup identity)", "T1036"),
    (r"backup resilience (discovery|diff).*(silent|stale review|policy drift outlier|integrity or alerting|mfa delete)", "T1562.001"),
    (r"backup resilience diff backup became ownerless", "T1098"),
    (r"backup resilience (discovery|diff).*(cleartext transport)", "T1557"),
    (r"backup resilience (discovery|diff).*(public exposure|unrestricted share|ownerless|terminated owner|decommissioned|unknown backup|shadow activity)", "T1078"),
    (r"backup resilience (discovery|diff).*(overprivileged|privileged)", "T1548"),
    (r"backup resilience (discovery|diff).*(encryption|key colocated|immutability|isolation|replication|retention|versioning|restore|stale or failed|config indicator)", "T1490"),
    (r"backup resilience (discovery|diff)", "T1490"),
    (r"ai llm mcp (discovery|diff).*(fingerprint)", "T1552"),
    (r"ai llm mcp (discovery|diff).*(duplicate deployment identity)", "T1036"),
    (r"ai llm mcp (discovery|diff).*(silent|stale review|policy drift outlier|guardrails|moderation|injection defense|review or silence)", "T1562.001"),
    (r"ai llm mcp diff deployment became ownerless", "T1098"),
    (r"ai llm mcp (discovery|diff).*(plaintext remote)", "T1557"),
    (r"ai llm mcp (discovery|diff).*(ownerless|terminated owner|decommissioned|unknown agent|shadow agent|auth disabled|auth removed|tenant isolation)", "T1078"),
    (r"ai llm mcp (discovery|diff).*(dangerous tool|privileged|auto approve|tool allowlist|unsafe model)", "T1548"),
    (r"ai llm mcp (discovery|diff)", "T1190"),
    (r"counterfactual (discovery|diff).*(fingerprint)", "T1552"),
    (r"counterfactual (discovery|diff).*(duplicate experiment identity)", "T1036"),
    (r"counterfactual (discovery|diff).*(silent|stale review|policy drift outlier|audit or kill switch|review or silence)", "T1562.001"),
    (r"counterfactual diff experiment became ownerless", "T1098"),
    (r"counterfactual (discovery|diff).*(ownerless|terminated owner|decommissioned|unknown experiment|shadow experiment|anonymous identity|stranger identity|allowlist|approval|twin control|canary)", "T1078"),
    (r"counterfactual (discovery|diff).*(dangerous operation|privileged|identity sprawl)", "T1548"),
    (r"counterfactual (discovery|diff)", "T1190"),
    (r"network ad (discovery|diff).*(dcsync|shadow credential)", "T1003.006"),
    (r"network ad (discovery|diff).*(kerberos weak|kerberoastable|roastable account)", "T1558.003"),
    (r"network ad (discovery|diff).*(unconstrained delegation)", "T1558.001"),
    (r"network ad (discovery|diff).*(asrep|as rep)", "T1558.004"),
    (r"network ad (discovery|diff).*(adcs esc)", "T1649"),
    (r"network ad (discovery|diff).*(credential fingerprint)", "T1078.002"),
    (r"network ad (discovery|diff).*(duplicate domain identity)", "T1036"),
    (r"network ad (discovery|diff).*(silent|stale review|review staleness|policy drift outlier|short audit retention|retention crossed|audit logging)", "T1562.001"),
    (r"network ad (discovery|diff).*(smb signing|ldap signing|legacy|dns zone)", "T1557.001"),
    (r"network ad diff domain became ownerless", "T1098"),
    (r"network ad (discovery|diff)", "T1078.002"),
    (r"phishing|bec|spoof|lookalike|impersonation|dmarc|spf|dkim|bimi|credential form|brand", "T1566"),
    (r"rdp exposed|winrm|vpn|remote login|root remote|ssh", "T1133"),
    (r"exposed|internet exposed|admin ui|rpc open|open network|public ingress|service exposure|bind all|injection|traversal|web scanner|web 404|scanner path|exploit", "T1190"),
    (r"autorun|scheduled task|service installed|persistence|exec then persistence", "T1547"),
    (r"powershell|script block|script injection|curl pipe", "T1059"),
    (r"log cleared|audit .*disabled|edr|asr|tamper|defense|alert auto close|suppression", "T1562.001"),
    (r"timestomp", "T1070.006"),
    (r"masquerade|double extension|ads name|unicode spoof|zero byte|lnk suspicious|prefetch", "T1036"),
    (r"privileged|docker sock|container escape|host namespace|host network|dangerous capability", "T1611"),
    (r"sudo|writable (service|cron|scheduled)|unquoted service|privilege (path|escalation)|setuid|setgid|allow privilege", "T1548"),
    (r"unpinned|untrusted|dependency confusion|cache poisoning|pwn request|supply|artifact signing|unsigned update|update channel|cicd|pipeline|runner", "T1195"),
    (r"(snapshot|backup|share).*public|public.*(snapshot|backup|share)", "T1537"),
    (r"backup|restore untested|airgap|retention|inhibit recovery", "T1490"),
    (r"exfil|pii egress|dsar export|data.*third party|sale share", "T1048"),
    (r"evil twin|cleartext|plaintext|snmp|wiegand|osdp no|no secure channel|mitm|downgrade", "T1557"),
    (r"discovery|vrfy|expn|version banner|banner|enumeration|sys topic|wildcard topic", "T1046"),
    (r"account created|privileged group change|group change|corr .*priv", "T1136"),
    (r"remote thread injection|process injection", "T1055"),
    (r"download then exec|suspicious process exec|suspicious command|suspicious location|future timestamp", "T1204"),
]


def _normalise(check_id: str, title: str) -> str:
    text = f"{_bounded_text(check_id)} {_bounded_text(title)}".lower()
    return re.sub(r"[-._/]+", " ", text)


def cwe_for(check_id: str, lane: str, title: str, seed_cwe: str = "") -> str:
    if seed_cwe and isinstance(seed_cwe, str):
        return seed_cwe[:32]
    text = _normalise(check_id, title)
    for pattern, cwe in _CWE_RULES:
        if re.search(pattern, text):
            return cwe
    return ""


def attack_for(check_id: str, lane: str, title: str) -> str:
    text = _normalise(check_id, title)
    for pattern, technique in _ATTACK_RULES:
        if re.search(pattern, text):
            return technique
    return ""


def enrich(check_id: str, lane: str, title: str,
           seed_cwe: str = "") -> Dict[str, str]:
    """Mapping fields for one catalog check (seed CWE wins)."""
    return {
        "cwe": cwe_for(check_id, lane, title, seed_cwe),
        "benchmark": benchmark_for(check_id, lane),
        "attack": attack_for(check_id, lane, title),
    }


def mapping_summary() -> Dict[str, Any]:
    """Derived mapping coverage over the whole catalog, per lane."""
    from .check_catalog import list_checks
    checks = list_checks()
    lanes: Dict[str, Any] = {}
    for lane in sorted({c.lane for c in checks}):
        lane_checks = [c for c in checks if c.lane == lane]
        lanes[lane] = {
            "checks_total": len(lane_checks),
            "cwe_mapped": sum(1 for c in lane_checks if c.cwe),
            "benchmark_mapped": sum(1 for c in lane_checks if c.benchmark),
            "attack_mapped": sum(1 for c in lane_checks if c.attack),
            "frameworks": list(LANE_FRAMEWORKS.get(lane, ())),
        }
    return {
        "checks_total": len(checks),
        "cwe_mapped": sum(1 for c in checks if c.cwe),
        "benchmark_mapped": sum(1 for c in checks if c.benchmark),
        "attack_mapped": sum(1 for c in checks if c.attack),
        "lanes": lanes,
    }
