"""
WebRipper Recon 6.5 — Data models.

Defines all dataclasses and enums shared across modules:
  - RipperSettings: crawl & scan configuration
  - ProgressEvent / EventType: real-time progress reporting
  - FileResult: per-file download result (with response headers)
  - RipReport: crawl session summary
  - Finding / Severity: individual security finding
  - ScanResult: output from a single scanner
  - AttackChain: correlated attack path across findings
  - ReconReport: full recon session output
  - ToolStatus: external tool detection status
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from . import DEFAULT_USER_AGENT, __version__
from .ledger import redact_headers, redact_url

#: Where scan output goes when the operator did not choose a directory.
#: Already the convention for automation plans and .gitignore.  An empty
#: ``output_dir`` used to mean "cwd", which mirrored every crawl into
#: ``<host>_<port>/`` dirs in whatever directory the scan was launched
#: from (66 such dirs accumulated in the repo root).
DEFAULT_OUTPUT_DIR = "webripper_output"


def resolve_output_dir(value: Any) -> str:
    """Return *value* if an output dir was actually chosen, else the default.

    ``""``/``None``/whitespace mean "not supplied" (CLI/MCP pass ``""``
    when --out-dir is omitted) and resolve to :data:`DEFAULT_OUTPUT_DIR`
    so scans never write into cwd by default.  An explicit ``"."`` is a
    deliberate choice and is preserved.
    """
    text = str(value or "").strip()
    return text if text else DEFAULT_OUTPUT_DIR


def _redact_urlish(value: Any) -> str:
    """Redact userinfo / credential query values from a URL-like string.

    Handles scheme-less authority forms (``user:pass@host:8080`` proxies)
    that urlsplit would otherwise treat as a plain path.
    """
    text = str(value or "")
    if not text:
        return ""
    if "://" not in text and "@" in text.split("/", 1)[0]:
        return redact_url("//" + text).lstrip("/")
    return redact_url(text)


def _redact_secret(value: Any) -> str:
    return "[redacted]" if str(value or "") else ""


def _redact_custom_headers(headers: Any) -> Dict[str, str]:
    out = redact_headers(headers if isinstance(headers, dict) else {})
    for key, value in list(out.items()):
        if value != "[redacted]" and str(value).strip().lower().startswith(
                ("bearer ", "basic ", "token ")):
            out[key] = "[redacted]"
    return out


# ---------------------------------------------------------------------------
# Size formatting
# ---------------------------------------------------------------------------

def _format_size(size_bytes: int) -> str:
    """Return human-readable file size string."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 ** 2:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 ** 3:
        return f"{size_bytes / 1024 ** 2:.1f} MB"
    else:
        return f"{size_bytes / 1024 ** 3:.2f} GB"


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class EventType(Enum):
    """Types of progress events emitted by the ripper engine."""
    PHASE_CHANGE = "phase_change"
    FILE_DOWNLOADED = "file_downloaded"
    FILE_FAILED = "file_failed"
    LOG = "log"
    COMPLETE = "complete"
    CANCELLED = "cancelled"
    SCAN_PROGRESS = "scan_progress"
    SCAN_FINDING = "scan_finding"
    SCAN_COMPLETE = "scan_complete"
    TOOL_PROGRESS = "tool_progress"
    TOOL_COMPLETE = "tool_complete"
    CORRELATION_COMPLETE = "correlation_complete"


class Severity(Enum):
    """Finding severity levels, ordered from most to least critical."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def weight(self) -> int:
        """Numeric weight for scoring."""
        return {
            "CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 3, "INFO": 0,
        }[self.value]

    def __lt__(self, other: Any) -> bool:
        if isinstance(other, Severity):
            return self.weight < other.weight
        return NotImplemented

    def __le__(self, other: Any) -> bool:
        if isinstance(other, Severity):
            return self.weight <= other.weight
        return NotImplemented

    def __gt__(self, other: Any) -> bool:
        if isinstance(other, Severity):
            return self.weight > other.weight
        return NotImplemented

    def __ge__(self, other: Any) -> bool:
        if isinstance(other, Severity):
            return self.weight >= other.weight
        return NotImplemented


class Confidence(str, Enum):
    """Finding confidence levels — how certain we are this is real."""
    VERIFIED = "VERIFIED"    # Payload sent and response proves the vulnerability
    LIKELY = "LIKELY"        # Strong signal from active probing (e.g., specific error)
    POSSIBLE = "POSSIBLE"    # Heuristic or pattern match, may be false positive
    INFO = "INFO"            # Informational, not a vulnerability


class FindingTier(str, Enum):
    """How a finding is backed. Orthogonal to confidence: proof is a
    feature, not a limiter -- the receipt gate applies only to
    proof-gated VERIFIED claims, never to other tiers."""
    PROOF_GATED = "proof-gated"
    OBSERVED = "observed"
    SIMULATED = "simulated"
    OPERATOR_CONFIRMED = "operator-confirmed"


class ScanProfile(Enum):
    """Scan depth profiles."""
    QUICK = "quick"         # Built-in scanners only, no port scan
    STANDARD = "standard"   # Built-in + port scan + tools if found
    AGGRESSIVE = "aggressive"  # Everything, full wordlists, all tools


# ---------------------------------------------------------------------------
# Crawl settings
# ---------------------------------------------------------------------------

@dataclass
class RipperSettings:
    """Configuration for a crawl + scan session."""
    url: str = ""
    # Empty is normalized to DEFAULT_OUTPUT_DIR in __post_init__: scans
    # must not mirror output into cwd/repo root by default.
    output_dir: str = DEFAULT_OUTPUT_DIR

    # Crawl behavior
    same_origin_only: bool = True
    include_external: bool = False
    # Base-path scope containment: a directory-like target path
    # (http://host/app/) scopes probing/crawling to that subtree
    # instead of the origin root (see app.scope_path).
    scope_path_containment: bool = True
    max_files: int = 1000
    timeout: int = 30
    delay: float = 0.0
    rate_limit_delay: Optional[float] = None
    dynamic_capture: bool = True

    # Recursive crawling
    depth: int = 1              # 1 = single page, 2+ = follow links
    workers: int = 3            # concurrent download workers
    respect_robots: bool = False
    max_pages_per_pattern: int = 0       # 0 = unlimited; >0 caps pages per normalized path pattern
    suppress_duplicate_content: bool = False  # suppress crawled pages with duplicate body hashes

    # Resumable sessions
    session_db: str = ""        # SQLite path for resumable scan state
    session_id: str = ""        # Explicit session identifier (optional)
    resume_session: bool = False  # Resume interrupted scan from session_db

    # Skill packs
    skill_packs_dir: str = ""   # Directory containing markdown skill packs
    auto_skills: bool = False   # Automatically enable scanners suggested by matched packs

    # Network
    proxy: str = ""             # e.g. http://127.0.0.1:8080 for Burp
    custom_headers: Dict[str, str] = field(default_factory=dict)
    custom_cookies: str = ""
    user_agent: str = DEFAULT_USER_AGENT

    # Authentication
    auth_cookie: str = ""       # Cookie header value for authenticated scanning
    auth_token: str = ""        # Bearer token for authenticated scanning
    auth_context_name: str = "" # Named auth context tag applied to findings
    auth_contexts_file: str = ""  # Optional YAML/JSON file with named auth contexts
    auth_probe_url: str = ""    # Optional session-validity probe URL
    auth_probe_marker: str = "" # Optional expected substring in probe response
    browser_session_file: str = ""  # Exported browser session JSON (cookie-editor etc.)
    renderer_dir: str = ""      # Write disclosure/issue/CSV renderer drafts here
    renderer_formats: str = ""  # Comma list: hackerone,csv,github,jira (default all)

    # Auth/session depth scanner (opt-in; active probes require authorized=True)
    scan_auth_session: bool = False
    # Cold auth-flow bootstrap (disposable accounts; authorized + lane opt-in)
    scan_auth_flow: bool = True
    auth_flow_explicit: bool = False   # --auth-flow given: bootstrap without a lane
    auto_auth_flow: bool = False       # disposable identities were bootstrapped
    auto_auth_register_url: str = ""
    auto_auth_login_url: str = ""
    auto_auth_profile_url: str = ""
    auto_auth_register_params: List[str] = field(default_factory=list)
    auto_auth_login_params: List[str] = field(default_factory=list)
    auto_auth_a_username: str = ""     # disposable creds: never serialized
    auto_auth_a_password: str = ""
    auto_auth_b_username: str = ""
    auto_auth_b_password: str = ""
    auto_auth_victim_username: str = ""  # disposable pw-change victim
    auto_auth_victim_password: str = ""
    auth_test_disposable: bool = False   # auth_test_* is disposable, not operator's
    auth_login_url: str = ""
    auth_logout_url: str = ""
    auth_reset_url: str = ""
    auth_reset_confirm_url: str = ""
    auth_mfa_url: str = ""
    auth_timing_url: str = ""
    auth_test_username: str = ""
    auth_test_password: str = ""        # never serialized in to_dict
    auth_mfa_pending_cookie: str = ""   # never serialized in to_dict
    auth_mfa_pending_token: str = ""    # never serialized in to_dict
    auth_timing_samples: int = 8
    auth_timing_min_delta_ms: float = 40.0

    # Dual-identity differential scanning (BOLA/IDOR & BFLA)
    identity_a_cookie: str = ""
    identity_a_token: str = ""
    identity_b_cookie: str = ""
    identity_b_token: str = ""
    identity_a_tenant_marker: str = ""
    identity_b_tenant_marker: str = ""

    # Multi-target
    multi_targets: List[str] = field(default_factory=list)  # additional URLs

    # Scanner toggles (built-in)
    scan_secrets: bool = True
    scan_headers: bool = True
    scan_tech: bool = True
    scan_endpoints: bool = True
    scan_paths: bool = True
    scan_cors: bool = True
    scan_access: bool = True   # forwarding-header trust / SSRF canary
    scan_cold_proof: bool = True  # bounded unauthenticated cold proofs
    scan_business_logic: bool = False  # coupon/negative-value/mass-assignment (state-changing, opt-in)
    scan_javascript: bool = True
    scan_client_discovery: bool = True  # SPA routes/API/flags/keys from JS + source maps
    scan_spa_catalog: bool = True  # authenticated SPA catalog/menu enumeration
    noise_profile: str = "normal"       # quiet / normal / loud pacing preset
    ua_rotation: bool = False           # rotate User-Agent (off by default)
    approval_policy: str = ""           # e.g. "active-probe=ask,state-changing=deny"
    approval_decider: str = "operator"  # name recorded on approval decisions
    import_files: List[str] = field(default_factory=list)  # HAR / raw-request files
    scan_forms: bool = True
    scan_tls: bool = True
    scan_cookies: bool = True
    scan_subdomains: bool = True
    scan_ports: bool = True
    scan_waf: bool = True
    scan_dns: bool = True
    scan_emails: bool = True
    scan_screenshots: bool = True
    scan_github_dork: bool = True
    scan_vulns: bool = True       # active vulnerability testing (XSS/SQLi/SSRF/LFI)
    scan_cves: bool = True        # CVE mapping for detected libraries
    scan_supply_chain: bool = False  # Supply-chain audit (dependency confusion, lockfiles, SBOM)
    supply_chain_dir: str = ""    # Opt-in local directory for offline supply-chain analysis
    supply_chain_sbom_format: str = ""  # cyclonedx / spdx / both
    supply_chain_sbom_out: str = ""     # Output path for generated SBOM JSON
    supply_chain_registry_catalog: str = ""  # Optional local public-registry catalog JSON
    supply_chain_advisory_feed: str = ""     # Optional local offline advisory feed JSON
    supply_chain_source_dir: str = ""   # Optional source tree for reachability triage
    supply_chain_metadata: str = ""     # Optional package-metadata/provenance JSON file
    scan_scenarios: bool = True   # Real-world bug bounty scenario intelligence
    scan_bola: bool = False       # Dual-identity differential BOLA/IDOR and BFLA (requires auth credentials)
    scan_llmapp: bool = False     # AI/LLM prompt injection canary scanner (active module)
    scan_mcptarget: bool = False  # Model Context Protocol target auditor (requires opt-in)
    scan_graphql: bool = False    # GraphQL schema & authorization auditor (active module)
    scan_api_security: bool = False  # API excessive-data/rate-limit/RegexDoS checks (opt-in; active probes need authorized or identity pair)
    scan_jwt: bool = True         # JWT decode/weak-secret offline; alg=none replay needs authorized
    scan_oauth: bool = True       # OAuth/OIDC config checks; redirect probe needs authorized
    engagement_memory: bool = True  # per-target SQLite run memory + diff (CLI)
    engagement_db_path: str = ""    # override engagement DB path
    template_dir: str = ""        # Directory of YAML HTTP check templates
    template_corpus: bool = False  # Run the built-in original template corpus
    template_tags: str = ""       # Comma-separated template tag filter
    template_severity: str = ""   # Comma-separated template severity filter
    template_kev_only: bool = False  # Filter templates to local CISA KEV CVE IDs
    template_budget: int = 500    # Max HTTP requests for template checks (covers the 192-template corpus; truncation warns loudly)
    template_clustering: bool = True   # Dedupe identical safe template requests
    template_calibration: bool = True  # Random-path host baseline vs soft-404s
    whitebox_source_dir: str = ""  # Opt-in local source tree for white-box lane
    mobile_artifact: str = ""      # Opt-in Android/iOS app package, dir, or config file
    container_k8s_dir: str = ""    # Opt-in local dir/file: Dockerfile/compose/K8s/image-config audit
    forensics_paths: List[str] = field(default_factory=list)  # Provided logs/events/listings for forensics/IR lane
    iot_ot_paths: List[str] = field(default_factory=list)  # Provided firmware/config/MQTT/OT/UPnP artifacts for IoT/OT lane
    wireless_paths: List[str] = field(default_factory=list)   # Provided Wi-Fi/BT/Zigbee captures, configs, exports for wireless/RF lane
    osint_defense_paths: List[str] = field(default_factory=list)  # Provided artifacts for OSINT/social-eng defense lane
    osint_owned_domains: List[str] = field(default_factory=list)  # Owned domains for lookalike/impersonation scoring
    physical_paths: List[str] = field(default_factory=list)  # Provided physical/hardware exports (badge/USB/BIOS/disk/endpoint)
    privacy_paths: List[str] = field(default_factory=list)   # Provided datasets/pages/policies for privacy/compliance lane
    web3_paths: List[str] = field(default_factory=list)      # Provided contract source/wallet config/RPC config for Web3 lane
    database_paths: List[str] = field(default_factory=list)  # Provided DB config/scan/query-log/backup data (offline)
    email_security_paths: List[str] = field(default_factory=list)  # Provided mail/chat config, DNS records, headers/messages for email/messaging lane
    cloud_paths: List[str] = field(default_factory=list)     # Provided cloud posture JSON/YAML or snapshot/IaC dirs (offline)
    network_ad_paths: List[str] = field(default_factory=list)  # Provided SMB/LDAP/Kerberos/AD/DNS exports (offline)
    crypto_tls_paths: List[str] = field(default_factory=list)  # Provided certs/TLS posture/config/source (offline)
    identity_sso_paths: List[str] = field(default_factory=list)  # Provided IdP/SAML/OIDC/SCIM exports (offline)
    host_endpoint_paths: List[str] = field(default_factory=list)  # Provided host/EDR posture exports (offline)
    cicd_pipeline_paths: List[str] = field(default_factory=list)  # Provided pipeline definitions/exports (offline)
    api_security_paths: List[str] = field(default_factory=list)  # Provided API schema/auth-matrix/config (offline)
    saas_posture_paths: List[str] = field(default_factory=list)  # Provided SaaS admin exports (offline)
    iac_paths: List[str] = field(default_factory=list)           # Provided IaC definitions/state/plans (offline)
    sast_whitebox_paths: List[str] = field(default_factory=list)  # Provided source files/dirs for SAST taint analysis (offline)
    include_test_fixtures: bool = False  # Opt-in: scan tests/fixtures/benchmarks trees in sast/privacy/supply (tagged fixture, excluded from headline by default)
    network_infra_paths: List[str] = field(default_factory=list) # Provided network scan/config/ACL exports (offline)
    detection_soc_paths: List[str] = field(default_factory=list) # Provided detection rules/alerts/SOC configs (offline)
    binary_malware_paths: List[str] = field(default_factory=list) # Provided binaries / .yar rules for static triage (never executes)
    backup_resilience_paths: List[str] = field(default_factory=list)  # Provided backup/DR/resilience configs (offline)
    ai_llm_mcp_paths: List[str] = field(default_factory=list)     # Provided AI/LLM/MCP configs/transcripts (offline)
    voip_uc_paths: List[str] = field(default_factory=list)        # Provided VoIP/UC SIP/SBC/PBX/UC configs (offline)
    cloud_ciem_paths: List[str] = field(default_factory=list)    # Provided cloud IAM exports for CIEM graph (offline)
    container_image_paths: List[str] = field(default_factory=list)  # Provided image/OCI/RBAC exports (offline)
    candidate_fail_on_incomplete: bool = True  # CI exit 6 when queue incomplete
    authorized: bool = False      # Explicit authorization scope for active verification modules
    mode: str = "scanner"         # scanner / redteam / audit / simulate
    redteam: bool = False         # opt-in red-team module pack (needs authorized + approval)
    universal_input_file: str = ""  # JSON: access_context/network_graph/network/logs
    snapshot_dir: str = ""        # provided filesystem snapshot for audit lanes
    scope_hosts: str = ""         # comma-separated in-scope hosts for universal lanes
    audit_log_path: str = ""      # append-only audit log JSONL path
    kill_switch_file: str = ""    # presence engages the kill switch
    kill_switch: bool = False     # engage kill switch immediately
    beacon_count: int = 5
    beacon_interval: float = 0.05
    beacon_jitter: float = 0.0
    evasion_payload: str = ""
    evasion_target_url: str = ""  # operator's own fixture for evasion testing
    # Live-execution red-team core (allowlist + dry-run default)
    live_redteam: bool = False    # enable live lanes (needs redteam+authorized+allowlist)
    live_execute: bool = False    # False = dry-run plan only (default)
    live_cleanup: bool = False    # roll back registered live actions
    live_allowlist: str = ""      # hosts/CIDRs/filesystem roots allowed for live actions
    live_root: str = ""           # allowlisted filesystem root (fixture/home)
    live_actions: str = ""        # comma list: session,privesc,credentials,persistence,lateral,c2,evasion
    live_session_type: str = "local"  # local / ssh / winrm
    live_host: str = ""           # allowlisted SSH/WinRM/lateral host
    live_user: str = ""
    live_ssh_port: int = 22
    live_ssh_key: str = ""
    live_command: str = ""        # session / C2 task command
    live_persistence_types: str = ""  # cron,systemd-user,shell-rc,authorized-keys
    live_persistence_command: str = ""
    live_public_key: str = ""
    live_cleanup_registry: str = ""   # JSON registry of inverse operations
    live_recording_path: str = ""     # session recording JSONL
    live_c2_host: str = "127.0.0.1"
    live_c2_port: int = 0
    live_c2_agent_id: str = "lab-agent"
    # Authorized live specialist checks (cloud/mobile/container): read-only
    # GETs, dry-run unless live_execute, allowlist+authorized+approval gated
    live_cloud_targets: List[str] = field(default_factory=list)
    live_mobile_targets: List[str] = field(default_factory=list)
    live_container_targets: List[str] = field(default_factory=list)
    live_email_targets: List[str] = field(default_factory=list)
    live_smtp_targets: List[str] = field(default_factory=list)
    live_osint_targets: List[str] = field(default_factory=list)
    live_ct_endpoint: str = ""
    live_crypto_tls_targets: List[str] = field(default_factory=list)
    live_identity_sso_targets: List[str] = field(default_factory=list)
    live_api_security_targets: List[str] = field(default_factory=list)
    live_c2_token: str = ""       # never serialized in to_dict
    enable_dedup: bool = True     # SimHash clustering and submission quality guard
    feedback_profile: str = ""    # Local feedback profile name (suppression & downranking)
    hypothesis_planner_enabled: bool = True   # deterministic hypothesis ledger + planner
    hypothesis_max: int = 250                 # cap on tracked hypotheses
    hypothesis_request_budget: int = 0        # 0 = unlimited planned requests
    hypothesis_time_budget_seconds: float = 0.0  # 0 = unlimited planner time
    enable_llm_hypothesis_proposer: bool = False  # model may propose, never judge
    voi_planner_enabled: bool = False         # Wave56: price hypotheses by expected verified/request, Bayesian family posteriors, marginal-value stop (opt-in until real-target A/B earns default-on)
    voi_marginal_threshold: float = 0.0015    # stop selecting below this expected verified value per request
    budget_discovery_requests: int = 0  # hard discovery sub-cap (0 = global cap only)
    chain_executor: bool = False     # stateful creds->login->authz chain (dry-run default)
    chain_execute: bool = False      # actually execute chain steps (needs authorized+allowlist)
    counterfactual: bool = False     # twin-calibrated counterfactual authz experiments (dry-run default)
    counterfactual_execute: bool = False  # execute probes (needs authorized+allowlist+approval)
    counterfactual_spec: str = ""    # JSON spec file: disposable identity universe (no credentials)
    counterfactual_spec_json: str = ""  # inline JSON spec (MCP; never serialized with canaries)
    counterfactual_budget: int = 24  # base probe budget; auto lane scales to priced need up to ceiling (sub-default = hard cap)
    counterfactual_budget_ceiling: int = 96  # hard ceiling for adaptive budget scaling (pin = budget for flat cap)
    counterfactual_budget_explicit: bool = False  # operator set the budget: hard cap, no adaptive scaling
    counterfactual_severity_probe: bool = True  # after stranger-confirmed, probe anon to split severity
    counterfactual_auto: bool = True  # no spec: auto-discover universe from OpenAPI/captured surface
    counterfactual_max_resources: int = 2  # owned-object resources modelled/manufactured per run
    counterfactual_live_recon: bool = True  # captured surface insufficient: walk live shell/JS/catalog/OpenAPI inside budget+rails
    counterfactual_corpus_paths: List[str] = field(default_factory=list)  # Wave40 offline experiment-snapshot corpus/bundle JSON files (provided data, never VERIFIED)
    steering_file: str = ""          # MCP/operator steering directives JSON (tighten-only)
    specialist_orchestration_enabled: bool = True  # lane dispatch from hypotheses
    specialist_lane_budgets: str = ""  # e.g. "auth=100,api=50" planned requests
    graph_db_path: str = ""       # SQLite asset/exploration graph (empty = in-memory)
    lease_db_path: str = ""       # SQLite leased work queue (empty = in-memory)
    lease_seconds: float = 300.0  # objective lease duration / heartbeat window
    active_scanners: List[str] = field(default_factory=list)  # explicit scanner whitelist
    wordlist_path: str = ""     # custom wordlist override
    seeded_perf_cache: bool = True  # seeded --urls: shared crawl/surface/candidate caches

    # Scan profile
    profile: str = "standard"   # quick / standard / aggressive

    # External tools
    use_external_tools: bool = True  # run detected tools
    enable_zap: bool = True          # OWASP ZAP passive proxy inspection
    tool_timeout: int = 120          # timeout for external tools (seconds)

    # Local AI settings
    enable_ai: bool = False
    ai_model: str = "dolphin3-cyber:8b"
    ai_endpoint: str = "http://127.0.0.1:11434"

    def __post_init__(self) -> None:
        self.output_dir = resolve_output_dir(self.output_dir)
        if self.counterfactual_budget != 24:
            # Any non-default budget was operator-set (CLI/MCP also
            # flag an explicit default value): hard cap.
            self.counterfactual_budget_explicit = True
        if self.rate_limit_delay is not None:
            self.delay = self.rate_limit_delay
        elif self.delay:
            self.rate_limit_delay = self.delay
        # Noise profile only tightens delay/workers; operator limits win.
        from .noise import apply_noise_profile
        apply_noise_profile(self)
        # Validate approval policy eagerly so typos fail at startup.
        from .approvals import parse_approval_policy
        parse_approval_policy(self.approval_policy)

    def to_dict(self) -> dict:
        return {
            "url": _redact_urlish(self.url),
            "output_dir": self.output_dir,
            "same_origin_only": self.same_origin_only,
            "include_external": self.include_external,
            "scope_path_containment": self.scope_path_containment,
            "max_files": self.max_files,
            "timeout": self.timeout,
            "delay": self.delay,
            "dynamic_capture": self.dynamic_capture,
            "depth": self.depth,
            "workers": self.workers,
            "respect_robots": self.respect_robots,
            "max_pages_per_pattern": self.max_pages_per_pattern,
            "suppress_duplicate_content": self.suppress_duplicate_content,
            "session_db": self.session_db,
            "session_id": self.session_id,
            "resume_session": self.resume_session,
            "skill_packs_dir": self.skill_packs_dir,
            "auto_skills": self.auto_skills,
            "auth_context_name": self.auth_context_name,
            "auth_contexts_file": self.auth_contexts_file,
            "auth_probe_url": _redact_urlish(self.auth_probe_url),
            "auth_probe_marker": self.auth_probe_marker,
            "browser_session_file": self.browser_session_file,
            "renderer_dir": self.renderer_dir,
            "renderer_formats": self.renderer_formats,
            "proxy": _redact_urlish(self.proxy),
            "custom_headers": _redact_custom_headers(self.custom_headers),
            "user_agent": self.user_agent,
            "profile": self.profile,
            "use_external_tools": self.use_external_tools,
            "enable_zap": self.enable_zap,
            "scan_secrets": self.scan_secrets,
            "scan_headers": self.scan_headers,
            "scan_tech": self.scan_tech,
            "scan_endpoints": self.scan_endpoints,
            "scan_paths": self.scan_paths,
            "scan_cors": self.scan_cors,
            "scan_access": self.scan_access,
            "scan_business_logic": self.scan_business_logic,
            "scan_javascript": self.scan_javascript,
            "scan_client_discovery": self.scan_client_discovery,
            "scan_spa_catalog": self.scan_spa_catalog,
            "noise_profile": self.noise_profile,
            "ua_rotation": self.ua_rotation,
            "approval_policy": self.approval_policy,
            "approval_decider": self.approval_decider,
            "import_files": list(self.import_files),
            "scan_forms": self.scan_forms,
            "scan_tls": self.scan_tls,
            "scan_cookies": self.scan_cookies,
            "scan_subdomains": self.scan_subdomains,
            "scan_ports": self.scan_ports,
            "scan_waf": self.scan_waf,
            "scan_dns": self.scan_dns,
            "scan_emails": self.scan_emails,
            "scan_screenshots": self.scan_screenshots,
            "scan_github_dork": self.scan_github_dork,
            "scan_vulns": self.scan_vulns,
            "scan_cves": self.scan_cves,
            "scan_supply_chain": self.scan_supply_chain,
            "supply_chain_dir": self.supply_chain_dir,
            "supply_chain_sbom_format": self.supply_chain_sbom_format,
            "supply_chain_sbom_out": self.supply_chain_sbom_out,
            "supply_chain_registry_catalog": self.supply_chain_registry_catalog,
            "supply_chain_advisory_feed": self.supply_chain_advisory_feed,
            "supply_chain_source_dir": self.supply_chain_source_dir,
            "supply_chain_metadata": self.supply_chain_metadata,
            "scan_scenarios": self.scan_scenarios,
            "scan_bola": self.scan_bola,
            "scan_llmapp": self.scan_llmapp,
            "scan_mcptarget": self.scan_mcptarget,
            "scan_graphql": self.scan_graphql,
            "scan_api_security": self.scan_api_security,
            "scan_jwt": self.scan_jwt,
            "scan_oauth": self.scan_oauth,
            "scan_auth_session": self.scan_auth_session,
            "auth_login_url": _redact_urlish(self.auth_login_url),
            "auth_logout_url": _redact_urlish(self.auth_logout_url),
            "auth_reset_url": _redact_urlish(self.auth_reset_url),
            "auth_reset_confirm_url": _redact_urlish(self.auth_reset_confirm_url),
            "auth_mfa_url": _redact_urlish(self.auth_mfa_url),
            "auth_timing_url": _redact_urlish(self.auth_timing_url),
            "auth_test_username": self.auth_test_username,
            "scan_auth_flow": self.scan_auth_flow,
            "auto_auth_flow": self.auto_auth_flow,
            "auth_timing_samples": self.auth_timing_samples,
            "auth_timing_min_delta_ms": self.auth_timing_min_delta_ms,
            "engagement_memory": self.engagement_memory,
            "template_dir": self.template_dir,
            "template_corpus": self.template_corpus,
            "template_tags": self.template_tags,
            "template_severity": self.template_severity,
            "template_kev_only": self.template_kev_only,
            "template_budget": self.template_budget,
            "template_clustering": self.template_clustering,
            "template_calibration": self.template_calibration,
            "whitebox_source_dir": self.whitebox_source_dir,
            "mobile_artifact": self.mobile_artifact,
            "container_k8s_dir": self.container_k8s_dir,
            "forensics_paths": list(self.forensics_paths),
            "iot_ot_paths": list(self.iot_ot_paths),
            "wireless_paths": list(self.wireless_paths),
            "osint_defense_paths": list(self.osint_defense_paths),
            "osint_owned_domains": list(self.osint_owned_domains),
            "physical_paths": list(self.physical_paths),
            "privacy_paths": list(self.privacy_paths),
            "web3_paths": list(self.web3_paths),
            "database_paths": list(self.database_paths),
            "email_security_paths": list(self.email_security_paths),
            "cloud_paths": list(self.cloud_paths),
            "network_ad_paths": list(self.network_ad_paths),
            "crypto_tls_paths": list(self.crypto_tls_paths),
            "identity_sso_paths": list(self.identity_sso_paths),
            "host_endpoint_paths": list(self.host_endpoint_paths),
            "cicd_pipeline_paths": list(self.cicd_pipeline_paths),
            "api_security_paths": list(self.api_security_paths),
            "saas_posture_paths": list(self.saas_posture_paths),
            "iac_paths": list(self.iac_paths),
            "sast_whitebox_paths": list(self.sast_whitebox_paths),
            "include_test_fixtures": self.include_test_fixtures,
            "network_infra_paths": list(self.network_infra_paths),
            "detection_soc_paths": list(self.detection_soc_paths),
            "binary_malware_paths": list(self.binary_malware_paths),
            "backup_resilience_paths": list(self.backup_resilience_paths),
            "ai_llm_mcp_paths": list(self.ai_llm_mcp_paths),
            "voip_uc_paths": list(self.voip_uc_paths),
            "cloud_ciem_paths": list(self.cloud_ciem_paths),
            "container_image_paths": list(self.container_image_paths),
            "candidate_fail_on_incomplete": self.candidate_fail_on_incomplete,
            "authorized": self.authorized,
            "mode": self.mode,
            "redteam": self.redteam,
            "universal_input_file": self.universal_input_file,
            "snapshot_dir": self.snapshot_dir,
            "scope_hosts": self.scope_hosts,
            "audit_log_path": self.audit_log_path,
            "kill_switch_file": self.kill_switch_file,
            "kill_switch": self.kill_switch,
            "live_redteam": self.live_redteam,
            "live_execute": self.live_execute,
            "live_cleanup": self.live_cleanup,
            "live_allowlist": self.live_allowlist,
            "live_root": self.live_root,
            "live_actions": self.live_actions,
            "live_session_type": self.live_session_type,
            "live_host": self.live_host,
            "live_user": self.live_user,
            "live_ssh_port": self.live_ssh_port,
            "live_ssh_key": self.live_ssh_key,
            "live_command": self.live_command,
            "live_persistence_types": self.live_persistence_types,
            "live_persistence_command": self.live_persistence_command,
            "live_cleanup_registry": self.live_cleanup_registry,
            "live_recording_path": self.live_recording_path,
            "live_c2_host": self.live_c2_host,
            "live_c2_port": self.live_c2_port,
            "live_c2_agent_id": self.live_c2_agent_id,
            "live_cloud_targets": [_redact_urlish(u)
                                   for u in self.live_cloud_targets],
            "live_mobile_targets": [_redact_urlish(u)
                                    for u in self.live_mobile_targets],
            "live_container_targets": [_redact_urlish(u)
                                       for u in self.live_container_targets],
            "live_email_targets": list(self.live_email_targets),
            "live_smtp_targets": [_redact_urlish(u)
                                  for u in self.live_smtp_targets],
            "live_osint_targets": list(self.live_osint_targets),
            "live_ct_endpoint": _redact_urlish(self.live_ct_endpoint),
            "live_crypto_tls_targets": [_redact_urlish(u)
                                        for u in self.live_crypto_tls_targets],
            "live_identity_sso_targets": [_redact_urlish(u)
                                          for u in self.live_identity_sso_targets],
            "live_api_security_targets": [_redact_urlish(u)
                                          for u in self.live_api_security_targets],
            "enable_dedup": self.enable_dedup,
            "feedback_profile": self.feedback_profile,
            "hypothesis_planner_enabled": self.hypothesis_planner_enabled,
            "hypothesis_max": self.hypothesis_max,
            "hypothesis_request_budget": self.hypothesis_request_budget,
            "hypothesis_time_budget_seconds": self.hypothesis_time_budget_seconds,
            "enable_llm_hypothesis_proposer": self.enable_llm_hypothesis_proposer,
            "voi_planner_enabled": self.voi_planner_enabled,
            "voi_marginal_threshold": self.voi_marginal_threshold,
            "budget_discovery_requests": self.budget_discovery_requests,
            "seeded_perf_cache": self.seeded_perf_cache,
            "chain_executor": self.chain_executor,
            "chain_execute": self.chain_execute,
            "counterfactual": self.counterfactual,
            "counterfactual_execute": self.counterfactual_execute,
            "counterfactual_spec": self.counterfactual_spec,
            "counterfactual_budget": self.counterfactual_budget,
            "counterfactual_budget_ceiling": self.counterfactual_budget_ceiling,
            "counterfactual_budget_explicit": self.counterfactual_budget_explicit,
            "counterfactual_severity_probe": self.counterfactual_severity_probe,
            "counterfactual_auto": self.counterfactual_auto,
            "counterfactual_max_resources": self.counterfactual_max_resources,
            "counterfactual_live_recon": self.counterfactual_live_recon,
            "counterfactual_corpus_paths": list(self.counterfactual_corpus_paths),
            "steering_file": self.steering_file,
            "specialist_orchestration_enabled": self.specialist_orchestration_enabled,
            "specialist_lane_budgets": self.specialist_lane_budgets,
            "graph_db_path": self.graph_db_path,
            "lease_db_path": self.lease_db_path,
            "lease_seconds": self.lease_seconds,
            "identity_a_cookie": _redact_secret(self.identity_a_cookie),
            "identity_a_token": _redact_secret(self.identity_a_token),
            "identity_b_cookie": _redact_secret(self.identity_b_cookie),
            "identity_b_token": _redact_secret(self.identity_b_token),
            "identity_a_tenant_marker": self.identity_a_tenant_marker,
            "identity_b_tenant_marker": self.identity_b_tenant_marker,
            "active_scanners": self.active_scanners,
            "auth_cookie": _redact_secret(self.auth_cookie),
            "auth_token": _redact_secret(self.auth_token),
            "custom_cookies": _redact_secret(self.custom_cookies),
            "wordlist_path": self.wordlist_path,
            "tool_timeout": self.tool_timeout,
            "multi_targets": [_redact_urlish(u) for u in self.multi_targets],
            "enable_ai": self.enable_ai,
            "ai_model": self.ai_model,
            "ai_endpoint": _redact_urlish(self.ai_endpoint),
        }


# ---------------------------------------------------------------------------
# Progress events
# ---------------------------------------------------------------------------

@dataclass
class ProgressEvent:
    """Real-time progress event emitted during crawl/scan."""
    event_type: EventType
    message: str = ""
    downloaded: int = 0
    failed: int = 0
    total: int = 0
    phase: str = ""
    finding: Optional[Finding] = None  # type: ignore[name-defined]  # forward ref


# ---------------------------------------------------------------------------
# File result
# ---------------------------------------------------------------------------

@dataclass
class FileResult:
    """Result of downloading a single file."""
    url: str = ""
    status: int = 0
    size: int = 0
    content_type: str = ""
    local_path: str = ""
    error: str = ""
    response_headers: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        d: dict = {"url": _redact_urlish(self.url), "status": self.status, "size": self.size}
        if self.content_type:
            d["content_type"] = self.content_type
        if self.local_path:
            d["local_path"] = self.local_path
        if self.error:
            d["error"] = self.error
        if self.response_headers:
            d["response_headers"] = redact_headers(self.response_headers)
        return d


# ---------------------------------------------------------------------------
# Rip report
# ---------------------------------------------------------------------------

@dataclass
class RipReport:
    """Summary of a completed crawl session."""
    url: str = ""
    start_time: str = ""
    end_time: str = ""
    settings: dict = field(default_factory=dict)
    files: List[FileResult] = field(default_factory=list)
    total_downloaded: int = 0
    total_failed: int = 0
    total_size: int = 0
    pages_crawled: int = 0
    pages: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    captured_requests: List[Dict[str, Any]] = field(default_factory=list)
    unreachable: bool = False

    def to_dict(self) -> dict:
        summary = {
            "total_downloaded": self.total_downloaded,
            "total_failed": self.total_failed,
            "total_size": self.total_size,
            "total_size_human": _format_size(self.total_size),
            "pages_crawled": self.pages_crawled,
        }
        return {
            "url": _redact_urlish(self.url),
            "start_time": self.start_time,
            "end_time": self.end_time,
            "settings": self.settings,
            "pages_crawled": self.pages_crawled,
            "pages": [_redact_urlish(u) for u in self.pages],
            "total_downloaded": self.total_downloaded,
            "total_failed": self.total_failed,
            "total_size": self.total_size,
            "total_size_human": _format_size(self.total_size),
            "unreachable": self.unreachable,
            "errors": list(self.errors),
            "summary": summary,
            "captured_requests": self.captured_requests,
            "files": [f.to_dict() for f in self.files],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)


# ---------------------------------------------------------------------------
# Security findings
# ---------------------------------------------------------------------------

def normalize_confidence(value: Any) -> str:
    """Canonical confidence: VERIFIED / LIKELY / POSSIBLE / INFO.

    Case-insensitive; unknown/empty/None values become POSSIBLE so a
    lowercase or free-form confidence can never slip past the exact
    ``== "VERIFIED"`` proof checks elsewhere in the codebase.
    """
    text = str(getattr(value, "value", value) or "").strip().upper()
    return text if text in ("VERIFIED", "LIKELY", "POSSIBLE", "INFO") \
        else "POSSIBLE"


def _normalize_tier(value: Any, confidence: str = "") -> str:
    tier = str(getattr(value, "value", value) or "").strip().lower().replace("_", "-")
    aliases = {"proof": "proof-gated", "verified": "proof-gated",
               "operator": "operator-confirmed", "confirmed": "operator-confirmed",
               "simulation": "simulated", "observation": "observed"}
    tier = aliases.get(tier, tier)
    if tier in ("proof-gated", "observed", "simulated", "operator-confirmed"):
        return tier
    return "proof-gated" if str(confidence).upper() == "VERIFIED" else "observed"


@dataclass
class Finding:
    """A single security finding from any scanner or tool."""
    severity: Severity
    category: str           # e.g. "secrets", "headers", "tech", "paths", "nmap", etc.
    title: str
    description: str
    evidence: str = ""
    file_path: str = ""
    line_number: int = 0
    url: str = ""
    remediation: str = ""
    confidence: str = "POSSIBLE"   # VERIFIED / LIKELY / POSSIBLE / INFO
    metadata: Dict[str, Any] = field(default_factory=dict)
    tier: str = ""  # proof-gated/observed/simulated/operator-confirmed (derived if empty)

    def __post_init__(self) -> None:
        meta_tier = self.metadata.get("tier") if isinstance(self.metadata, dict) else ""
        self.tier = _normalize_tier(self.tier or meta_tier, str(self.confidence or ""))
        if isinstance(self.metadata, dict):
            self.metadata.setdefault("tier", self.tier)
        # object.__setattr__: normalizing must not trigger the
        # VERIFIED->proof-gated tier upgrade in __setattr__ when an
        # explicit non-proof tier was given at construction.
        object.__setattr__(self, "confidence",
                           normalize_confidence(self.confidence))
        if isinstance(self.severity, str):
            try:
                self.severity = Severity[self.severity.upper()]
            except KeyError:
                self.severity = Severity.INFO

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "confidence":
            value = normalize_confidence(value)
            # A finding upgraded to VERIFIED by a validator makes a
            # proof-gated claim unless a non-proof tier was set explicitly
            # at construction (simulated/operator-confirmed stay as-is).
            if str(value).upper() == "VERIFIED" and \
                    getattr(self, "tier", "") in ("", "observed"):
                super().__setattr__("tier", "proof-gated")
                meta = getattr(self, "metadata", None)
                if isinstance(meta, dict):
                    meta["tier"] = "proof-gated"
        elif name == "tier":
            value = _normalize_tier(value, str(getattr(self, "confidence", "") or ""))
            meta = getattr(self, "metadata", None)
            if isinstance(meta, dict):
                meta["tier"] = value
        elif name == "severity":
            if isinstance(value, str):
                try:
                    value = Severity[value.upper()]
                except KeyError:
                    value = Severity.INFO
        super().__setattr__(name, value)

    @property
    def exploit_info(self) -> str:
        """Return the exploit scenario from metadata."""
        return self.metadata.get("exploit", "")

    @property
    def impact_info(self) -> str:
        """Return the impact description from metadata."""
        return self.metadata.get("impact", "")

    @property
    def cwe(self) -> str:
        """Return CWE identifier from metadata."""
        return self.metadata.get("cwe", "")

    @property
    def wasc(self) -> str:
        """Return WASC identifier from metadata."""
        return self.metadata.get("wasc", "")

    @property
    def owasp(self) -> str:
        """Return OWASP category from metadata."""
        return self.metadata.get("owasp", "")

    @property
    def poc_curl(self) -> str:
        """Return reproduction curl command if available or synthesize fallback."""
        if self.metadata and "poc_curl" in self.metadata:
            return self.metadata["poc_curl"]
        if self.url and (self.url.startswith("http://") or self.url.startswith("https://")):
            method = self.metadata.get("method", "GET") if self.metadata else "GET"
            return f"curl -i -s -k -X {method} '{self.url}'"
        return ""

    def to_dict(self) -> dict:
        d = {
            "severity": self.severity.value,
            "category": self.category,
            "title": self.title,
            "description": self.description,
        }
        if self.evidence:
            d["evidence"] = self.evidence
        if self.file_path:
            d["file_path"] = self.file_path
        if self.line_number:
            d["line_number"] = self.line_number
        if self.url:
            d["url"] = _redact_urlish(self.url)
        if self.remediation:
            d["remediation"] = self.remediation
        if self.poc_curl:
            d["poc_curl"] = self.poc_curl
        if self.metadata:
            d["metadata"] = self.metadata
            if self.metadata.get("exchange_ids"):
                d["exchange_ids"] = list(self.metadata["exchange_ids"])
            if "exchange_bound" in self.metadata:
                d["exchange_bound"] = self.metadata["exchange_bound"]
                d["exchange_binding"] = self.metadata.get(
                    "exchange_binding", "unbound")
        if self.confidence:
            d["confidence"] = self.confidence.value if hasattr(self.confidence, "value") else str(self.confidence)
        d["tier"] = _normalize_tier(getattr(self, "tier", ""), str(self.confidence or ""))
        return d


@dataclass
class Anomaly:
    """Operational anomaly observed during probing (5xx, stack trace).

    Stored separately from findings and NEVER counted as a vulnerability.
    """
    kind: str                   # "http_5xx" | "stack_trace"
    url: str = ""
    status_code: int = 0
    scanner: str = ""
    snippet: str = ""
    signature: str = ""
    timestamp: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        d: Dict[str, Any] = {
            "kind": self.kind,
            "url": _redact_urlish(self.url),
            "status_code": self.status_code,
        }
        if self.scanner:
            d["scanner"] = self.scanner
        if self.signature:
            d["signature"] = self.signature
        if self.snippet:
            d["snippet"] = self.snippet
        if self.timestamp:
            d["timestamp"] = self.timestamp
        if self.metadata:
            d["metadata"] = self.metadata
        return d


@dataclass
class ScanResult:
    """Output from a single scanner module or external tool."""
    scanner_name: str
    description: str = ""
    scan_time: float = 0.0  # seconds
    findings: List[Finding] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    anomalies: List[Anomaly] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    def to_dict(self) -> dict:
        d = {
            "scanner_name": self.scanner_name,
            "description": self.description,
            "scan_time": round(self.scan_time, 2),
            "summary": {
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "info": self.info_count,
                "total": len(self.findings),
            },
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }
        if self.anomalies:
            d["anomalies"] = [a.to_dict() for a in self.anomalies]
        return d


# ---------------------------------------------------------------------------
# Attack chain (from correlator)
# ---------------------------------------------------------------------------

@dataclass
class AttackChainStep:
    """One step in an attack chain."""
    description: str
    finding: Optional[Finding] = None
    source: str = ""        # which scanner/tool produced this step
    command: str = ""       # exploit command for this step
    confidence: str = "POSSIBLE"

    def __post_init__(self) -> None:
        self.confidence = normalize_confidence(self.confidence)

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "confidence":
            value = normalize_confidence(value)
        super().__setattr__(name, value)

    def to_dict(self) -> dict:
        d = {"description": self.description, "source": self.source}
        if self.command:
            d["command"] = self.command
        if self.finding:
            d["finding"] = self.finding.to_dict()
        if hasattr(self, "confidence") and self.confidence:
            d["confidence"] = self.confidence.value if hasattr(self.confidence, "value") else str(self.confidence)
        return d


@dataclass
class AttackChain:
    """A correlated attack path across multiple findings."""
    name: str                   # e.g. "Source Code Leak → Database Compromise"
    severity: Severity
    steps: List[AttackChainStep] = field(default_factory=list)
    impact: str = ""            # what the attacker ultimately gains
    time_to_exploit: str = ""   # estimated time
    remediation: str = ""       # how to break the chain
    confidence: str = "POSSIBLE"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.confidence = normalize_confidence(self.confidence)
        if isinstance(self.severity, str):
            try:
                self.severity = Severity[self.severity.upper()]
            except KeyError:
                self.severity = Severity.INFO

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "confidence":
            value = normalize_confidence(value)
        elif name == "severity":
            if isinstance(value, str):
                try:
                    value = Severity[value.upper()]
                except KeyError:
                    value = Severity.INFO
        super().__setattr__(name, value)

    def to_dict(self) -> dict:
        d = {
            "name": self.name,
            "severity": self.severity.value if hasattr(self.severity, "value") else str(self.severity),
            "steps": [s.to_dict() for s in self.steps],
            "impact": self.impact,
            "time_to_exploit": self.time_to_exploit,
            "remediation": self.remediation,
        }
        if hasattr(self, "confidence") and self.confidence:
            d["confidence"] = self.confidence.value if hasattr(self.confidence, "value") else str(self.confidence)
        if hasattr(self, "metadata") and self.metadata:
            d["metadata"] = self.metadata
        return d


# ---------------------------------------------------------------------------
# Tool status
# ---------------------------------------------------------------------------

@dataclass
class ToolStatus:
    """Status of an external security tool."""
    name: str
    installed: bool = False
    version: str = ""
    path: str = ""
    installable: bool = False   # can WebRipper auto-install it?
    install_size: str = ""      # estimated download size
    install_url: str = ""       # download URL
    reason: str = ""            # why not installed / execution failure reason

    def to_dict(self) -> dict:
        d = {
            "name": self.name,
            "installed": self.installed,
            "version": self.version,
            "path": self.path,
            "installable": self.installable,
            "install_size": self.install_size,
        }
        if self.reason:
            d["reason"] = self.reason
        return d


# ---------------------------------------------------------------------------
# Recon report (top-level output)
# ---------------------------------------------------------------------------

@dataclass
class ReconReport:
    """Complete recon session output including crawl + all scan results."""
    url: str = ""
    start_time: str = ""
    end_time: str = ""
    settings: dict = field(default_factory=dict)
    rip_report: Optional[RipReport] = None
    scan_results: List[ScanResult] = field(default_factory=list)
    attack_chains: List[AttackChain] = field(default_factory=list)
    tool_status: List[ToolStatus] = field(default_factory=list)
    tool_commands: Dict[str, str] = field(default_factory=dict)  # tool -> manual command
    ai_summary: str = ""                                         # AI-generated threat narrative
    anomalies: List[Anomaly] = field(default_factory=list)       # non-vuln operational anomalies
    scan_plan: Dict[str, Any] = field(default_factory=dict)      # estimated & actual requests/time per family
    unreachable: bool = False
    exchange_ledger: dict = field(default_factory=dict)
    coverage_ledger: dict = field(default_factory=dict)
    hypothesis_ledger: dict = field(default_factory=dict)
    candidate_queue: dict = field(default_factory=dict)
    whitebox: dict = field(default_factory=dict)
    cloud: dict = field(default_factory=dict)          # provided cloud posture/snapshot analysis (observed)
    mobile: dict = field(default_factory=dict)         # provided mobile artifact analysis (observed)
    network_ad: dict = field(default_factory=dict)     # provided SMB/LDAP/Kerberos/AD/DNS analysis
    crypto_tls: dict = field(default_factory=dict)     # provided cert/TLS/source-crypto analysis (observed)
    supply_chain: dict = field(default_factory=dict)
    container_k8s: dict = field(default_factory=dict)
    forensics: dict = field(default_factory=dict)      # provided-artifact IR analysis (observed)
    iot_ot: dict = field(default_factory=dict)         # provided-artifact IoT/OT analysis (observed)
    wireless: dict = field(default_factory=dict)       # provided-data wireless/RF analysis (observed)
    osint_defense: dict = field(default_factory=dict)  # provided-artifact OSINT defense analysis (observed)
    physical: dict = field(default_factory=dict)       # provided physical/hardware export analysis (observed)
    privacy: dict = field(default_factory=dict)        # provided-data privacy/compliance analysis (observed, PII masked)
    web3: dict = field(default_factory=dict)           # provided contract/wallet/RPC analysis (observed)
    database: dict = field(default_factory=dict)       # provided database config/scan/log/backup analysis (observed)
    email_security: dict = field(default_factory=dict)  # provided mail/messaging analysis (observed)
    identity_sso: dict = field(default_factory=dict)  # provided IdP/SSO analysis (observed)
    host_endpoint: dict = field(default_factory=dict)  # provided host/EDR posture analysis (observed)
    cicd_pipeline: dict = field(default_factory=dict)  # provided CI/CD pipeline analysis (observed)
    api_security: dict = field(default_factory=dict)  # provided API schema/matrix analysis (observed/simulated)
    saas_posture: dict = field(default_factory=dict)  # provided SaaS admin-export analysis (observed)
    iac: dict = field(default_factory=dict)           # provided IaC analysis (observed)
    sast_whitebox: dict = field(default_factory=dict)  # provided-source SAST taint analysis (observed)
    network_infra: dict = field(default_factory=dict) # provided network infra/reachability/segmentation (observed/simulated)
    detection_soc: dict = field(default_factory=dict) # provided detection rules/alerts/SOC posture (observed/simulated)
    binary_malware: dict = field(default_factory=dict) # provided binary/malware static triage (observed, never executed)
    backup_resilience: dict = field(default_factory=dict) # provided backup/DR/resilience analysis (observed)
    ai_llm_mcp: dict = field(default_factory=dict)    # provided AI/LLM/MCP config/transcript analysis (observed)
    voip_uc: dict = field(default_factory=dict)       # provided VoIP/UC SIP/SBC/PBX/UC analysis (observed)
    engagement: dict = field(default_factory=dict)  # run memory record + diff vs previous
    noise_profile: dict = field(default_factory=dict)   # effective pacing preset
    approval_gates: dict = field(default_factory=dict)  # policy + recorded decisions
    imported_surface: dict = field(default_factory=dict)  # HAR/raw import summary
    specialist_orchestration: dict = field(default_factory=dict)  # lane dispatch + budgets
    asset_graph: dict = field(default_factory=dict)   # asset + exploration graphs
    task_leases: dict = field(default_factory=dict)   # leased objective queue
    universal: dict = field(default_factory=dict)     # mode/redteam lanes + audit log
    specialist_coverage: dict = field(default_factory=dict)  # per-lane ran/skipped/no-input (registry)
    http_budget: dict = field(default_factory=dict)  # measured hard HTTP budget usage/denials
    seeded_perf: dict = field(default_factory=dict)  # seeded-mode cache stats (crawl/scanner/candidate skips)
    chain_execution: dict = field(default_factory=dict)  # stateful chain verdict/steps (no secrets)
    counterfactual_experiments: dict = field(default_factory=dict)  # twin-calibrated experiments (no secrets/canaries)
    mode: str = "scanner"

    @property
    def scans(self) -> List[ScanResult]:
        """Convenience alias for scan_results."""
        return self.scan_results

    @property
    def technologies(self) -> List[str]:
        """Extract detected technology stack names from scan results."""
        techs: List[str] = []
        for sr in self.scan_results:
            if sr.scanner_name == "tech":
                for f in sr.findings:
                    if f.title:
                        techs.append(f.title)
        return list(dict.fromkeys(techs))

    @property
    def all_findings(self) -> List[Finding]:
        findings = []
        for sr in self.scan_results:
            findings.extend(sr.findings)
        return findings

    @property
    def all_anomalies(self) -> List[Anomaly]:
        """Aggregate operational anomalies across report and scan results (deduplicated)."""
        seen = set()
        out: List[Anomaly] = []
        sources: List[Anomaly] = list(self.anomalies or [])
        for sr in self.scan_results:
            sources.extend(getattr(sr, "anomalies", None) or [])
        for a in sources:
            if not isinstance(a, Anomaly):
                continue
            key = (a.kind, a.url, int(a.status_code or 0), a.signature)
            if key in seen:
                continue
            seen.add(key)
            out.append(a)
        return out

    @property
    def risk_score(self) -> str:
        """Compute an overall risk grade A-F based on findings."""
        # Any verified critical finding or chain results in immediate failing grade
        has_critical = any(f.severity == Severity.CRITICAL for f in self.all_findings) or any(c.severity == Severity.CRITICAL for c in self.attack_chains)
        if has_critical:
            return "F"

        total = sum(f.severity.weight for f in self.all_findings)
        # Attack chains amplify risk
        chain_bonus = sum(c.severity.weight * 2 for c in self.attack_chains)
        total += chain_bonus

        if total == 0:
            return "A"
        elif total <= 10:
            return "B"
        elif total <= 30:
            return "C"
        elif total <= 80:
            return "D"
        else:
            return "F"

    def to_dict(self) -> dict:
        d = {
            "url": _redact_urlish(self.url),
            "start_time": self.start_time,
            "end_time": self.end_time,
            "risk_score": self.risk_score,
            "settings": self.settings,
            "crawl": self.rip_report.to_dict() if self.rip_report else {},
            "scans": [sr.to_dict() for sr in self.scan_results],
            "attack_chains": [c.to_dict() for c in self.attack_chains],
            "tool_status": [t.to_dict() for t in self.tool_status],
            "tool_commands": self.tool_commands,
            "ai_summary": self.ai_summary,
            "exchange_ledger": self.exchange_ledger,
            "coverage_ledger": self.coverage_ledger,
            "hypothesis_ledger": self.hypothesis_ledger,
            "candidate_queue": self.candidate_queue,
            "whitebox": self.whitebox,
            "cloud": self.cloud,
            "mobile": self.mobile,
            "network_ad": self.network_ad,
            "crypto_tls": self.crypto_tls,
            "supply_chain": self.supply_chain,
            "container_k8s": self.container_k8s,
            "forensics": self.forensics,
            "iot_ot": self.iot_ot,
            "wireless": self.wireless,
            "osint_defense": self.osint_defense,
            "physical": self.physical,
            "privacy": self.privacy,
            "web3": self.web3,
            "database": self.database,
            "email_security": self.email_security,
            "identity_sso": self.identity_sso,
            "host_endpoint": self.host_endpoint,
            "cicd_pipeline": self.cicd_pipeline,
            "api_security": self.api_security,
            "saas_posture": self.saas_posture,
            "iac": self.iac,
            "sast_whitebox": self.sast_whitebox,
            "network_infra": self.network_infra,
            "detection_soc": self.detection_soc,
            "binary_malware": self.binary_malware,
            "backup_resilience": self.backup_resilience,
            "ai_llm_mcp": self.ai_llm_mcp,
            "voip_uc": self.voip_uc,
            "engagement": self.engagement,
            "noise_profile": self.noise_profile,
            "approval_gates": self.approval_gates,
            "imported_surface": self.imported_surface,
            "specialist_orchestration": self.specialist_orchestration,
            "asset_graph": self.asset_graph,
            "task_leases": self.task_leases,
            "http_budget": self.http_budget,
            "seeded_perf": self.seeded_perf,
            "chain_execution": self.chain_execution,
            "counterfactual_experiments": self.counterfactual_experiments,
            "universal": self.universal,
            "mode": self.mode,
        }
        coverage = self.specialist_coverage
        if not coverage:
            try:
                from .specialist_registry import build_specialist_coverage
                coverage = build_specialist_coverage(self)
            except Exception:
                coverage = {}
        d["specialist_coverage"] = coverage
        if getattr(self, "unreachable", False):
            d["unreachable"] = True
        all_anom = self.all_anomalies
        if all_anom:
            d["anomalies"] = [a.to_dict() for a in all_anom]
        if getattr(self, "scan_plan", None):
            d["scan_plan"] = self.scan_plan
        return d

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)


class WebRipperJSONEncoder(json.JSONEncoder):
    """Custom JSON encoder handling Enum, datetime, dataclasses, and objects with to_dict."""
    def default(self, obj: Any) -> Any:
        if isinstance(obj, Enum) or hasattr(obj, "value"):
            return obj.value
        if hasattr(obj, "to_dict") and callable(obj.to_dict):
            return obj.to_dict()
        if hasattr(obj, "isoformat") and callable(obj.isoformat):
            return obj.isoformat()
        return str(obj)
