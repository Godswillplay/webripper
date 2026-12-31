"""VoIP/UC corpus discovery + snapshot differential (Wave 22 D4).

Single-export analysis (``app.voip_uc``) scores one SIP/PBX/SBC/UC
configuration export in isolation.  Dedicated voice-security
platforms also answer two cross-system questions, offline, from data
the operator already holds (voice-system snapshot exports -- site,
platform, environment, owner, transport/media posture, registrar and
dialplan policy, emergency calling, recording, UC guest policy, SBC
management/rate limiting, STIR/SHAKEN, provisioning, trunk credential
fingerprints and the config export itself -- plus call/CDR event
aggregates):

* **Discovery** -- given a corpus of voice-system snapshots plus
  call-event aggregates, discover the system/trunk/credential graph
  inside it.  Each system's export is run through the real base
  analyzer, then correlated across the corpus: cleartext SIP, SRTP
  off, anonymous calling, open registrar, unrestricted
  international/premium/external-forwarding dialling in prod,
  trunk credential fingerprints shared across systems (and between
  prod and non-prod), emergency calling missing in prod or location
  stale in critical systems, recording unencrypted/access
  unrestricted, UC guest access unrestricted and meeting passcodes
  off in prod, SBC management exposed, rate limiting off,
  STIR/SHAKEN off, cleartext provisioning in prod, transport-policy
  drift outliers, ownerless/terminated-owner/decommissioned-but-
  enabled systems, duplicate identities, stale access reviews, and
  call events for unknown systems or anonymous external calls.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: cleartext SIP introduced in prod, SRTP/rate
  limiting/STIR-SHAKEN/emergency calling/recording encryption
  removed, anonymous calling or open registrar introduced,
  international/premium/external-forwarding/guest access broadened,
  credentials newly shared, passcode requirement removed, SBC
  management newly exposed, owners lost, decommissioned systems
  newly enabled, access-review staleness crossing threshold, and
  new shadow call events.  Identical snapshots and improvements
  produce no findings (twin controls).

Nothing is contacted or changed; credential values are never read
(only operator-supplied fingerprints match); the lane never
registers, invites, calls or probes live SIP.  Findings are static
observations at POSSIBLE confidence (``tier="observed"``), never
VERIFIED -- call-event aggregates are provided data, not a live
probe by this lane.  Absence findings require explicit fields: a
partial export that omits transport, emergency, recording or owner
settings invents nothing.  Discovery is corpus-seeded offline by
design: it finds relationships inside supplied snapshots/events, it
does not crawl a registrar, PBX or network, and a system absent
from the supplied corpus is invisible to it.  That limit is
published in ``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

VOIP_INTEL_VERSION = "2027-01-01.1"
MAX_SYSTEMS = 200
MAX_EVENTS = 20000
ACCESS_REVIEW_STALE_DAYS = 365

CHECK_IDS: Tuple[str, ...] = (
    "voip.discovery.cleartext_sip_prod_system",
    "voip.discovery.srtp_disabled_prod_system",
    "voip.discovery.anonymous_calling_prod_system",
    "voip.discovery.open_registrar_prod_system",
    "voip.discovery.toll_fraud_dialplan_prod_system",
    "voip.discovery.premium_rate_unrestricted_prod_system",
    "voip.discovery.external_forwarding_unrestricted_prod_system",
    "voip.discovery.trunk_credential_fingerprint_shared_across_systems",
    "voip.discovery.trunk_credential_fingerprint_shared_prod_nonprod",
    "voip.discovery.emergency_calling_missing_prod_system",
    "voip.discovery.emergency_location_stale_critical_system",
    "voip.discovery.recording_unencrypted_critical_system",
    "voip.discovery.recording_access_unrestricted_prod_system",
    "voip.discovery.uc_guest_access_unrestricted_prod_system",
    "voip.discovery.meeting_passcode_disabled_prod_system",
    "voip.discovery.sbc_management_exposed_prod_system",
    "voip.discovery.rate_limiting_disabled_prod_system",
    "voip.discovery.stir_shaken_disabled_prod_system",
    "voip.discovery.provisioning_cleartext_prod_system",
    "voip.discovery.transport_policy_drift_outlier",
    "voip.discovery.ownerless_prod_system",
    "voip.discovery.terminated_owner_active_system",
    "voip.discovery.decommissioned_system_still_enabled",
    "voip.discovery.duplicate_system_identity",
    "voip.discovery.stale_access_review_critical_system",
    "voip.discovery.call_event_unknown_system",
    "voip.discovery.call_event_anonymous_external_call",
    "voip.diff.cleartext_sip_introduced_prod",
    "voip.diff.srtp_disabled_since_baseline",
    "voip.diff.anonymous_calling_introduced",
    "voip.diff.open_registrar_introduced",
    "voip.diff.international_dialing_broadened",
    "voip.diff.premium_rate_unrestricted_introduced",
    "voip.diff.external_forwarding_broadened",
    "voip.diff.trunk_credential_fingerprint_newly_shared",
    "voip.diff.emergency_calling_removed",
    "voip.diff.recording_encryption_removed",
    "voip.diff.guest_access_broadened",
    "voip.diff.meeting_passcode_requirement_removed",
    "voip.diff.sbc_management_newly_exposed",
    "voip.diff.rate_limiting_removed",
    "voip.diff.stir_shaken_disabled_since_baseline",
    "voip.diff.system_became_ownerless_or_terminated",
    "voip.diff.decommissioned_system_newly_enabled",
    "voip.diff.access_review_staleness_crossed_threshold",
    "voip.diff.new_shadow_call_event",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful call statuses, anonymous
# caller classes, premium-rate destination prefixes, and first-party
# system prefixes whose call events are expected even when a system
# registry export omits them (health-check / monitoring trunks).
_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox",
            "trial", "demo"}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod"}
_DECOMMISSIONED = {"decommissioned", "archived", "deprecated",
                   "retired", "sunset", "eol", "closed", "deleted"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "successful", "allowed",
            "completed", "answered", "connected", "established"}
_ANON_ACTORS = {"anonymous", "guest", "unauthenticated", "unknown",
                "external", "anonymouscaller", "guestcaller"}
PREMIUM_DESTINATION_PREFIXES = (
    "900", "976", "+1900", "+1976", "0900", "0906", "0909", "09",
    "+449", "premium", "intl-premium",
)
KNOWN_SYSTEM_PREFIXES = (
    "system-", "system_", "platform-", "infra-", "scanner-",
    "monitoring-", "healthcheck-", "sbc-health", "vendor-support",
    "carrier-test", "noc-",
)


def _known_system(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SYSTEM_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="voip_uc", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id.split(".", 2)[-1],
                  "lane": "voip_uc",
                  "mode_lane": "voip_uc",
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
        check_id = f"voip.{check}"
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
    for key in ("export", "config", "settings", "pbx_config",
                "sbc_config", "uc_export", "configuration"):
        value = raw.get(key)
        if isinstance(value, dict) and value:
            return value
    return None


def _base_checks(raw: Dict[str, Any]) -> Set[str]:
    """Run the real base analyzer over the nested config export."""
    export = _export_of(raw)
    if not export:
        return set()
    from .voip_uc import analyze_voip_uc
    try:
        result = analyze_voip_uc(export, source="corpus-export")
    except Exception:
        return set()
    return {str(f.metadata.get("check_id", "")).split(".", 1)[-1]
            for f in result.findings}


_RANK = {
    "disabled": 0, "blocked": 0, "none": 0, "off": 0, "denied": 0,
    "restricted": 1, "allowlist": 1, "allowlisted": 1,
    "adminapproval": 1, "approvedonly": 1, "classofservice": 1,
    "unrestricted": 2, "allowed": 2, "enabled": 2, "all": 2,
    "any": 2, "open": 2, "public": 2, "anyone": 2,
}


def _rank(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return 2 if value else 0
    if value is None:
        return None
    return _RANK.get(_norm_token(value))


def _fingerprints(raw: Dict[str, Any]) -> Set[str]:
    fps: Set[str] = set()
    for key in ("credential_fingerprints", "trunk_fingerprints",
                "fingerprints", "trunk_credential_fingerprints"):
        for value in _as_list(raw.get(key)):
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    for trunk in _dicts(raw.get("trunks")) + _dicts(raw.get("trunk")):
        for key in ("fingerprint", "credential_fingerprint",
                    "secret_fingerprint"):
            value = trunk.get(key)
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    return fps


def _normalise_system(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "policy", "voice", "sip", "uc")
    base = _base_checks(raw)
    name = str(_first(src, "system", "name", "site", "pbx", "sbc",
                      "tenant", "id") or "unnamed-system")
    system_id = str(_first(src, "system_id", "pbx_id", "site_id",
                           "tenant_id") or "")
    env = _norm_token(_first(src, "environment", "env", "tier"))
    criticality = _norm_token(_first(src, "criticality", "importance"))
    status = _norm_token(_first(src, "status", "lifecycle",
                                "lifecycle_status"))
    enabled = _flag(src, "enabled", "active", "in_service")
    owner_present = _present(src, "owner", "owning_team", "admin_owner")
    owner = str(_first(src, "owner", "owning_team", "admin_owner")
                or "")
    owner_status = _norm_token(_first(src, "owner_status",
                                      "owner_state"))

    # Synonymous transport fields: a cleartext fact in any of them
    # wins over a TLS summary in another.
    cleartext = None
    for tkey in ("transport", "sip_transport",
                 "signaling_transport", "signalling_transport"):
        parts = {p for p in re.split(
            r"[,/ ]+", str(src.get(tkey) or "").lower()) if p}
        if not parts:
            continue
        if parts & {"udp", "tcp"} and "tls" not in parts:
            cleartext = True
        elif cleartext is None:
            cleartext = False
    tls_enabled = _flag(src, "tls_enabled", "sip_tls_enabled",
                        "use_tls", "sips_enabled")
    if tls_enabled is False:
        cleartext = True
    elif tls_enabled is True and cleartext is None:
        cleartext = False
    if "sip_cleartext_transport" in base:
        cleartext = True

    def flag_or_base(keys: Tuple[str, ...], base_name: str,
                     invert: bool = False) -> Optional[bool]:
        # A bad fact in the nested config export, or in any
        # synonymous snapshot field, wins over a contradictory
        # summary field.
        if base_name in base:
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

    srtp_off = flag_or_base(
        ("srtp_enabled", "media_encryption_enabled", "rtp_encryption"),
        "srtp_disabled", invert=True)
    if _norm_token(_first(src, "media_encryption", "encryption")) \
            in ("none", "disabled", "off"):
        srtp_off = True
    anon = flag_or_base(
        ("allow_anonymous_calling", "anonymous_calling",
         "allow_guest_calling", "allowguest", "allow_anonymous"),
        "anonymous_calling_enabled")
    open_reg = flag_or_base(
        ("open_registrar", "open_proxy", "accept_any_domain",
         "open_relay", "allow_any_domain"), "open_registrar_proxy")
    premium = flag_or_base(
        ("premium_rate_allowed", "allow_premium_rate",
         "premium_dialing_allowed"), "premium_rate_unrestricted")
    emergency_off = flag_or_base(
        ("emergency_calling_enabled", "e911_enabled",
         "emergency_services_enabled", "emergency_calling"),
        "emergency_calling_not_configured", invert=True)
    location_stale = flag_or_base(
        ("emergency_location_stale", "location_stale"),
        "emergency_location_stale")
    if _flag(src, "emergency_location_update",
             "location_update_enabled") is False:
        location_stale = True
    recording_unenc = flag_or_base(
        ("recording_encryption", "call_recording_encryption",
         "recordings_encrypted"), "recording_unencrypted",
        invert=True)
    recording_access = _norm_token(_first(
        src, "recording_access", "call_recording_access",
        "recordings_sharing"))
    recording_open = None
    if recording_access:
        recording_open = recording_access in (
            "public", "allusers", "all", "anyone", "unrestricted",
            "everyone")
    if "recording_access_unrestricted" in base:
        recording_open = True
    passcode_off = flag_or_base(
        ("meeting_passcode_required", "require_passcode",
         "passcode_required", "require_meeting_password"),
        "uc_meeting_passcode_disabled", invert=True)
    mgmt_exposed = flag_or_base(
        ("sbc_management_public", "management_interface_public",
         "admin_interface_exposed", "management_public",
         "pbx_admin_public"), "sbc_management_exposed")
    if str(_first(src, "management_bind", "admin_bind",
                  "sbc_management_bind") or "") in ("0.0.0.0", "::",
                                                     "*"):
        mgmt_exposed = True
    rate_off = None
    for keys in (("sbc_rate_limiting", "sbc_dos_protection",
                  "dos_protection_enabled"),
                 ("registrar_rate_limiting", "invite_rate_limiting",
                  "fail2ban_enabled", "brute_force_protection",
                  "rate_limiting")):
        value = _flag(src, *keys)
        if value is False:
            rate_off = True
        elif value is True and rate_off is None:
            rate_off = False
    if base & {"sbc_dos_protection_disabled",
               "registrar_rate_limit_disabled"}:
        rate_off = True
    stir_off = flag_or_base(
        ("stir_shaken_enabled", "stir_shaken", "attestation_enabled",
         "caller_id_attestation"), "stir_shaken_disabled",
        invert=True)
    if _flag(src, "outbound_caller_id_unrestricted",
             "allow_caller_id_spoofing") is True:
        stir_off = True
    prov_clear = None
    prov_proto = _norm_token(_first(
        src, "provisioning_protocol", "phone_provisioning_protocol"))
    if prov_proto:
        prov_clear = prov_proto in ("http", "tftp")
    prov_url = str(_first(src, "provisioning_url",
                          "phone_provisioning_url",
                          "provisioning_server") or "")
    if re.match(r"(?i)(http|tftp)://", prov_url) and \
            "127.0.0.1" not in prov_url and \
            "localhost" not in prov_url:
        prov_clear = True
    if "phone_provisioning_cleartext" in base:
        prov_clear = True

    def _max_rank(*keys: str) -> Optional[int]:
        ranks = [r for r in (_rank(src.get(k)) for k in keys)
                 if r is not None]
        return max(ranks) if ranks else None

    intl_rank = _max_rank("international_dialing",
                          "international_dialling",
                          "allow_international",
                          "outbound_international",
                          "international_calling")
    if intl_rank is None and "toll_fraud_dialplan" in base:
        intl_rank = 2
    fwd_rank = _max_rank("external_call_forwarding",
                         "external_forwarding",
                         "allow_external_forward",
                         "forward_to_external")
    if fwd_rank is None and \
            "external_call_forward_unrestricted" in base:
        fwd_rank = 2
    guest_rank = _max_rank("guest_access", "uc_guest_access",
                           "external_access")
    if _flag(src, "allow_anonymous_join", "anonymous_join",
             "allow_guest_access", "federation_open") is True:
        guest_rank = 2
    if guest_rank is None and "uc_guest_access_unrestricted" in base:
        guest_rank = 2

    review_days = _num(_first(src, "last_access_review_days_ago",
                              "access_review_days_ago",
                              "days_since_access_review"))
    decommissioned = status in _DECOMMISSIONED
    return {
        "name": name, "key": name.strip().lower(),
        "system_id": system_id,
        "platform": str(_first(src, "platform", "type", "vendor")
                        or ""),
        "env": env, "is_prod": env in _PROD,
        "is_nonprod": env in _NONPROD,
        "is_critical": criticality in _CRITICALITY or env in _PROD,
        "status": status, "decommissioned": decommissioned,
        "enabled": enabled,
        "active": not decommissioned and enabled is not False,
        "owner": owner, "owner_present": owner_present,
        "owner_status": owner_status,
        "cleartext_sip": cleartext, "srtp_off": srtp_off,
        "anonymous_calling": anon, "open_registrar": open_reg,
        "premium_unrestricted": premium,
        "emergency_off": emergency_off,
        "location_stale": location_stale,
        "recording_unencrypted": recording_unenc,
        "recording_open": recording_open,
        "passcode_off": passcode_off,
        "management_exposed": mgmt_exposed,
        "rate_limiting_off": rate_off, "stir_shaken_off": stir_off,
        "provisioning_cleartext": prov_clear,
        "international_rank": intl_rank, "forwarding_rank": fwd_rank,
        "guest_rank": guest_rank,
        "policy_group": str(_first(src, "policy_group",
                                   "transport_policy_group") or ""),
        "review_days": review_days,
        "fingerprints": _fingerprints(src),
        "base_checks": base,
    }


def _normalise_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    system = str(_first(entry, "system", "pbx", "sbc", "site",
                        "tenant", "system_name") or "")
    destination = str(_first(entry, "destination", "called_number",
                             "callee", "to", "destination_number")
                      or "")
    actor_type = _norm_token(_first(entry, "actor_type", "caller_type",
                                    "caller_class", "actor"))
    external = _flag(entry, "external", "is_external", "pstn",
                     "outbound")
    if external is None and destination:
        dest = destination.strip()
        external = dest.startswith("+") or dest.startswith("00") or \
            any(dest.startswith(p)
                for p in PREMIUM_DESTINATION_PREFIXES)
    return {
        "system": system, "key": system.strip().lower(),
        "action": _norm_token(_first(entry, "action", "event",
                                     "type", "call_type")),
        "status": _norm_token(_first(entry, "status", "result",
                                     "outcome", "disposition")),
        "actor_type": actor_type, "external": external,
        "destination": destination,
    }


_SYSTEM_KEYS = ("voice_systems", "systems", "voice_corpus", "pbxs",
                "sites", "tenants", "voice_tenants", "system_snapshots")
_EVENT_KEYS = ("call_events", "cdr_events", "call_aggregates",
               "cdr_aggregates", "events", "call_records")


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    systems_raw: List[Dict[str, Any]] = []
    events_raw: List[Dict[str, Any]] = []
    if isinstance(data, dict):
        for key in _SYSTEM_KEYS:
            if isinstance(data.get(key), list):
                systems_raw = _dicts(data[key])
                break
        if not systems_raw and _present(data, "system", "name", "site"):
            systems_raw = [data]
        for key in _EVENT_KEYS:
            if isinstance(data.get(key), list):
                events_raw = _dicts(data[key])
                break
    elif isinstance(data, (list, tuple)):
        systems_raw = _dicts(list(data))
    return {
        "systems": [_normalise_system(s)
                    for s in systems_raw[:MAX_SYSTEMS]],
        "events": [_normalise_event(e)
                   for e in events_raw[:MAX_EVENTS]],
        "events_present": bool(events_raw),
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    systems = snap["systems"]
    return {
        "systems": len(systems),
        "prod_systems": sum(1 for s in systems if s["is_prod"]),
        "critical_systems": sum(1 for s in systems
                                if s["is_critical"]),
        "events": len(snap["events"]),
        "intel_version": VOIP_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }


def _kind(system: Dict[str, Any]) -> str:
    if system["is_prod"]:
        return "prod"
    if system["is_nonprod"]:
        return "nonprod"
    return "standard"


def _fingerprint_holders(snap: Dict[str, Any]
                         ) -> Dict[str, List[Tuple[str, str]]]:
    holders: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    for system in snap["systems"]:
        for fp in system["fingerprints"]:
            holders[fp].append((system["name"], _kind(system)))
    return holders


def _shared_fingerprints(snap: Dict[str, Any]) -> Set[str]:
    return {fp for fp, holders in _fingerprint_holders(snap).items()
            if len({name for name, _ in holders}) >= 2}


def _shadow_events(snap: Dict[str, Any]) -> List[Dict[str, Any]]:
    known = {s["key"] for s in snap["systems"]}
    known |= {s["system_id"].lower() for s in snap["systems"]
              if s["system_id"]}
    return [e for e in snap["events"]
            if e["key"] and e["key"] not in known
            and not _known_system(e["system"])
            and e["status"] in _SUCCESS]


def discover_voip_corpus(
        corpus: Any, *, events: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over voice-system snapshots + calls.

    ``corpus`` is a list of system snapshots (or a snapshot dict with
    ``voice_systems``/``systems``); ``events`` is call/CDR aggregates.
    Returns (findings, inventory).  Nothing is contacted or changed;
    no registration, invitation or call is made.
    """
    snap = _normalise_snapshot(corpus)
    if events:
        snap["events"] = [_normalise_event(e)
                          for e in list(events)[:MAX_EVENTS]
                          if isinstance(e, dict)]
        snap["events_present"] = True
    c = _Collector()
    systems = snap["systems"]

    # Trunk credential fingerprints shared across systems.
    for fp, holders in sorted(_fingerprint_holders(snap).items()):
        names = {name for name, _ in holders}
        if len(names) < 2:
            continue
        c.add(Severity.HIGH,
              "discovery.trunk_credential_fingerprint_shared_across_"
              "systems",
              "Trunk credential fingerprint shared across voice "
              "systems",
              "The same trunk/extension credential fingerprint "
              "appears in more than one voice system, so one leaked "
              "secret can register or place calls through every "
              "system holding it. Fingerprint match only; values "
              "are never read.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(sorted(names))[:250],
              remediation="One scoped credential per system/trunk; "
                          "rotate the shared value everywhere.",
              cwe="CWE-798", attack="T1552")
        kinds = {kind for _, kind in holders}
        if "prod" in kinds and "nonprod" in kinds:
            c.add(Severity.HIGH,
                  "discovery.trunk_credential_fingerprint_shared_"
                  "prod_nonprod",
                  "Prod trunk credential fingerprint also in "
                  "non-prod system",
                  "A production trunk credential is also present in "
                  "a non-production system, where weaker controls "
                  "expose prod calling identity and toll-fraud "
                  "surface.",
                  subject=f"fingerprint:{fp[:32]}",
                  evidence="; ".join(sorted(names))[:250],
                  remediation="Separate prod/non-prod credentials; "
                              "rotate the shared value.",
                  cwe="CWE-798", attack="T1552")

    # Transport-policy drift outliers within a policy group.
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for system in systems:
        if system["active"] and system["policy_group"] \
                and system["cleartext_sip"] is not None:
            groups[system["policy_group"]].append(system)
    for group, members in sorted(groups.items()):
        bad = [s for s in members if s["cleartext_sip"] is True]
        good = [s for s in members if s["cleartext_sip"] is False]
        if len(members) >= 4 and len(bad) == 1 and len(good) >= 3:
            system = bad[0]
            c.add(Severity.MEDIUM,
                  "discovery.transport_policy_drift_outlier",
                  f"Cleartext SIP drift outlier in {system['name']}",
                  "One system in the transport policy group allows "
                  "cleartext SIP while its peers require TLS, "
                  "suggesting local drift from the group baseline.",
                  subject=f"system:{system['key']}",
                  evidence=f"group={group} system={system['name']} "
                           f"peers_tls={len(good)}",
                  remediation="Re-apply the group TLS baseline or "
                              "record an approved exception.",
                  cwe="CWE-319", attack="T1040")

    # Duplicate system identities.
    by_id: Dict[str, Set[str]] = defaultdict(set)
    for system in systems:
        if system["system_id"]:
            by_id[system["system_id"].lower()].add(system["name"])
    for system_id, names in sorted(by_id.items()):
        if len(names) < 2:
            continue
        c.add(Severity.MEDIUM, "discovery.duplicate_system_identity",
              "Duplicate voice-system identity in corpus",
              "Two corpus records carry the same system id under "
              "different names, so posture for that system may be "
              "split or double-counted.",
              subject=f"system-id:{system_id}",
              evidence="; ".join(sorted(names))[:250],
              remediation="Reconcile duplicate registry records.",
              cwe="CWE-1059")

    for system in systems:
        name, subject = system["name"], f"system:{system['key']}"
        if system["decommissioned"] and system["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_system_still_enabled",
                  f"Decommissioned voice system {name} still enabled",
                  "A decommissioned/archived voice system remains "
                  "enabled, so its trunks, extensions and dialplan "
                  "stay reachable outside the managed estate.",
                  subject=subject,
                  evidence=f"system={name} "
                           f"status={system['status']}",
                  remediation="Disable the system and its trunks, or "
                              "un-archive it with an owner and "
                              "baseline policy.",
                  cwe="CWE-862", attack="T1078")
        if not system["active"]:
            continue
        prod, critical = system["is_prod"], system["is_critical"]
        if prod and system["cleartext_sip"] is True:
            c.add(Severity.HIGH,
                  "discovery.cleartext_sip_prod_system",
                  f"Cleartext SIP signalling in prod system {name}",
                  "A production voice system permits UDP/plain-TCP "
                  "SIP, exposing digest exchanges, call metadata "
                  "and SDP to interception and tampering.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Require SIP over TLS (SIPS) and "
                              "disable cleartext listeners.",
                  cwe="CWE-319", attack="T1040")
        if prod and system["srtp_off"] is True:
            c.add(Severity.HIGH,
                  "discovery.srtp_disabled_prod_system",
                  f"SRTP media encryption disabled in prod system "
                  f"{name}",
                  "Production media travels as cleartext RTP and "
                  "can be intercepted and reconstructed.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Require SRTP on endpoints, trunks "
                              "and bridges; reject plain RTP.",
                  cwe="CWE-311", attack="T1040")
        if prod and system["anonymous_calling"] is True:
            c.add(Severity.HIGH,
                  "discovery.anonymous_calling_prod_system",
                  f"Anonymous/guest calling allowed in prod system "
                  f"{name}",
                  "Anonymous callers may place calls through a "
                  "production system, a classic toll-fraud and "
                  "impersonation entry point.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Disable anonymous calling; route "
                              "inbound anonymous traffic to a "
                              "context with no PSTN access.",
                  cwe="CWE-862", attack="T1078")
        if prod and system["open_registrar"] is True:
            c.add(Severity.CRITICAL,
                  "discovery.open_registrar_prod_system",
                  f"Open registrar/proxy in prod system {name}",
                  "A production registrar/proxy accepts any domain "
                  "or caller, making it a free relay for toll "
                  "fraud and spam calls.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Restrict domains/sources, require "
                              "auth, enforce SBC ACLs.",
                  cwe="CWE-862", attack="T1078")
        if prod and system["international_rank"] == 2:
            c.add(Severity.HIGH,
                  "discovery.toll_fraud_dialplan_prod_system",
                  f"Unrestricted international dialling in prod "
                  f"system {name}",
                  "International dialling is unrestricted in "
                  "production, enabling toll fraud from any "
                  "compromised or anonymous endpoint.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Restrict international routes by "
                              "class of service with spend caps "
                              "and alerting.",
                  cwe="CWE-284", attack="T1078")
        if prod and system["premium_unrestricted"] is True:
            c.add(Severity.HIGH,
                  "discovery.premium_rate_unrestricted_prod_system",
                  f"Premium-rate dialling unrestricted in prod "
                  f"system {name}",
                  "Premium-rate destinations are allowed without "
                  "restriction in production, a direct toll-fraud "
                  "monetisation path.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Block premium-rate ranges by "
                              "default; named exceptions only.",
                  cwe="CWE-284", attack="T1078")
        if prod and system["forwarding_rank"] == 2:
            c.add(Severity.MEDIUM,
                  "discovery.external_forwarding_unrestricted_prod_"
                  "system",
                  f"External call forwarding unrestricted in prod "
                  f"system {name}",
                  "Endpoints may forward unconditionally to "
                  "external PSTN numbers, abused for toll fraud "
                  "and voicemail takeover chains.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Restrict external forwarding by "
                              "class of service and audit changes.",
                  cwe="CWE-284", attack="T1078")
        if prod and system["emergency_off"] is True:
            c.add(Severity.HIGH,
                  "discovery.emergency_calling_missing_prod_system",
                  f"Emergency calling not configured in prod system "
                  f"{name}",
                  "Emergency calling is explicitly disabled or "
                  "unconfigured in production; calls may fail or "
                  "reach the wrong answering point.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Configure/test emergency calling "
                              "with dispatchable location per site.",
                  cwe="CWE-693")
        if critical and system["location_stale"] is True:
            c.add(Severity.MEDIUM,
                  "discovery.emergency_location_stale_critical_"
                  "system",
                  f"Emergency location stale in critical system "
                  f"{name}",
                  "Location updates for nomadic endpoints are "
                  "disabled or stale, so emergency calls may "
                  "report a wrong dispatchable location.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Enable automatic location discovery "
                              "and audit moves.",
                  cwe="CWE-693")
        if critical and system["recording_unencrypted"] is True:
            c.add(Severity.HIGH,
                  "discovery.recording_unencrypted_critical_system",
                  f"Call recordings unencrypted in critical system "
                  f"{name}",
                  "Recording encryption is off on a critical "
                  "system, exposing sensitive conversations at "
                  "rest.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Encrypt recordings at rest/in "
                              "transit with managed keys.",
                  cwe="CWE-311", attack="T1552")
        if prod and system["recording_open"] is True:
            c.add(Severity.HIGH,
                  "discovery.recording_access_unrestricted_prod_"
                  "system",
                  f"Recording access unrestricted in prod system "
                  f"{name}",
                  "Recordings are accessible to all users or "
                  "publicly in production.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Restrict playback/download to named "
                              "audited roles.",
                  cwe="CWE-284", attack="T1567")
        if prod and system["guest_rank"] == 2:
            c.add(Severity.MEDIUM,
                  "discovery.uc_guest_access_unrestricted_prod_"
                  "system",
                  f"UC guest access unrestricted in prod system "
                  f"{name}",
                  "Anonymous join or open federation is allowed "
                  "in production, enabling meeting intrusion and "
                  "social engineering.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Disable anonymous join; allowlist "
                              "federated domains.",
                  cwe="CWE-284", attack="T1078")
        if prod and system["passcode_off"] is True:
            c.add(Severity.MEDIUM,
                  "discovery.meeting_passcode_disabled_prod_system",
                  f"Meeting passcode not required in prod system "
                  f"{name}",
                  "Production meetings do not require a passcode, "
                  "so anyone with a meeting ID can join.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Require passcodes for all meetings.",
                  cwe="CWE-862", attack="T1078")
        if prod and system["management_exposed"] is True:
            c.add(Severity.HIGH,
                  "discovery.sbc_management_exposed_prod_system",
                  f"SBC/PBX management exposed in prod system {name}",
                  "The management plane of a production voice "
                  "system is exposed to untrusted networks.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Bind management to admin network/VPN "
                              "with MFA and source ACLs.",
                  cwe="CWE-284", attack="T1190")
        if prod and system["rate_limiting_off"] is True:
            c.add(Severity.MEDIUM,
                  "discovery.rate_limiting_disabled_prod_system",
                  f"Rate limiting disabled in prod system {name}",
                  "SBC/registrar rate limiting or brute-force "
                  "protection is off in production, allowing "
                  "INVITE/REGISTER floods and credential guessing.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Enable per-source rate limits and "
                              "automatic banning; alert on bursts.",
                  cwe="CWE-770", attack="T1498")
        if prod and system["stir_shaken_off"] is True:
            c.add(Severity.MEDIUM,
                  "discovery.stir_shaken_disabled_prod_system",
                  f"STIR/SHAKEN attestation disabled in prod system "
                  f"{name}",
                  "Outbound caller-ID attestation is off (or "
                  "caller ID unrestricted) in production, enabling "
                  "spoofed outbound calls.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Enable STIR/SHAKEN signing and "
                              "restrict caller ID to owned numbers.",
                  cwe="CWE-347", attack="T1566")
        if prod and system["provisioning_cleartext"] is True:
            c.add(Severity.HIGH,
                  "discovery.provisioning_cleartext_prod_system",
                  f"Phone provisioning cleartext in prod system "
                  f"{name}",
                  "Endpoints fetch provisioning (often containing "
                  "SIP secrets) over HTTP/TFTP in production.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Provision over HTTPS with per-device "
                              "auth; disable TFTP/HTTP.",
                  cwe="CWE-319", attack="T1040")
        if prod and system["owner_present"] and not system["owner"]:
            c.add(Severity.MEDIUM,
                  "discovery.ownerless_prod_system",
                  f"Prod voice system {name} has no owner",
                  "A production voice system records no owning "
                  "team, so dialplan/trunk changes and toll-fraud "
                  "alerts have no accountable holder.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Assign an owning team or disable "
                              "the system.",
                  cwe="CWE-862")
        if system["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_system",
                  f"Active voice system {name} owned by terminated "
                  f"holder",
                  "The recorded owner has left, so trunk "
                  "credentials and dialplan exceptions may be "
                  "unreviewed.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Reassign ownership and re-review "
                              "trunks/extensions.",
                  cwe="CWE-613", attack="T1078")
        if critical and system["review_days"] is not None and \
                system["review_days"] > ACCESS_REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_access_review_critical_system",
                  f"Stale access review in critical system {name}",
                  "Extension/trunk/admin access on a critical "
                  "system has not been reviewed within a year.",
                  subject=subject,
                  evidence=f"system={name} "
                           f"days={int(system['review_days'])}",
                  remediation="Review extensions, trunks and admins.",
                  cwe="CWE-778")

    # Call-event aggregates (provided data, never VERIFIED).
    for event in _shadow_events(snap):
        c.add(Severity.HIGH,
              "discovery.call_event_unknown_system",
              f"Call event for unknown voice system "
              f"{event['system']}",
              "Successful call aggregates reference a system "
              "absent from the supplied corpus: a shadow PBX/SBC "
              "or an unregistered trunk. Aggregates are provided "
              "data, not a live probe.",
              subject=f"system:{event['key']}",
              evidence=f"system={event['system']} "
                       f"action={event['action']}",
              remediation="Register the system in the inventory "
                          "or disable its trunks.",
              cwe="CWE-862", attack="T1078")
    known = {s["key"] for s in systems}
    for event in snap["events"]:
        if event["status"] not in _SUCCESS:
            continue
        if event["key"] not in known:
            continue
        if event["actor_type"] in _ANON_ACTORS and \
                event["external"] is True:
            c.add(Severity.HIGH,
                  "discovery.call_event_anonymous_external_call",
                  f"Anonymous external call via {event['system']}",
                  "Call aggregates show a successful external/"
                  "PSTN call by an anonymous/guest caller: the "
                  "toll-fraud shape. Aggregates are provided "
                  "data, not a live probe.",
                  subject=f"system:{event['key']}",
                  evidence=f"system={event['system']} "
                           f"actor={event['actor_type']}",
                  remediation="Disable anonymous PSTN access and "
                              "review the dialplan context.",
                  cwe="CWE-862", attack="T1078")

    return c.findings, _inventory(snap)


def analyze_voip_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two voice-system corpora.

    Only regressions fire: identical snapshots and improvements are
    twin controls producing no findings.
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()
    base_by_key = {s["key"]: s for s in base["systems"]}
    cur_by_key = {s["key"]: s for s in cur["systems"]}

    newly_shared = _shared_fingerprints(cur) - \
        _shared_fingerprints(base)
    for fp in sorted(newly_shared):
        holders = sorted({name for name, _ in
                          _fingerprint_holders(cur).get(fp, [])})
        c.add(Severity.HIGH,
              "diff.trunk_credential_fingerprint_newly_shared",
              "Trunk credential fingerprint newly shared across "
              "systems",
              "A trunk credential fingerprint that was unique in "
              "the baseline is now shared across systems.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(holders)[:250],
              remediation="One credential per system; rotate.",
              cwe="CWE-798", attack="T1552")

    # (field, check, severity, title, remediation, cwe, attack,
    #  prod_only) for boolean False->True regressions.
    bool_regressions = (
        ("srtp_off", "diff.srtp_disabled_since_baseline",
         Severity.HIGH, "SRTP disabled since baseline",
         "Re-require SRTP on endpoints/trunks/bridges.",
         "CWE-311", "T1040", False),
        ("anonymous_calling", "diff.anonymous_calling_introduced",
         Severity.HIGH, "Anonymous calling introduced",
         "Disable anonymous/guest calling.",
         "CWE-862", "T1078", False),
        ("open_registrar", "diff.open_registrar_introduced",
         Severity.CRITICAL, "Open registrar introduced",
         "Restrict domains/sources and require auth.",
         "CWE-862", "T1078", False),
        ("premium_unrestricted",
         "diff.premium_rate_unrestricted_introduced",
         Severity.HIGH, "Premium-rate dialling became unrestricted",
         "Block premium-rate ranges by default.",
         "CWE-284", "T1078", False),
        ("emergency_off", "diff.emergency_calling_removed",
         Severity.HIGH, "Emergency calling removed",
         "Restore emergency calling with dispatchable location.",
         "CWE-693", "", False),
        ("recording_unencrypted", "diff.recording_encryption_removed",
         Severity.HIGH, "Recording encryption removed",
         "Re-encrypt recordings at rest/in transit.",
         "CWE-311", "T1552", False),
        ("passcode_off", "diff.meeting_passcode_requirement_removed",
         Severity.MEDIUM, "Meeting passcode requirement removed",
         "Require passcodes for all meetings.",
         "CWE-862", "T1078", False),
        ("management_exposed", "diff.sbc_management_newly_exposed",
         Severity.HIGH, "SBC/PBX management newly exposed",
         "Bind management to admin network/VPN with MFA/ACLs.",
         "CWE-284", "T1190", False),
        ("rate_limiting_off", "diff.rate_limiting_removed",
         Severity.MEDIUM, "Rate limiting removed",
         "Re-enable SBC/registrar rate limits and banning.",
         "CWE-770", "T1498", False),
        ("stir_shaken_off", "diff.stir_shaken_disabled_since_baseline",
         Severity.MEDIUM, "STIR/SHAKEN disabled since baseline",
         "Re-enable attestation; restrict caller ID.",
         "CWE-347", "T1566", False),
    )
    rank_regressions = (
        ("international_rank", "diff.international_dialing_broadened",
         "International dialling broadened",
         "Restore baseline international restrictions."),
        ("forwarding_rank", "diff.external_forwarding_broadened",
         "External call forwarding broadened",
         "Restore baseline forwarding restrictions."),
        ("guest_rank", "diff.guest_access_broadened",
         "UC guest access broadened",
         "Restore guest/federation restrictions."),
    )

    for key, system in sorted(cur_by_key.items()):
        prior = base_by_key.get(key)
        if prior is None:
            continue
        name, subject = system["name"], f"system:{key}"
        if system["is_prod"] and prior["cleartext_sip"] is False \
                and system["cleartext_sip"] is True:
            c.add(Severity.HIGH,
                  "diff.cleartext_sip_introduced_prod",
                  f"Cleartext SIP introduced in prod system {name}",
                  "A production system that required TLS in the "
                  "baseline now permits cleartext SIP.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Restore SIP-over-TLS requirement.",
                  cwe="CWE-319", attack="T1040")
        for field, check, sev, title, rem, cwe, attack, _ in \
                bool_regressions:
            if prior[field] is False and system[field] is True:
                c.add(sev, check, f"{title} in {name}",
                      "Posture regressed against the baseline "
                      "snapshot for this system.",
                      subject=subject, evidence=f"system={name}",
                      remediation=rem, cwe=cwe, attack=attack)
        for field, check, title, rem in rank_regressions:
            if prior[field] is not None and \
                    system[field] is not None and \
                    system[field] > prior[field]:
                c.add(Severity.HIGH, check, f"{title} in {name}",
                      "Access rank broadened against the baseline "
                      "snapshot for this system.",
                      subject=subject,
                      evidence=f"system={name} "
                               f"{prior[field]}->{system[field]}",
                      remediation=rem, cwe="CWE-284",
                      attack="T1078")
        was_owned = bool(prior["owner"]) and \
            prior["owner_status"] not in _TERMINATED
        now_unowned = (system["owner_present"]
                       and not system["owner"]) or \
            system["owner_status"] in _TERMINATED
        if was_owned and now_unowned:
            c.add(Severity.MEDIUM,
                  "diff.system_became_ownerless_or_terminated",
                  f"Voice system {name} became ownerless or "
                  f"terminated-owned",
                  "Ownership was lost between snapshots, leaving "
                  "trunks/dialplan unaccountable.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862")
        if prior["decommissioned"] and prior["enabled"] is False \
                and system["decommissioned"] \
                and system["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_system_newly_enabled",
                  f"Decommissioned voice system {name} newly enabled",
                  "A decommissioned system that was disabled in "
                  "the baseline is enabled again.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Disable it or un-archive with owner "
                              "and baseline policy.",
                  cwe="CWE-862", attack="T1078")
        if prior["review_days"] is not None and \
                system["review_days"] is not None and \
                prior["review_days"] <= ACCESS_REVIEW_STALE_DAYS < \
                system["review_days"]:
            c.add(Severity.MEDIUM,
                  "diff.access_review_staleness_crossed_threshold",
                  f"Access-review staleness crossed threshold in "
                  f"{name}",
                  "Extension/trunk/admin access review aged past "
                  "one year between snapshots.",
                  subject=subject,
                  evidence=f"system={name} "
                           f"days={int(system['review_days'])}",
                  remediation="Run the access review.",
                  cwe="CWE-778")

    base_shadow = {e["key"] for e in _shadow_events(base)}
    for event in _shadow_events(cur):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_call_event",
              f"New shadow call event for {event['system']}",
              "Successful call aggregates for a system absent "
              "from the corpus appeared since the baseline: a "
              "shadow PBX/SBC or unregistered trunk. Aggregates "
              "are provided data, not a live probe.",
              subject=f"system:{event['key']}",
              evidence=f"system={event['system']} "
                       f"action={event['action']}",
              remediation="Register the system or disable its "
                          "trunks.",
              cwe="CWE-862", attack="T1078")

    inventory = {
        "baseline": _inventory(base), "current": _inventory(cur),
        "intel_version": VOIP_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }
    return c.findings, inventory
