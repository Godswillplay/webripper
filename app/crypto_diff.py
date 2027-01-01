"""Crypto/TLS corpus discovery + snapshot differential (Wave 25 D4).

Single-endpoint analysis (``app.crypto_tls``) scores one certificate,
TLS posture record or source file in isolation.  Dedicated
certificate/TLS posture platforms also answer two cross-endpoint
questions, offline, from data the operator already holds (TLS
endpoint/certificate snapshot exports -- endpoint, environment, owner,
protocol/cipher posture, certificate issuer/validity/key/SAN facts,
HSTS/OCSP/compression/renegotiation posture, key fingerprints and the
posture/cert export itself -- plus handshake-event aggregates):

* **Discovery** -- given a corpus of endpoint snapshots plus
  handshake-event aggregates, discover the endpoint/key graph inside
  it.  Each endpoint's export is run through the real base analyzers
  (TLS posture + certificate chain), then correlated across the
  corpus: end-of-life protocols, weak ciphers, missing forward
  secrecy, cleartext HTTP, expired/self-signed/weak-signature/
  weak-key/SAN-mismatched/broad-wildcard/weak-CA/incomplete-chain
  certificates, compression, insecure renegotiation, weak DH/curve
  parameters, missing HSTS/OCSP stapling in prod endpoints,
  certificates expiring soon on critical endpoints, key fingerprints
  shared across endpoints (and between prod and non-prod), TLS-policy
  drift outliers, ownerless/terminated-owner/decommissioned-but-
  enabled endpoints, duplicate identities, stale certificate reviews,
  and handshake events for unknown endpoints or negotiating weak
  protocol/cipher.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: EOL protocol, weak cipher, cleartext HTTP,
  self-signed/weak-signature/weak-key/SAN-mismatch/weak-CA/
  incomplete-chain certificate, compression or insecure
  renegotiation introduced, forward secrecy/HSTS/OCSP stapling lost,
  a certificate expiring since baseline, keys newly shared, owners
  lost, decommissioned endpoints newly enabled, review staleness
  crossing threshold, and new shadow handshake events.  Identical
  snapshots and improvements produce no findings (twin controls).

Nothing is contacted or changed; key values are never read (only
operator-supplied fingerprints match); this organ never probes a TLS
endpoint -- the existing authorized live lane in ``app.crypto_tls``
keeps its own rails and is untouched.  Findings are static
observations at POSSIBLE confidence (``tier="observed"``), never
VERIFIED -- handshake-event aggregates are provided data, not a live
probe by this lane.  Absence findings require explicit fields: a
partial export that omits protocol, cipher, certificate or owner
settings invents nothing.  Discovery is corpus-seeded offline by
design: it finds relationships inside supplied snapshots/events, it
does not crawl DNS/CT/the internet, and an endpoint absent from the
supplied corpus is invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

CRYPTO_INTEL_VERSION = "2027-01-01.1"
MAX_ENDPOINTS = 500
MAX_EVENTS = 20000
CERT_REVIEW_STALE_DAYS = 365
EXPIRING_SOON_DAYS = 30

CHECK_IDS: Tuple[str, ...] = (
    "crypto.discovery.eol_protocol_prod_endpoint",
    "crypto.discovery.weak_cipher_prod_endpoint",
    "crypto.discovery.no_forward_secrecy_prod_endpoint",
    "crypto.discovery.cleartext_http_prod_endpoint",
    "crypto.discovery.expired_cert_prod_endpoint",
    "crypto.discovery.expiring_soon_critical_endpoint",
    "crypto.discovery.self_signed_prod_endpoint",
    "crypto.discovery.weak_signature_prod_endpoint",
    "crypto.discovery.weak_key_prod_endpoint",
    "crypto.discovery.san_mismatch_prod_endpoint",
    "crypto.discovery.wildcard_too_broad_prod_endpoint",
    "crypto.discovery.weak_ca_issuer_prod_endpoint",
    "crypto.discovery.chain_incomplete_prod_endpoint",
    "crypto.discovery.compression_prod_endpoint",
    "crypto.discovery.insecure_renegotiation_prod_endpoint",
    "crypto.discovery.weak_dh_curve_prod_endpoint",
    "crypto.discovery.hsts_missing_prod_endpoint",
    "crypto.discovery.ocsp_stapling_missing_prod_endpoint",
    "crypto.discovery.key_fingerprint_shared_across_endpoints",
    "crypto.discovery.key_fingerprint_shared_prod_nonprod",
    "crypto.discovery.tls_policy_drift_outlier",
    "crypto.discovery.ownerless_prod_endpoint",
    "crypto.discovery.terminated_owner_active_endpoint",
    "crypto.discovery.decommissioned_endpoint_still_enabled",
    "crypto.discovery.duplicate_endpoint_identity",
    "crypto.discovery.stale_cert_review_critical_endpoint",
    "crypto.discovery.handshake_event_unknown_endpoint",
    "crypto.discovery.handshake_event_weak_negotiated",
    "crypto.diff.eol_protocol_introduced_prod",
    "crypto.diff.weak_cipher_introduced",
    "crypto.diff.forward_secrecy_lost",
    "crypto.diff.cleartext_http_introduced",
    "crypto.diff.cert_expired_since_baseline",
    "crypto.diff.self_signed_introduced",
    "crypto.diff.weak_signature_introduced",
    "crypto.diff.weak_key_introduced",
    "crypto.diff.san_mismatch_introduced",
    "crypto.diff.weak_ca_issuer_introduced",
    "crypto.diff.chain_incomplete_introduced",
    "crypto.diff.compression_introduced",
    "crypto.diff.renegotiation_weakened",
    "crypto.diff.hsts_removed",
    "crypto.diff.ocsp_stapling_removed",
    "crypto.diff.key_fingerprint_newly_shared",
    "crypto.diff.endpoint_became_ownerless_or_terminated",
    "crypto.diff.decommissioned_endpoint_newly_enabled",
    "crypto.diff.cert_review_staleness_crossed_threshold",
    "crypto.diff.new_shadow_handshake_event",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful event statuses, end-of-life
# protocol versions, weak cipher tokens, weak signature algorithms,
# weak curves, distrusted/weak CA issuer names, and first-party
# endpoint prefixes whose handshake events are expected even when an
# endpoint registry export omits them (synthetic monitors / scanners).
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
            "completed", "accepted", "established", "negotiated",
            "permitted"}
EOL_PROTOCOLS = {"sslv2", "ssl2", "sslv3", "ssl3", "tlsv10", "tls10",
                 "tlsv1", "tls1", "tlsv11", "tls11", "dtlsv10",
                 "dtls10", "dtlsv1", "dtls1"}
MODERN_PROTOCOLS = {"tlsv12", "tls12", "tlsv13", "tls13", "dtlsv12",
                    "dtls12", "dtlsv13", "dtls13"}
WEAK_CIPHER_TOKENS = {"RC4", "ARC4", "DES", "3DES", "NULL", "EXP",
                      "EXPORT", "EXP40", "ADH", "AECDH", "ANON",
                      "MD5", "IDEA", "SEED"}
WEAK_SIGNATURE_TOKENS = ("md5", "md2", "sha1")
WEAK_CURVES = {"secp192r1", "prime192v1", "secp192k1", "secp224r1",
               "secp224k1", "p192", "p224"}
# Issuers distrusted by major root programs after mis-issuance or
# compromise, plus plainly non-production CA labels.  Matched as
# substrings of the alphanumeric-normalised issuer name.
WEAK_CA_ISSUERS = ("diginotar", "wosign", "startcom", "cnnic",
                   "symantec", "testca", "exampleca", "untrustedca",
                   "localhostca", "fakeca")
WEAK_CA_TRUST = {"distrusted", "untrusted", "weak", "revoked",
                 "compromised"}
KNOWN_ENDPOINT_PREFIXES = (
    "system-", "system_", "monitoring-", "healthcheck-",
    "tls-scanner-", "synthetic-", "probe-", "scanner-",
    "uptime-", "canary-",
)
_MULTI_PART_SUFFIXES = {"co.uk", "gov.uk", "ac.uk", "com.au",
                        "co.nz", "com.br", "co.jp", "co.in",
                        "com.cn", "co.za", "com.mx", "co.kr"}


def _known_endpoint(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_ENDPOINT_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="crypto_tls", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id,
                  "crypto_kind": check_id,
                  "lane": "crypto_tls",
                  "mode_lane": "crypto_tls",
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
        check_id = f"crypto.{check}"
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
                 "allowed", "present", "complete"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "absent", "missing", "incomplete"):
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


def _any_flag(src: Dict[str, Any], value: bool, *keys: str) -> bool:
    """True if any synonymous field states ``value`` (a bad fact in
    any spelling wins over a contradictory summary field)."""
    return any(_bool(src[k]) is value for k in keys
               if k in src and src[k] is not None)


def _hostname_of(name: str) -> str:
    host = name.strip().lower()
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", host)
    host = host.split("/")[0].split("@")[-1]
    if host.startswith("["):
        return host.split("]")[0].strip("[]")
    return host.split(":")[0].rstrip(".")


def _endpoint_key(name: str) -> str:
    key = name.strip().lower()
    key = re.sub(r"^[a-z][a-z0-9+.-]*://", "", key)
    return key.rstrip("/").rstrip(".")


def _export_of(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    for key in ("export", "posture_export", "tls_export",
                "artifact", "bundle"):
        value = raw.get(key)
        if isinstance(value, dict) and value:
            return value
    return None


_BUNDLE_KEYS = ("crypto_corpus", "tls_corpus", "endpoint_snapshots",
                "tls_snapshots", "cert_snapshots",
                "handshake_events", "baseline_snapshot",
                "current_snapshot")


def _base_kinds(raw: Dict[str, Any], hostname: str) -> Set[str]:
    """Run the real base analyzers over the nested posture/cert export."""
    export = _export_of(raw)
    if not export:
        return set()
    # Never recurse into corpus/differential bundles from an export.
    export = {k: v for k, v in export.items() if k not in _BUNDLE_KEYS}
    if not export:
        return set()
    from .crypto_tls import (analyze_certificate_chain,
                             analyze_tls_posture)
    kinds: Set[str] = set()
    try:
        posture = export.get("tls") if isinstance(
            export.get("tls"), dict) else export
        for finding in analyze_tls_posture(posture):
            kinds.add(str(finding.metadata.get("crypto_kind", "")))
        certs = export.get("certificates") or export.get("certs")
        if isinstance(certs, list) and certs:
            for finding in analyze_certificate_chain(
                    certs, hostname=hostname):
                kinds.add(str(finding.metadata.get("crypto_kind", "")))
        elif isinstance(export.get("certificate"), dict):
            for finding in analyze_certificate_chain(
                    [export["certificate"]], hostname=hostname):
                kinds.add(str(finding.metadata.get("crypto_kind", "")))
    except Exception:
        return kinds
    return kinds


def _protocol_token(value: Any) -> str:
    return _norm_token(value)


def _cipher_weak(name: Any) -> bool:
    upper = str(name or "").upper()
    if not upper:
        return False
    tokens = [t for t in re.split(r"[-_:]", upper) if t]
    if "DES-CBC3" in upper or "3DES" in upper:
        return True
    return any(t in WEAK_CIPHER_TOKENS for t in tokens)


def _cipher_static_rsa(name: Any) -> bool:
    upper = str(name or "").upper().strip()
    if not upper:
        return False
    if upper.startswith("TLS_RSA_WITH"):
        return True
    tokens = [t for t in re.split(r"[-_:]", upper) if t]
    return bool(tokens) and tokens[0] == "RSA"


def _fingerprints(raw: Dict[str, Any]) -> Set[str]:
    fps: Set[str] = set()
    for key in ("key_fingerprints", "private_key_fingerprints",
                "certificate_key_fingerprints", "fingerprints",
                "credential_fingerprints"):
        for value in _as_list(raw.get(key)):
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    for key_rec in _dicts(raw.get("keys")) + \
            _dicts(raw.get("certificates")):
        for key in ("fingerprint", "key_fingerprint",
                    "private_key_fingerprint"):
            value = key_rec.get(key)
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    return fps


def _str_list(value: Any) -> List[str]:
    if isinstance(value, str):
        return [v.strip() for v in re.split(r"[,;\s]+", value)
                if v.strip()]
    return [str(v) for v in _as_list(value)
            if isinstance(v, (str, int, float)) and str(v).strip()]


def _normalise_endpoint(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "tls", "tls_posture", "policy",
                  "certificate", "cert")
    name = str(_first(src, "endpoint", "hostname", "host", "name",
                      "domain", "id") or "unnamed-endpoint")
    hostname = _hostname_of(
        str(_first(src, "hostname", "host", "domain") or name))
    base = _base_kinds(raw, hostname)
    endpoint_id = str(_first(src, "endpoint_id", "asset_id",
                             "cert_id") or "")
    env = _norm_token(_first(src, "environment", "env", "tier"))
    criticality = _norm_token(_first(src, "criticality",
                                     "importance"))
    status = _norm_token(_first(src, "status", "lifecycle",
                                "lifecycle_status"))
    enabled = _flag(src, "enabled", "active", "in_service", "online")
    owner_present = _present(src, "owner", "owning_team",
                             "admin_owner")
    owner = str(_first(src, "owner", "owning_team", "admin_owner")
                or "")
    owner_status = _norm_token(_first(src, "owner_status",
                                      "owner_state"))

    def flag_or_base(keys: Tuple[str, ...], base_kinds: Set[str],
                     invert: bool = False) -> Optional[bool]:
        # A bad fact in the nested export, or in any synonymous
        # snapshot field, wins over a contradictory summary field.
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

    # Protocols / ciphers (explicit lists, summary flags, base export).
    protocols = _str_list(_first(src, "protocols",
                                 "supported_protocols",
                                 "tls_versions"))
    min_proto = _protocol_token(_first(src, "min_protocol",
                                       "minimum_tls_version",
                                       "min_tls_version"))
    proto_tokens = {_protocol_token(p) for p in protocols}
    if min_proto:
        proto_tokens.add(min_proto)
    eol_protocol = flag_or_base(
        ("eol_protocol_enabled", "legacy_protocol_enabled",
         "weak_protocol_enabled"),
        {"tls-weak-protocol"})
    if proto_tokens:
        eol_protocol = bool(proto_tokens & EOL_PROTOCOLS) or \
            eol_protocol is True
    ciphers = []
    for entry in _as_list(_first(src, "ciphers", "cipher_suites",
                                 "supported_ciphers")):
        if isinstance(entry, dict):
            ciphers.append(str(entry.get("name")
                               or entry.get("cipher") or ""))
        else:
            ciphers.append(str(entry))
    ciphers = [c for c in ciphers if c.strip()]
    weak_cipher = flag_or_base(
        ("weak_cipher_enabled", "weak_ciphers_enabled"),
        {"cipher-rc4", "cipher-des", "cipher-3des", "cipher-null",
         "cipher-export", "cipher-anon", "cipher-md5",
         "cipher-legacy", "cipher-weak-bits"})
    if ciphers:
        weak_cipher = any(_cipher_weak(c) for c in ciphers) or \
            weak_cipher is True
    no_fs = flag_or_base(
        ("static_rsa_enabled", "no_forward_secrecy"),
        {"cipher-no-forward-secrecy"})
    fs_flag = _flag(src, "forward_secrecy", "forward_secrecy_enabled",
                    "pfs_enabled")
    if fs_flag is False:
        no_fs = True
    elif fs_flag is True and no_fs is None:
        no_fs = False
    if ciphers:
        no_fs = any(_cipher_static_rsa(c) for c in ciphers) or \
            no_fs is True
    scheme = str(_first(src, "scheme", "protocol_scheme") or "") \
        .strip().lower()
    cleartext = flag_or_base(
        ("cleartext_http_enabled", "cleartext_enabled",
         "http_enabled"),
        {"crypto_tls.live.cleartext_target"})
    if scheme == "http":
        cleartext = True
    elif scheme == "https" and cleartext is None:
        cleartext = False
    if _any_flag(src, False, "https_enabled", "tls_enabled"):
        cleartext = True

    # Certificate facts.
    days_to_expiry = None
    for key in ("days_to_expiry", "cert_days_to_expiry",
                "days_until_expiry", "expires_in_days",
                "certificate_days_to_expiry"):
        value = _num(src.get(key))
        if value is not None:
            # The soonest stated expiry wins over a rosier summary.
            days_to_expiry = value if days_to_expiry is None else \
                min(days_to_expiry, value)
    expired = flag_or_base(("cert_expired", "certificate_expired",
                            "expired"),
                           {"cert-expired"})
    if days_to_expiry is not None:
        expired = days_to_expiry < 0 or expired is True
    subject = str(_first(src, "subject", "cert_subject") or "")
    issuer = str(_first(src, "issuer", "cert_issuer", "ca",
                        "issuing_ca") or "")
    self_signed = flag_or_base(
        ("self_signed", "self_signed_cert", "certificate_self_signed"),
        {"cert-self-signed"})
    if subject and issuer and subject.strip().lower() == \
            issuer.strip().lower():
        self_signed = True
    sig_alg = _norm_token(_first(src, "signature_algorithm",
                                 "sig_alg", "cert_signature_algorithm"))
    weak_signature = flag_or_base(
        ("weak_signature", "weak_cert_signature"),
        {"cert-weak-signature"})
    if sig_alg:
        weak_signature = any(tok in sig_alg
                             for tok in WEAK_SIGNATURE_TOKENS) or \
            weak_signature is True
    key_alg = _norm_token(_first(src, "key_algorithm",
                                 "public_key_algorithm"))
    pk = src.get("public_key")
    if isinstance(pk, dict):
        key_alg = key_alg or _norm_token(pk.get("algorithm"))
    key_bits = _num(_first(src, "key_bits", "rsa_bits",
                           "public_key_bits"))
    if key_bits is None and isinstance(pk, dict):
        key_bits = _num(pk.get("bits"))
    curve = _norm_token(_first(src, "curve", "key_curve",
                               "ec_curve"))
    if not curve and isinstance(pk, dict):
        curve = _norm_token(pk.get("curve"))
    weak_key = flag_or_base(("weak_key", "weak_cert_key"),
                            {"cert-weak-key"})
    if key_bits is not None:
        if key_alg.startswith(("ec", "ecdsa")):
            weak_key = key_bits < 256 or weak_key is True
        elif key_alg.startswith(("ed25519", "ed448", "mldsa")):
            weak_key = False if weak_key is None else weak_key
        else:
            weak_key = key_bits < 2048 or weak_key is True
    if curve in WEAK_CURVES:
        weak_key = True
    sans = [s.strip().lower().rstrip(".") for s in _str_list(
        _first(src, "san", "sans", "san_dns", "dns_names"))]
    san_mismatch = flag_or_base(
        ("san_mismatch", "hostname_mismatch", "cert_name_mismatch"),
        {"cert-san-mismatch"})
    if sans and hostname:
        def _matches(san: str) -> bool:
            if san.startswith("*."):
                suffix = san[2:]
                return hostname.endswith("." + suffix) and \
                    hostname.count(".") == suffix.count(".") + 1
            return hostname == san
        san_mismatch = not any(_matches(s) for s in sans) or \
            san_mismatch is True
    wildcard_broad = flag_or_base(
        ("wildcard_too_broad", "broad_wildcard"),
        {"cert-wildcard-too-broad", "cert-wildcard-partial"})
    for san in sans:
        if san == "*" or (san.startswith("*.") and
                          (san[2:].count(".") == 0 or
                           san[2:] in _MULTI_PART_SUFFIXES)):
            wildcard_broad = True
    if sans and wildcard_broad is None:
        wildcard_broad = False
    weak_ca = flag_or_base(("weak_ca", "distrusted_ca"),
                           set())
    ca_trust = _norm_token(_first(src, "ca_trust_status",
                                  "issuer_trust", "ca_status"))
    if ca_trust in WEAK_CA_TRUST:
        weak_ca = True
    if issuer:
        issuer_norm = _norm_token(issuer)
        weak_ca = any(tok in issuer_norm
                      for tok in WEAK_CA_ISSUERS) or \
            weak_ca is True
    chain_incomplete = flag_or_base(
        ("chain_incomplete", "incomplete_chain"),
        {"chain-incomplete", "chain-issuer-not-ca"})
    if _any_flag(src, False, "chain_complete",
                 "certificate_chain_complete"):
        chain_incomplete = True
    elif _any_flag(src, True, "chain_complete",
                   "certificate_chain_complete") and \
            chain_incomplete is None:
        chain_incomplete = False
    chain_status = _norm_token(_first(src, "chain_status"))
    if chain_status in ("incomplete", "broken", "missingintermediate"):
        chain_incomplete = True
    elif chain_status in ("complete", "valid") and \
            chain_incomplete is None:
        chain_incomplete = False

    compression = flag_or_base(
        ("compression", "tls_compression", "compression_enabled"),
        {"tls-compression"})
    renegotiation = flag_or_base(
        ("insecure_renegotiation",),
        {"tls-insecure-renegotiation"})
    if _any_flag(src, False, "secure_renegotiation",
                 "secure_renegotiation_enabled"):
        renegotiation = True
    elif _any_flag(src, True, "secure_renegotiation",
                   "secure_renegotiation_enabled") and \
            renegotiation is None:
        renegotiation = False
    reneg_value = _norm_token(_first(src, "renegotiation"))
    if reneg_value in ("insecure", "clientinitiated"):
        renegotiation = True
    dh_bits = _num(_first(src, "dh_bits", "dh_param_bits"))
    groups = [_norm_token(g) for g in _str_list(
        _first(src, "curves", "supported_groups", "groups"))]
    weak_dh_curve = flag_or_base(
        ("weak_dh", "weak_curve", "weak_key_exchange"),
        {"tls-weak-dh", "tls-weak-curve"})
    if dh_bits is not None:
        weak_dh_curve = dh_bits < 2048 or weak_dh_curve is True
    if curve in WEAK_CURVES or any(g in WEAK_CURVES for g in groups):
        weak_dh_curve = True
    elif groups and weak_dh_curve is None:
        weak_dh_curve = False
    hsts_missing = flag_or_base(("hsts_missing",), {"hsts-missing"})
    if _any_flag(src, False, "hsts_enabled", "hsts"):
        hsts_missing = True
    elif _any_flag(src, True, "hsts_enabled", "hsts") and \
            hsts_missing is None:
        hsts_missing = False
    hsts_max_age = _num(_first(src, "hsts_max_age", "hsts_maxage"))
    if hsts_max_age is not None:
        hsts_missing = hsts_max_age == 0 or hsts_missing is True
    headers = src.get("headers")
    if isinstance(headers, dict) and headers:
        has_hsts = any(str(k).lower() == "strict-transport-security"
                       for k in headers)
        hsts_missing = not has_hsts or hsts_missing is True
    ocsp_missing = flag_or_base(("ocsp_stapling_missing",),
                                {"tls-no-ocsp-stapling"})
    if _any_flag(src, False, "ocsp_stapling",
                 "ocsp_stapling_enabled"):
        ocsp_missing = True
    elif _any_flag(src, True, "ocsp_stapling",
                   "ocsp_stapling_enabled") and \
            ocsp_missing is None:
        ocsp_missing = False

    def _max_num(*keys: str) -> Optional[float]:
        vals = [v for v in (_num(src.get(k)) for k in keys)
                if v is not None]
        return max(vals) if vals else None

    review_days = _max_num("last_cert_review_days_ago",
                           "cert_review_days_ago",
                           "days_since_cert_review",
                           "last_access_review_days_ago")
    decommissioned = status in _DECOMMISSIONED
    return {
        "name": name, "key": _endpoint_key(name),
        "hostname": hostname, "endpoint_id": endpoint_id,
        "env": env, "is_prod": env in _PROD,
        "is_nonprod": env in _NONPROD,
        "is_critical": criticality in _CRITICALITY or env in _PROD,
        "status": status, "decommissioned": decommissioned,
        "enabled": enabled,
        "active": not decommissioned and enabled is not False,
        "owner": owner, "owner_present": owner_present,
        "owner_status": owner_status,
        "eol_protocol": eol_protocol, "weak_cipher": weak_cipher,
        "no_forward_secrecy": no_fs, "cleartext": cleartext,
        "expired": expired, "days_to_expiry": days_to_expiry,
        "self_signed": self_signed,
        "weak_signature": weak_signature, "weak_key": weak_key,
        "san_mismatch": san_mismatch,
        "wildcard_broad": wildcard_broad, "weak_ca": weak_ca,
        "chain_incomplete": chain_incomplete,
        "compression": compression, "renegotiation": renegotiation,
        "weak_dh_curve": weak_dh_curve,
        "hsts_missing": hsts_missing, "ocsp_missing": ocsp_missing,
        "policy_group": str(_first(src, "policy_group",
                                   "tls_policy_group") or ""),
        "review_days": review_days,
        "fingerprints": _fingerprints(src),
        "base_kinds": base,
    }


def _normalise_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    endpoint = str(_first(entry, "endpoint", "hostname", "host",
                          "endpoint_name", "server_name", "sni")
                   or "")
    protocol = _protocol_token(_first(
        entry, "negotiated_protocol", "protocol", "tls_version",
        "version"))
    cipher = str(_first(entry, "negotiated_cipher", "cipher",
                        "cipher_suite") or "")
    return {
        "endpoint": endpoint, "key": _endpoint_key(endpoint),
        "hostname": _hostname_of(endpoint),
        "protocol": protocol, "cipher": cipher,
        "status": _norm_token(_first(entry, "status", "result",
                                     "outcome", "disposition")),
        "weak": protocol in EOL_PROTOCOLS or _cipher_weak(cipher),
    }


_ENDPOINT_KEYS = ("endpoints", "crypto_corpus", "tls_corpus",
                  "endpoint_snapshots", "tls_snapshots",
                  "cert_snapshots", "hosts")
_EVENT_KEYS = ("handshake_events", "event_aggregates",
               "tls_events", "handshake_aggregates", "events")


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    endpoints_raw: List[Dict[str, Any]] = []
    events_raw: List[Dict[str, Any]] = []
    if isinstance(data, dict):
        for key in _ENDPOINT_KEYS:
            if isinstance(data.get(key), list):
                endpoints_raw = _dicts(data[key])
                break
        if not endpoints_raw and _present(data, "endpoint",
                                          "hostname", "host"):
            endpoints_raw = [data]
        for key in _EVENT_KEYS:
            if isinstance(data.get(key), list):
                events_raw = _dicts(data[key])
                break
    elif isinstance(data, (list, tuple)):
        endpoints_raw = _dicts(list(data))
    return {
        "endpoints": [_normalise_endpoint(e)
                      for e in endpoints_raw[:MAX_ENDPOINTS]],
        "events": [_normalise_event(e)
                   for e in events_raw[:MAX_EVENTS]],
        "events_present": bool(events_raw),
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    endpoints = snap["endpoints"]
    return {
        "endpoints": len(endpoints),
        "prod_endpoints": sum(1 for e in endpoints if e["is_prod"]),
        "critical_endpoints": sum(1 for e in endpoints
                                  if e["is_critical"]),
        "events": len(snap["events"]),
        "intel_version": CRYPTO_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }


def _kind(endpoint: Dict[str, Any]) -> str:
    if endpoint["is_prod"]:
        return "prod"
    if endpoint["is_nonprod"]:
        return "nonprod"
    return "standard"


def _fingerprint_holders(snap: Dict[str, Any]
                         ) -> Dict[str, List[Tuple[str, str]]]:
    holders: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    for endpoint in snap["endpoints"]:
        for fp in endpoint["fingerprints"]:
            holders[fp].append((endpoint["name"], _kind(endpoint)))
    return holders


def _shared_fingerprints(snap: Dict[str, Any]) -> Set[str]:
    return {fp for fp, holders in _fingerprint_holders(snap).items()
            if len({name for name, _ in holders}) >= 2}


def _known_keys(snap: Dict[str, Any]) -> Set[str]:
    known: Set[str] = set()
    for endpoint in snap["endpoints"]:
        known.add(endpoint["key"])
        known.add(endpoint["hostname"])
        if endpoint["endpoint_id"]:
            known.add(endpoint["endpoint_id"].lower())
    return known


def _shadow_events(snap: Dict[str, Any]) -> List[Dict[str, Any]]:
    known = _known_keys(snap)
    return [e for e in snap["events"]
            if e["key"] and e["key"] not in known
            and e["hostname"] not in known
            and not _known_endpoint(e["endpoint"])
            and e["status"] in _SUCCESS]


# (field, check, severity, title, remediation, cwe, attack, scope)
# scope: "prod" or "critical".
_PROD_CHECKS = (
    ("eol_protocol", "discovery.eol_protocol_prod_endpoint",
     Severity.HIGH, "End-of-life TLS protocol in prod endpoint",
     "Disable SSLv2/SSLv3/TLS 1.0/TLS 1.1; TLS 1.2+ (prefer 1.3).",
     "CWE-326", "T1040", "prod"),
    ("weak_cipher", "discovery.weak_cipher_prod_endpoint",
     Severity.HIGH, "Weak cipher suite in prod endpoint",
     "Offer only ECDHE/DHE + AEAD suites; drop RC4/DES/3DES/NULL/"
     "EXPORT/anon/MD5.", "CWE-327", "T1040", "prod"),
    ("no_forward_secrecy",
     "discovery.no_forward_secrecy_prod_endpoint",
     Severity.MEDIUM, "No forward secrecy in prod endpoint",
     "Drop static-RSA key transport; ECDHE/DHE only.",
     "CWE-327", "T1040", "prod"),
    ("cleartext", "discovery.cleartext_http_prod_endpoint",
     Severity.HIGH, "Cleartext HTTP in prod endpoint",
     "Serve HTTPS with TLS 1.2+ and redirect HTTP to it.",
     "CWE-319", "T1040", "prod"),
    ("expired", "discovery.expired_cert_prod_endpoint",
     Severity.CRITICAL, "Expired certificate in prod endpoint",
     "Renew the certificate and automate renewal.",
     "CWE-298", "T1557", "prod"),
    ("self_signed", "discovery.self_signed_prod_endpoint",
     Severity.HIGH, "Self-signed certificate in prod endpoint",
     "Use a certificate from a trusted (or properly distributed "
     "private) CA.", "CWE-295", "T1557", "prod"),
    ("weak_signature", "discovery.weak_signature_prod_endpoint",
     Severity.HIGH, "Weak certificate signature in prod endpoint",
     "Reissue with SHA-256 or stronger.", "CWE-327", "T1557", "prod"),
    ("weak_key", "discovery.weak_key_prod_endpoint",
     Severity.HIGH, "Weak certificate key in prod endpoint",
     "Rekey with RSA >=2048, ECDSA P-256+ or Ed25519.",
     "CWE-326", "T1557", "prod"),
    ("san_mismatch", "discovery.san_mismatch_prod_endpoint",
     Severity.HIGH, "Certificate SAN mismatch in prod endpoint",
     "Reissue covering the exact hostname in subjectAltName.",
     "CWE-295", "T1557", "prod"),
    ("wildcard_broad",
     "discovery.wildcard_too_broad_prod_endpoint",
     Severity.CRITICAL, "Overly broad wildcard in prod endpoint",
     "Reissue scoped to a domain you control.",
     "CWE-295", "T1557", "prod"),
    ("weak_ca", "discovery.weak_ca_issuer_prod_endpoint",
     Severity.HIGH, "Weak/distrusted CA issuer in prod endpoint",
     "Reissue from a CA in good standing with major root programs.",
     "CWE-295", "T1557", "prod"),
    ("chain_incomplete",
     "discovery.chain_incomplete_prod_endpoint",
     Severity.HIGH, "Incomplete certificate chain in prod endpoint",
     "Serve the full leaf + intermediate chain.",
     "CWE-295", "T1557", "prod"),
    ("compression", "discovery.compression_prod_endpoint",
     Severity.HIGH, "TLS compression in prod endpoint",
     "Disable TLS compression (CRIME).", "CWE-310", "T1040", "prod"),
    ("renegotiation",
     "discovery.insecure_renegotiation_prod_endpoint",
     Severity.HIGH, "Insecure renegotiation in prod endpoint",
     "Enable RFC 5746 secure renegotiation or disable it.",
     "CWE-295", "T1557", "prod"),
    ("weak_dh_curve", "discovery.weak_dh_curve_prod_endpoint",
     Severity.HIGH, "Weak DH/curve parameters in prod endpoint",
     "Use >=2048-bit DH (prefer ECDHE X25519/P-256+).",
     "CWE-326", "T1040", "prod"),
    ("hsts_missing", "discovery.hsts_missing_prod_endpoint",
     Severity.MEDIUM, "HSTS missing in prod endpoint",
     "Send Strict-Transport-Security over HTTPS.",
     "CWE-319", "T1557", "prod"),
    ("ocsp_missing",
     "discovery.ocsp_stapling_missing_prod_endpoint",
     Severity.LOW, "OCSP stapling missing in prod endpoint",
     "Enable OCSP stapling (Must-Staple where feasible).",
     "CWE-299", "", "prod"),
)


def discover_crypto_tls_corpus(
        corpus: Any, *, events: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over TLS endpoint/cert snapshots +
    handshake-event aggregates.

    ``corpus`` is a list of endpoint snapshots (or a snapshot dict
    with ``endpoints``/``crypto_corpus``); ``events`` is handshake-
    event aggregates.  Returns (findings, inventory).  Nothing is
    contacted or changed; no endpoint is probed.
    """
    snap = _normalise_snapshot(corpus)
    if events:
        snap["events"] = [_normalise_event(e)
                          for e in list(events)[:MAX_EVENTS]
                          if isinstance(e, dict)]
        snap["events_present"] = True
    c = _Collector()
    endpoints = snap["endpoints"]

    # Key fingerprints shared across endpoints.
    for fp, holders in sorted(_fingerprint_holders(snap).items()):
        names = {name for name, _ in holders}
        if len(names) < 2:
            continue
        c.add(Severity.HIGH,
              "discovery.key_fingerprint_shared_across_endpoints",
              "Key fingerprint shared across endpoints",
              "The same private-key fingerprint appears on more "
              "than one endpoint, so one leaked key impersonates "
              "every endpoint holding it. Fingerprint match only; "
              "key values are never read.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(sorted(names))[:250],
              remediation="One key pair per endpoint; rotate the "
                          "shared key everywhere.",
              cwe="CWE-798", attack="T1552")
        kinds = {kind for _, kind in holders}
        if "prod" in kinds and "nonprod" in kinds:
            c.add(Severity.HIGH,
                  "discovery.key_fingerprint_shared_prod_nonprod",
                  "Prod key fingerprint also in non-prod endpoint",
                  "A production endpoint key is also present on a "
                  "non-production endpoint, where weaker controls "
                  "expose the prod identity.",
                  subject=f"fingerprint:{fp[:32]}",
                  evidence="; ".join(sorted(names))[:250],
                  remediation="Separate prod/non-prod keys; rotate "
                              "the shared key.",
                  cwe="CWE-798", attack="T1552")

    # TLS-policy drift outliers within a policy group.
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for endpoint in endpoints:
        if endpoint["active"] and endpoint["policy_group"] \
                and endpoint["eol_protocol"] is not None:
            groups[endpoint["policy_group"]].append(endpoint)
    for group, members in sorted(groups.items()):
        bad = [e for e in members if e["eol_protocol"] is True]
        good = [e for e in members if e["eol_protocol"] is False]
        if len(members) >= 4 and len(bad) == 1 and len(good) >= 3:
            endpoint = bad[0]
            c.add(Severity.MEDIUM,
                  "discovery.tls_policy_drift_outlier",
                  f"EOL-protocol drift outlier in "
                  f"{endpoint['name']}",
                  "One endpoint in the TLS policy group still "
                  "offers an end-of-life protocol while its peers "
                  "do not, suggesting local drift from the group "
                  "baseline.",
                  subject=f"endpoint:{endpoint['key']}",
                  evidence=f"group={group} "
                           f"endpoint={endpoint['name']} "
                           f"peers_modern={len(good)}",
                  remediation="Re-apply the group TLS baseline or "
                              "record an approved exception.",
                  cwe="CWE-326", attack="T1040")

    # Duplicate endpoint identities.
    by_id: Dict[str, Set[str]] = defaultdict(set)
    for endpoint in endpoints:
        if endpoint["endpoint_id"]:
            by_id[endpoint["endpoint_id"].lower()].add(
                endpoint["name"])
    for endpoint_id, names in sorted(by_id.items()):
        if len(names) < 2:
            continue
        c.add(Severity.MEDIUM,
              "discovery.duplicate_endpoint_identity",
              "Duplicate endpoint identity in corpus",
              "Two corpus records carry the same endpoint id under "
              "different names, so posture for that endpoint may "
              "be split or double-counted.",
              subject=f"endpoint-id:{endpoint_id}",
              evidence="; ".join(sorted(names))[:250],
              remediation="Reconcile duplicate registry records.",
              cwe="CWE-1059")

    for endpoint in endpoints:
        name = endpoint["name"]
        subject = f"endpoint:{endpoint['key']}"
        if endpoint["decommissioned"] and \
                endpoint["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_endpoint_still_enabled",
                  f"Decommissioned endpoint {name} still enabled",
                  "A decommissioned/archived endpoint remains "
                  "enabled, so its certificate and TLS surface stay "
                  "reachable outside the managed estate.",
                  subject=subject,
                  evidence=f"endpoint={name} "
                           f"status={endpoint['status']}",
                  remediation="Disable the endpoint, or un-archive "
                              "it with an owner and baseline policy.",
                  cwe="CWE-862", attack="T1078")
        if not endpoint["active"]:
            continue
        prod, critical = endpoint["is_prod"], endpoint["is_critical"]
        for field, check, sev, title, rem, cwe, attack, scope in \
                _PROD_CHECKS:
            if endpoint[field] is not True:
                continue
            if scope == "prod" and not prod:
                continue
            if scope == "critical" and not critical:
                continue
            c.add(sev, check, f"{title} {name}",
                  "Posture stated in the supplied endpoint snapshot "
                  "or its nested posture/cert export.",
                  subject=subject, evidence=f"endpoint={name}",
                  remediation=rem, cwe=cwe, attack=attack)
        if critical and endpoint["days_to_expiry"] is not None and \
                0 <= endpoint["days_to_expiry"] <= EXPIRING_SOON_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.expiring_soon_critical_endpoint",
                  f"Certificate expiring soon on critical "
                  f"endpoint {name}",
                  "A critical endpoint certificate expires within "
                  "30 days; renewal failure becomes an outage or a "
                  "click-through warning.",
                  subject=subject,
                  evidence=f"endpoint={name} "
                           f"days={int(endpoint['days_to_expiry'])}",
                  remediation="Renew now and automate renewal.",
                  cwe="CWE-298")
        if prod and endpoint["owner_present"] and \
                not endpoint["owner"]:
            c.add(Severity.MEDIUM,
                  "discovery.ownerless_prod_endpoint",
                  f"Prod endpoint {name} has no owner",
                  "A production endpoint records no owning team, so "
                  "certificate renewal and TLS changes have no "
                  "accountable holder.",
                  subject=subject, evidence=f"endpoint={name}",
                  remediation="Assign an owning team or disable the "
                              "endpoint.",
                  cwe="CWE-862")
        if endpoint["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_endpoint",
                  f"Active endpoint {name} owned by terminated "
                  f"holder",
                  "The recorded owner has left, so keys and "
                  "exceptions may be unreviewed.",
                  subject=subject, evidence=f"endpoint={name}",
                  remediation="Reassign ownership and re-review "
                              "keys/exceptions.",
                  cwe="CWE-613", attack="T1078")
        if critical and endpoint["review_days"] is not None and \
                endpoint["review_days"] > CERT_REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_cert_review_critical_endpoint",
                  f"Stale certificate review in critical endpoint "
                  f"{name}",
                  "Certificate/TLS review on a critical endpoint "
                  "has not happened within a year.",
                  subject=subject,
                  evidence=f"endpoint={name} "
                           f"days={int(endpoint['review_days'])}",
                  remediation="Review certificate and TLS posture.",
                  cwe="CWE-778")

    # Handshake-event aggregates (provided data, never VERIFIED).
    for event in _shadow_events(snap):
        c.add(Severity.HIGH,
              "discovery.handshake_event_unknown_endpoint",
              f"Handshake event for unknown endpoint "
              f"{event['endpoint']}",
              "Successful handshake-event aggregates reference an "
              "endpoint absent from the supplied corpus: a shadow "
              "endpoint or an unregistered certificate. Aggregates "
              "are provided data, not a live probe.",
              subject=f"endpoint:{event['key']}",
              evidence=f"endpoint={event['endpoint']} "
                       f"protocol={event['protocol']}",
              remediation="Register the endpoint in the inventory "
                          "or decommission it.",
              cwe="CWE-862", attack="T1078")
    known = _known_keys(snap)
    for event in snap["events"]:
        if event["status"] not in _SUCCESS:
            continue
        if event["key"] not in known and \
                event["hostname"] not in known:
            continue
        if event["weak"]:
            c.add(Severity.HIGH,
                  "discovery.handshake_event_weak_negotiated",
                  f"Weak TLS negotiated via {event['endpoint']}",
                  "Handshake-event aggregates show a successful "
                  "negotiation on an end-of-life protocol or weak "
                  "cipher. Aggregates are provided data, not a "
                  "live probe.",
                  subject=f"endpoint:{event['key']}",
                  evidence=f"endpoint={event['endpoint']} "
                           f"protocol={event['protocol']} "
                           f"cipher={event['cipher']}",
                  remediation="Disable EOL protocols/weak ciphers "
                              "and review the negotiating clients.",
                  cwe="CWE-327", attack="T1040")

    return c.findings, _inventory(snap)


def analyze_crypto_tls_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two TLS endpoint corpora.

    Only regressions fire: identical snapshots and improvements are
    twin controls producing no findings.
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()
    base_by_key = {e["key"]: e for e in base["endpoints"]}
    cur_by_key = {e["key"]: e for e in cur["endpoints"]}

    newly_shared = _shared_fingerprints(cur) - \
        _shared_fingerprints(base)
    for fp in sorted(newly_shared):
        holders = sorted({name for name, _ in
                          _fingerprint_holders(cur).get(fp, [])})
        c.add(Severity.HIGH,
              "diff.key_fingerprint_newly_shared",
              "Key fingerprint newly shared across endpoints",
              "An endpoint key fingerprint that was unique in the "
              "baseline is now shared across endpoints.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(holders)[:250],
              remediation="One key pair per endpoint; rotate.",
              cwe="CWE-798", attack="T1552")

    # (field, check, severity, title, remediation, cwe, attack) for
    # boolean False->True regressions.
    bool_regressions = (
        ("weak_cipher", "diff.weak_cipher_introduced",
         Severity.HIGH, "Weak cipher introduced",
         "Restore ECDHE/DHE + AEAD suites only.",
         "CWE-327", "T1040"),
        ("no_forward_secrecy", "diff.forward_secrecy_lost",
         Severity.MEDIUM, "Forward secrecy lost",
         "Drop static-RSA key transport; ECDHE/DHE only.",
         "CWE-327", "T1040"),
        ("cleartext", "diff.cleartext_http_introduced",
         Severity.HIGH, "Cleartext HTTP introduced",
         "Serve HTTPS with TLS 1.2+ and redirect HTTP to it.",
         "CWE-319", "T1040"),
        ("expired", "diff.cert_expired_since_baseline",
         Severity.CRITICAL, "Certificate expired since baseline",
         "Renew the certificate and automate renewal.",
         "CWE-298", "T1557"),
        ("self_signed", "diff.self_signed_introduced",
         Severity.HIGH, "Self-signed certificate introduced",
         "Use a certificate from a trusted CA.",
         "CWE-295", "T1557"),
        ("weak_signature", "diff.weak_signature_introduced",
         Severity.HIGH, "Weak certificate signature introduced",
         "Reissue with SHA-256 or stronger.",
         "CWE-327", "T1557"),
        ("weak_key", "diff.weak_key_introduced",
         Severity.HIGH, "Weak certificate key introduced",
         "Rekey with RSA >=2048, ECDSA P-256+ or Ed25519.",
         "CWE-326", "T1557"),
        ("san_mismatch", "diff.san_mismatch_introduced",
         Severity.HIGH, "Certificate SAN mismatch introduced",
         "Reissue covering the exact hostname.",
         "CWE-295", "T1557"),
        ("weak_ca", "diff.weak_ca_issuer_introduced",
         Severity.HIGH, "Weak/distrusted CA issuer introduced",
         "Reissue from a CA in good standing.",
         "CWE-295", "T1557"),
        ("chain_incomplete", "diff.chain_incomplete_introduced",
         Severity.HIGH, "Incomplete certificate chain introduced",
         "Serve the full leaf + intermediate chain.",
         "CWE-295", "T1557"),
        ("compression", "diff.compression_introduced",
         Severity.HIGH, "TLS compression introduced",
         "Disable TLS compression (CRIME).",
         "CWE-310", "T1040"),
        ("renegotiation", "diff.renegotiation_weakened",
         Severity.HIGH, "Renegotiation weakened",
         "Enable RFC 5746 secure renegotiation or disable it.",
         "CWE-295", "T1557"),
        ("hsts_missing", "diff.hsts_removed",
         Severity.MEDIUM, "HSTS removed",
         "Restore Strict-Transport-Security over HTTPS.",
         "CWE-319", "T1557"),
        ("ocsp_missing", "diff.ocsp_stapling_removed",
         Severity.LOW, "OCSP stapling removed",
         "Re-enable OCSP stapling.",
         "CWE-299", ""),
    )

    for key, endpoint in sorted(cur_by_key.items()):
        prior = base_by_key.get(key)
        if prior is None:
            continue
        name, subject = endpoint["name"], f"endpoint:{key}"
        if endpoint["is_prod"] and prior["eol_protocol"] is False \
                and endpoint["eol_protocol"] is True:
            c.add(Severity.HIGH,
                  "diff.eol_protocol_introduced_prod",
                  f"EOL protocol introduced in prod endpoint {name}",
                  "A production endpoint that offered only modern "
                  "protocols in the baseline now offers an "
                  "end-of-life protocol.",
                  subject=subject, evidence=f"endpoint={name}",
                  remediation="Disable SSL/TLS below 1.2.",
                  cwe="CWE-326", attack="T1040")
        for field, check, sev, title, rem, cwe, attack in \
                bool_regressions:
            if prior[field] is False and endpoint[field] is True:
                c.add(sev, check, f"{title} in {name}",
                      "Posture regressed against the baseline "
                      "snapshot for this endpoint.",
                      subject=subject, evidence=f"endpoint={name}",
                      remediation=rem, cwe=cwe, attack=attack)
        was_owned = bool(prior["owner"]) and \
            prior["owner_status"] not in _TERMINATED
        now_unowned = (endpoint["owner_present"]
                       and not endpoint["owner"]) or \
            endpoint["owner_status"] in _TERMINATED
        if was_owned and now_unowned:
            c.add(Severity.MEDIUM,
                  "diff.endpoint_became_ownerless_or_terminated",
                  f"Endpoint {name} became ownerless or "
                  f"terminated-owned",
                  "Ownership was lost between snapshots, leaving "
                  "renewal/keys unaccountable.",
                  subject=subject, evidence=f"endpoint={name}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862")
        if prior["decommissioned"] and prior["enabled"] is False \
                and endpoint["decommissioned"] \
                and endpoint["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_endpoint_newly_enabled",
                  f"Decommissioned endpoint {name} newly enabled",
                  "A decommissioned endpoint that was disabled in "
                  "the baseline is enabled again.",
                  subject=subject, evidence=f"endpoint={name}",
                  remediation="Disable it or un-archive with owner "
                              "and baseline policy.",
                  cwe="CWE-862", attack="T1078")
        if prior["review_days"] is not None and \
                endpoint["review_days"] is not None and \
                prior["review_days"] <= CERT_REVIEW_STALE_DAYS < \
                endpoint["review_days"]:
            c.add(Severity.MEDIUM,
                  "diff.cert_review_staleness_crossed_threshold",
                  f"Certificate-review staleness crossed threshold "
                  f"in {name}",
                  "Certificate/TLS review aged past one year "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"endpoint={name} "
                           f"days={int(endpoint['review_days'])}",
                  remediation="Run the certificate/TLS review.",
                  cwe="CWE-778")

    base_shadow = {e["key"] for e in _shadow_events(base)}
    for event in _shadow_events(cur):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_handshake_event",
              f"New shadow handshake event for {event['endpoint']}",
              "Successful handshake-event aggregates for an "
              "endpoint absent from the corpus appeared since the "
              "baseline: a shadow endpoint or unregistered "
              "certificate. Aggregates are provided data, not a "
              "live probe.",
              subject=f"endpoint:{event['key']}",
              evidence=f"endpoint={event['endpoint']} "
                       f"protocol={event['protocol']}",
              remediation="Register the endpoint in the inventory "
                          "or decommission it.",
              cwe="CWE-862", attack="T1078")

    inventory = _inventory(cur)
    inventory["baseline_endpoints"] = len(base["endpoints"])
    return c.findings, inventory
