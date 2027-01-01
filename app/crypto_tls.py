"""Deep crypto/TLS analysis over *provided* data (round 5, lane 3).

Everything here is offline and deterministic: certificate chains supplied as
PEM/DER bytes or parsed dicts, TLS posture supplied as scan/config data, and
source/config text supplied by the operator.  No network probing happens in
this module; the existing TLS scanner may hand it the certificate it already
negotiated.

Grading discipline: proof is a feature, not a limiter.  Facts read directly
from a supplied certificate/posture record are ``LIKELY``/``observed``;
heuristic source-code matches are ``POSSIBLE``/``observed``.  Nothing here is
ever ``VERIFIED`` -- that tier stays reserved for proof-gated dynamic checks.
Context matters: MD5 used as a file checksum / ETag (or with
``usedforsecurity=False``) is not reported as a security failure.

Wave 25 adds offline corpus discovery + snapshot differential over
TLS endpoint/certificate snapshots and handshake-event aggregates
(``app.crypto_diff``); handshake aggregates are provided data, never
VERIFIED, and discovery is corpus-seeded offline.  The authorized
live lane below keeps its own rails; nothing here probes beyond it.

No third-party dependency is used.  ``cryptography`` is not a project
dependency, so PEM/DER certificates are decoded with a small, bounds-checked
ASN.1 reader below (only the fields this analysis needs).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import math
import re
import socket
import ssl
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .models import Finding, ScanResult, Severity

_OWASP = "A02:2021 Cryptographic Failures"
_MAX_CERTIFICATES = 128
_MAX_FINDINGS = 5000
_MAX_SOURCE_CHARS = 2_000_000
_MAX_SOURCE_LINES = 100_000
_MAX_LINE_CHARS = 8192
_MAX_POSTURE_ITEMS = 1000
_MAX_BATCH_GCD_MODULI = 4096
_MAX_MODULUS_BITS = 16384
_LIVE_PROTOCOLS: Tuple[str, ...] = (
    "TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0", "SSLv3",
)
_LIVE_WEAK_CIPHER_PROBES: Tuple[str, ...] = (
    "RC4-SHA", "DES-CBC3-SHA", "NULL-SHA", "EXP-RC4-MD5",
    "ADH-AES128-SHA", "AES128-SHA",
)
_MULTI_PART_SUFFIXES = {
    "co.uk", "gov.uk", "ac.uk", "org.uk", "com.au", "net.au", "co.nz",
    "com.br", "co.jp", "co.in", "com.cn", "co.za", "com.mx", "co.kr",
}


def _finding(kind: str, severity: Severity, title: str, description: str,
             evidence: str = "", remediation: str = "", cwe: str = "CWE-327",
             confidence: str = "LIKELY", file_path: str = "",
             line_number: int = 0, url: str = "",
             extra: Optional[Dict[str, Any]] = None) -> Finding:
    meta: Dict[str, Any] = {"crypto_kind": kind, "cwe": cwe, "owasp": _OWASP,
                            "tier": "observed", "source": "crypto_tls"}
    if extra:
        meta.update(extra)
    return Finding(severity=severity, category="crypto-tls", title=title,
                   description=description, evidence=evidence[:400],
                   remediation=remediation, confidence=confidence,
                   file_path=file_path, line_number=line_number, url=url,
                   metadata=meta)


def _dedupe(findings: Iterable[Finding]) -> List[Finding]:
    seen, out = set(), []
    for f in findings:
        if len(out) >= _MAX_FINDINGS:
            break
        key = (f.metadata.get("crypto_kind"), f.title, f.file_path,
               f.line_number, f.evidence)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# ---------------------------------------------------------------------------
# Minimal DER reader (bounds-checked; rejects trailing/truncated garbage)
# ---------------------------------------------------------------------------

class _DerError(ValueError):
    pass


def _read_tlv(data: bytes, pos: int) -> Tuple[int, bytes, int]:
    if pos + 2 > len(data):
        raise _DerError("truncated DER")
    tag = data[pos]
    pos += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag: not present in certs we parse
        raise _DerError("multi-byte DER tag unsupported")
    first_len = data[pos]
    pos += 1
    if first_len & 0x80:
        n = first_len & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise _DerError("bad DER length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    else:
        length = first_len
    if pos + length > len(data):
        raise _DerError("DER length overruns buffer")
    return tag, data[pos:pos + length], pos + length


def _children(content: bytes) -> List[Tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(content):
        tag, body, pos = _read_tlv(content, pos)
        out.append((tag, body))
    return out


def _oid(body: bytes) -> str:
    if not body:
        raise _DerError("empty OID")
    parts = [body[0] // 40, body[0] % 40]
    value = 0
    for byte in body[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


_SIG_OIDS = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10040.4.3": "dsaWithSha1",
    "2.16.840.1.101.3.4.3.1": "dsaWithSha224",
    "2.16.840.1.101.3.4.3.2": "dsaWithSha256",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    # NIST FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA)
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}
_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC", "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "1.3.101.110": "X25519", "1.3.101.111": "X448",
    # NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA)
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}
_CURVE_OIDS = {
    "1.2.840.10045.3.1.1": "secp192r1", "1.3.132.0.33": "secp224r1",
    "1.2.840.10045.3.1.7": "secp256r1", "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1", "1.3.132.0.10": "secp256k1",
    "1.3.132.0.16": "secp192k1", "1.3.132.0.17": "secp224k1",
}
_RDN_OIDS = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
             "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber"}
_EKU_OIDS = {"1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth",
             "1.3.6.1.5.5.7.3.3": "codeSigning", "1.3.6.1.5.5.7.3.4": "emailProtection",
             "1.3.6.1.5.5.7.3.8": "timeStamping", "1.3.6.1.5.5.7.3.9": "OCSPSigning",
             "2.5.29.37.0": "anyExtendedKeyUsage"}
_KU_BITS = ["digitalSignature", "nonRepudiation", "keyEncipherment",
            "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign",
            "encipherOnly", "decipherOnly"]


def _der_string(tag: int, body: bytes) -> str:
    if tag == 0x1E:  # BMPString
        return body.decode("utf-16-be", "replace")
    return body.decode("utf-8", "replace")


def _der_name(body: bytes) -> str:
    parts = []
    for _set_tag, rdn in _children(body):
        for _seq_tag, atv in _children(rdn):
            fields = _children(atv)
            if len(fields) == 2:
                parts.append(f"{_RDN_OIDS.get(_oid(fields[0][1]), _oid(fields[0][1]))}"
                             f"={_der_string(*fields[1])}")
    return ", ".join(parts)


def _der_time(tag: int, body: bytes) -> Optional[datetime]:
    text = body.decode("ascii", "replace").strip()
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            year = int(text[:2])
            year += 2000 if year < 50 else 1900
            rest = text[2:]
        else:  # GeneralizedTime YYYYMMDDHHMMSSZ
            year, rest = int(text[:4]), text[4:]
        nums = [int(rest[i:i + 2]) for i in range(0, 10, 2)]
        return datetime(year, *nums, tzinfo=timezone.utc)
    except (ValueError, IndexError):
        return None


def _alg_oid(body: bytes) -> Tuple[str, Optional[Tuple[int, bytes]]]:
    fields = _children(body)
    if not fields:
        raise _DerError("empty AlgorithmIdentifier")
    params = fields[1] if len(fields) > 1 else None
    return _oid(fields[0][1]), params


def _parse_extensions(body: bytes, cert: Dict[str, Any]) -> None:
    for _tag, ext in _children(body):
        fields = _children(ext)
        if len(fields) < 2:
            continue
        oid = _oid(fields[0][1])
        value = fields[-1][1]  # OCTET STRING wrapping the extension value
        try:
            inner_tag, inner, _ = _read_tlv(value, 0)
        except _DerError:
            continue
        if oid == "2.5.29.17":  # subjectAltName
            for gn_tag, gn in _children(inner):
                text = gn.decode("utf-8", "replace")
                if gn_tag == 0x82:
                    cert["san_dns"].append(text)
                elif gn_tag == 0x87:
                    try:
                        cert["san_ip"].append(str(ipaddress.ip_address(gn)))
                    except ValueError:
                        pass
                elif gn_tag == 0x81:
                    cert.setdefault("san_email", []).append(text)
        elif oid == "2.5.29.19":  # basicConstraints
            cert["is_ca"] = False
            for f_tag, f_body in _children(inner):
                if f_tag == 0x01:
                    cert["is_ca"] = any(f_body)
                elif f_tag == 0x02:
                    cert["path_len"] = int.from_bytes(f_body, "big") if f_body else 0
        elif oid == "2.5.29.15":  # keyUsage BIT STRING
            if inner:
                unused, bits = inner[0], inner[1:]
                cert["key_usage"] = [
                    name for i, name in enumerate(_KU_BITS)
                    if i // 8 < len(bits) and bits[i // 8] >> (7 - i % 8) & 1
                    and i < len(bits) * 8 - unused]
        elif oid == "2.5.29.37":  # extKeyUsage
            cert["ext_key_usage"] = [
                _EKU_OIDS.get(_oid(b), _oid(b)) for _t, b in _children(inner)]
        elif oid == "2.5.29.14":
            cert["subject_key_id"] = inner.hex()
        elif oid == "2.5.29.35":
            for f_tag, f_body in _children(inner):
                if f_tag == 0x80:
                    cert["authority_key_id"] = f_body.hex()


def parse_der_certificate(der: bytes) -> Dict[str, Any]:
    """Parse the analysis-relevant fields of one DER X.509 certificate."""
    if not isinstance(der, (bytes, bytearray)) or len(der) < 16:
        raise ValueError("not a DER certificate")
    tag, body, end = _read_tlv(bytes(der), 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("not a DER certificate")
    top = _children(body)
    if len(top) != 3 or top[0][0] != 0x30:
        raise ValueError("not a DER certificate")
    tbs = _children(top[0][1])
    idx = 0
    version = 1
    if tbs and tbs[0][0] == 0xA0:
        inner = _children(tbs[0][1])
        if inner:
            version = int.from_bytes(inner[0][1], "big") + 1
        idx = 1
    if len(tbs) < idx + 6:
        raise ValueError("truncated TBSCertificate")
    serial = int.from_bytes(tbs[idx][1], "big") if tbs[idx][1] else 0
    tbs_sig_oid, _ = _alg_oid(tbs[idx + 1][1])
    issuer = _der_name(tbs[idx + 2][1])
    validity = _children(tbs[idx + 3][1])
    subject = _der_name(tbs[idx + 4][1])
    spki = _children(tbs[idx + 5][1])
    key_oid, key_params = _alg_oid(spki[0][1]) if spki else ("", None)
    key_alg = _KEY_OIDS.get(key_oid, key_oid)
    public_key: Dict[str, Any] = {"algorithm": key_alg}
    rsa_modulus: Optional[int] = None
    rsa_exponent: Optional[int] = None
    if len(spki) > 1 and spki[1][1]:
        bit_string = spki[1][1][1:]  # drop unused-bits byte
        if key_alg in ("RSA", "RSA-PSS"):
            try:
                _t, rsa_body, _e = _read_tlv(bit_string, 0)
                rsa_fields = _children(rsa_body)
                modulus = rsa_fields[0][1].lstrip(b"\x00")
                public_key["bits"] = (len(modulus) - 1) * 8 + modulus[0].bit_length() \
                    if modulus else 0
                if modulus:
                    rsa_modulus = int.from_bytes(modulus, "big")
                if len(rsa_fields) > 1 and rsa_fields[1][1]:
                    rsa_exponent = int.from_bytes(rsa_fields[1][1], "big")
            except (_DerError, IndexError):
                pass
        elif key_alg == "EC":
            if key_params and key_params[0] == 0x06:
                curve = _CURVE_OIDS.get(_oid(key_params[1]), _oid(key_params[1]))
                public_key["curve"] = curve
                m = re.search(r"(\d{3})", curve)
                if m:
                    public_key["bits"] = int(m.group(1))
        elif key_alg == "DSA" and key_params:
            try:
                prime = _children(key_params[1])[0][1].lstrip(b"\x00")
                public_key["bits"] = (len(prime) - 1) * 8 + prime[0].bit_length() \
                    if prime else 0
            except (_DerError, IndexError):
                pass
    outer_sig_oid, _ = _alg_oid(top[1][1])
    cert: Dict[str, Any] = {
        "version": version, "serial": serial, "subject": subject,
        "issuer": issuer,
        "not_before": _der_time(*validity[0]) if validity else None,
        "not_after": _der_time(*validity[1]) if len(validity) > 1 else None,
        "signature_algorithm": _SIG_OIDS.get(outer_sig_oid, outer_sig_oid),
        "tbs_signature_algorithm": _SIG_OIDS.get(tbs_sig_oid, tbs_sig_oid),
        "public_key": public_key, "san_dns": [], "san_ip": [],
    }
    if rsa_modulus is not None:
        cert["rsa_modulus"] = rsa_modulus
    if rsa_exponent is not None:
        cert["rsa_exponent"] = rsa_exponent
    for f_tag, f_body in tbs[idx + 6:]:
        if f_tag == 0xA3:
            seq = _children(f_body)
            if seq:
                _parse_extensions(seq[0][1], cert)
    return cert


_PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.DOTALL)


def parse_pem_certificates(text: str) -> List[Dict[str, Any]]:
    """Parse every CERTIFICATE block in *text*; unparseable blocks are skipped."""
    out = []
    for block in _PEM_RE.findall((text or "")[:_MAX_SOURCE_CHARS])[:_MAX_CERTIFICATES]:
        try:
            der = base64.b64decode(re.sub(r"[^A-Za-z0-9+/=]", "", block),
                                   validate=False)
            out.append(parse_der_certificate(der))
        except (ValueError, binascii.Error):
            continue
    return out


# ---------------------------------------------------------------------------
# Certificate / chain analysis over parsed dicts, PEM text or DER bytes
# ---------------------------------------------------------------------------

def _as_datetime(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d",
                "%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            parsed = datetime.strptime(text.replace("Z", "+0000"), fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _name_text(value: Any) -> str:
    if not value:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        return ", ".join(f"{k}={v}" for k, v in value.items())
    if not isinstance(value, (list, tuple)):
        return str(value).strip()
    parts = []
    for rdn in value:  # stdlib getpeercert() shape: ((('commonName','x'),),)
        items = rdn if isinstance(rdn, (list, tuple)) else [rdn]
        for item in items:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                key = {"commonName": "CN", "organizationName": "O"}.get(
                    str(item[0]), str(item[0]))
                parts.append(f"{key}={item[1]}")
    return ", ".join(parts)


def _cn(name: str) -> str:
    m = re.search(r"(?:^|,)\s*CN=([^,]+)", name or "")
    return m.group(1).strip() if m else ""


def _normalise_cert(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, (bytes, bytearray)):
        return parse_der_certificate(bytes(raw))
    if isinstance(raw, str):
        parsed = parse_pem_certificates(raw)
        if not parsed:
            raise ValueError("no certificate found in supplied text")
        return parsed[0]
    if not isinstance(raw, dict):
        raise ValueError("certificate must be a dict, PEM text or DER bytes")
    cert = dict(raw)
    cert["subject"] = _name_text(raw.get("subject") or raw.get("subject_name"))
    cert["issuer"] = _name_text(raw.get("issuer") or raw.get("issuer_name"))
    cert["not_before"] = _as_datetime(raw.get("not_before", raw.get("notBefore",
                                      raw.get("valid_from"))))
    cert["not_after"] = _as_datetime(raw.get("not_after", raw.get("notAfter",
                                     raw.get("valid_to", raw.get("expires")))))
    def _str_list(v: Any) -> List[str]:
        if isinstance(v, str):
            return [v]
        if isinstance(v, (list, tuple)):
            return [str(x) for x in v if isinstance(x, (str, int, float))]
        return []

    san_dns = _str_list(raw.get("san_dns") or raw.get("dns_names"))
    san_ip = _str_list(raw.get("san_ip") or raw.get("ip_addresses"))
    san_entries = raw.get("subjectAltName") or raw.get("san") or []
    if not isinstance(san_entries, (list, tuple)):
        san_entries = [san_entries]
    for entry in san_entries:
        if isinstance(entry, (list, tuple)) and len(entry) == 2:
            (san_ip if str(entry[0]).upper() in ("IP", "IP ADDRESS")
             else san_dns).append(str(entry[1]))
        elif isinstance(entry, str):
            san_dns.append(entry)
    cert["san_dns"], cert["san_ip"] = san_dns, san_ip
    cert["signature_algorithm"] = str(
        raw.get("signature_algorithm") or raw.get("signatureAlgorithm") or "")
    pk = raw.get("public_key") or raw.get("publicKey") or {}
    if not isinstance(pk, dict):
        pk = {"algorithm": str(pk)}
    pk = dict(pk)
    pk.setdefault("algorithm", raw.get("key_algorithm", ""))
    if "bits" not in pk and raw.get("key_bits"):
        pk["bits"] = raw["key_bits"]
    if "curve" not in pk and raw.get("curve"):
        pk["curve"] = raw["curve"]
    cert["public_key"] = pk
    raw_mod = (raw.get("rsa_modulus") if "rsa_modulus" in raw
               else raw.get("modulus", raw.get("n")))
    if raw_mod is None and isinstance(raw.get("public_key"), dict):
        raw_mod = raw["public_key"].get("modulus", raw["public_key"].get("n"))
    if raw_mod is None and isinstance(raw.get("publicKey"), dict):
        raw_mod = raw["publicKey"].get("modulus", raw["publicKey"].get("n"))
    parsed_mod = _parse_modulus(raw_mod)
    if parsed_mod is not None:
        cert["rsa_modulus"] = parsed_mod
    if "is_ca" not in cert:
        bc = raw.get("basic_constraints") or raw.get("basicConstraints")
        if isinstance(bc, dict):
            cert["is_ca"] = bool(bc.get("ca", bc.get("is_ca")))
            if bc.get("path_len") is not None:
                cert["path_len"] = bc["path_len"]
        elif isinstance(bc, str):
            cert["is_ca"] = "CA:TRUE" in bc.upper().replace(" ", "")
    for key, aliases in (("key_usage", ("keyUsage", "key_usages")),
                         ("ext_key_usage", ("extKeyUsage", "extended_key_usage",
                                            "eku"))):
        value = raw.get(key)
        for alias in aliases:
            value = value or raw.get(alias)
        if isinstance(value, str):
            value = [v.strip() for v in re.split(r"[,;]", value) if v.strip()]
        if not isinstance(value, (list, tuple)):
            value = []
        cert[key] = [_normalise_usage(v) for v in value]
    return cert


_USAGE_ALIASES = {
    "digital_signature": "digitalSignature", "digitalsignature": "digitalSignature",
    "key_encipherment": "keyEncipherment", "keyencipherment": "keyEncipherment",
    "key_cert_sign": "keyCertSign", "keycertsign": "keyCertSign",
    "certsign": "keyCertSign", "crl_sign": "cRLSign", "crlsign": "cRLSign",
    "server_auth": "serverAuth", "serverauth": "serverAuth",
    "client_auth": "clientAuth", "clientauth": "clientAuth",
    "code_signing": "codeSigning", "codesigning": "codeSigning",
    "any": "anyExtendedKeyUsage", "anyextendedkeyusage": "anyExtendedKeyUsage",
    "1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth",
    "2.5.29.37.0": "anyExtendedKeyUsage",
}


def _normalise_usage(value: Any) -> str:
    text = str(value).strip()
    return _USAGE_ALIASES.get(text.lower().replace(" ", "_").replace("-", "_"), text)


def hostname_matches_san(hostname: str, san: str) -> bool:
    host = (hostname or "").strip().lower().rstrip(".")
    pattern = (san or "").strip().lower().rstrip(".")
    if not host or not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host.endswith("." + suffix) and host.count(".") == suffix.count(".") + 1
    return host == pattern


_CURVE_BITS = {"secp192r1": 192, "prime192v1": 192, "secp224r1": 224,
               "secp256r1": 256, "prime256v1": 256, "p-256": 256,
               "secp384r1": 384, "p-384": 384, "secp521r1": 521, "p-521": 521,
               "secp256k1": 256, "secp192k1": 192, "secp224k1": 224}


def analyze_certificate(raw: Any, hostname: str = "",
                        now: Optional[datetime] = None, role: str = "leaf",
                        exclude_kinds: Optional[Iterable[str]] = None
                        ) -> List[Finding]:
    """Analyse one supplied certificate. ``role`` is leaf|intermediate|root."""
    cert = _normalise_cert(raw)
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    subject, issuer = cert["subject"], cert["issuer"]
    label = _cn(subject) or subject or "certificate"
    out: List[Finding] = []

    def add(kind, sev, title, desc, evidence, remediation, cwe="CWE-295",
            confidence="LIKELY"):
        out.append(_finding(kind, sev, title, desc, evidence, remediation,
                            cwe=cwe, confidence=confidence,
                            extra={"cert_subject": subject, "cert_role": role}))

    not_before, not_after = cert["not_before"], cert["not_after"]
    if not_after and now > not_after:
        add("cert-expired", Severity.CRITICAL, f"Certificate expired: {label}",
            f"Certificate expired {(now - not_after).days} day(s) ago; clients "
            "that proceed past the warning are exposed to MITM.",
            f"not_after={not_after.isoformat()} subject={subject}",
            "Renew the certificate and automate renewal.", "CWE-298")
    elif not_after and not_after - now <= timedelta(days=30):
        add("cert-expiring-soon", Severity.MEDIUM,
            f"Certificate expires soon: {label}",
            f"Certificate expires in {(not_after - now).days} day(s).",
            f"not_after={not_after.isoformat()}",
            "Renew now and automate renewal.", "CWE-298")
    if not_before and now < not_before:
        add("cert-not-yet-valid", Severity.HIGH,
            f"Certificate not yet valid: {label}",
            "Validity start is in the future; strict clients reject it and "
            "operators may disable verification to work around it.",
            f"not_before={not_before.isoformat()}",
            "Reissue with a correct validity window / check clock skew.", "CWE-298")
    if not_before and not_after and role == "leaf":
        days = (not_after - not_before).days
        if days > 398:
            add("cert-validity-too-long",
                Severity.HIGH if days > 825 else Severity.MEDIUM,
                f"Leaf certificate validity too long ({days} days): {label}",
                "Long-lived leaf certificates widen the window for a "
                "compromised key and exceed public-CA limits (398 days); "
                "for a private CA this is a policy judgement, hence POSSIBLE.",
                f"validity_days={days}",
                "Issue short-lived leaf certificates (<=398 days) with automation.",
                "CWE-298", confidence="POSSIBLE")
    if subject and subject == issuer and role == "leaf":
        add("cert-self-signed", Severity.HIGH, f"Self-signed leaf certificate: {label}",
            "Leaf is its own issuer, so no trusted CA vouches for it; users "
            "trained to click through warnings can be MITM'd.",
            f"subject=issuer={subject}",
            "Use a certificate from a trusted (or properly distributed private) CA.")
    sig = cert["signature_algorithm"].lower()
    if re.search(r"\bmd[25]\b|md[25]with", sig):
        add("cert-weak-signature", Severity.CRITICAL,
            f"Certificate signed with MD5/MD2: {label}",
            "MD5 collision attacks allow forged certificates (rogue CA).",
            f"signature_algorithm={cert['signature_algorithm']}",
            "Reissue with SHA-256 or stronger.", "CWE-327")
    elif "sha1" in sig or "sha-1" in sig:
        add("cert-weak-signature", Severity.HIGH,
            f"Certificate signed with SHA-1: {label}",
            "SHA-1 chosen-prefix collisions are practical; browsers reject "
            "SHA-1 chains.",
            f"signature_algorithm={cert['signature_algorithm']}",
            "Reissue with SHA-256 or stronger.", "CWE-327")
    tbs_sig = str(cert.get("tbs_signature_algorithm") or "")
    if tbs_sig and cert["signature_algorithm"] and \
            tbs_sig.lower() != cert["signature_algorithm"].lower():
        add("cert-signature-alg-mismatch", Severity.HIGH,
            f"Certificate signature algorithm mismatch: {label}",
            "TBSCertificate and outer signature algorithms differ, a "
            "classic parser-differential / forgery smell.",
            f"tbs={tbs_sig} outer={cert['signature_algorithm']}",
            "Reissue the certificate from a conforming CA.")
    pk = cert["public_key"]
    alg = str(pk.get("algorithm") or "").upper()
    bits = pk.get("bits")
    curve = str(pk.get("curve") or "")
    if curve and not bits:
        bits = _CURVE_BITS.get(curve.lower())
        m = re.search(r"(\d{3})", curve)
        bits = bits or (int(m.group(1)) if m else None)
    weak_key = None
    if alg.startswith("RSA") and bits and bits < 2048:
        weak_key = (Severity.CRITICAL if bits < 1024 else Severity.HIGH,
                    f"{bits}-bit RSA key is factorable with feasible resources")
    elif alg == "EC" and bits and bits < 256:
        weak_key = (Severity.HIGH if bits < 224 else Severity.MEDIUM,
                    f"{curve or str(bits) + '-bit'} EC curve is below the "
                    "128-bit security level")
    elif alg == "DSA" and bits and bits < 2048:
        weak_key = (Severity.HIGH, f"{bits}-bit DSA key is too small")
    if weak_key:
        add("cert-weak-key", weak_key[0], f"Weak certificate key: {label}",
            weak_key[1] + ".",
            f"algorithm={alg} bits={bits} curve={curve or '-'}",
            "Rekey with RSA >=2048, ECDSA P-256+ or Ed25519.", "CWE-326")
    serial = cert.get("serial")
    if isinstance(serial, int) and 0 < serial < 2 ** 64:
        add("cert-weak-serial", Severity.LOW,
            f"Predictable/short certificate serial: {label}",
            "Serials under 64 bits of entropy weaken collision/forgery "
            "resistance expectations for CA-issued certificates.",
            f"serial_bits={serial.bit_length()}",
            "Have the CA issue >=64-bit random serials.", "CWE-338",
            confidence="POSSIBLE")
    if cert.get("version") and int(cert["version"]) < 3:
        add("cert-old-version", Severity.MEDIUM,
            f"Pre-v3 certificate (no extensions): {label}",
            "X.509 v1/v2 certificates cannot carry SAN/basicConstraints, "
            "so hostname and CA checks degrade.",
            f"version={cert['version']}", "Reissue as X.509 v3.")

    sans = [str(s) for s in cert["san_dns"]]
    for san in sans:
        low = san.lower().rstrip(".")
        if "*" in low and not low.startswith("*."):
            add("cert-wildcard-partial", Severity.HIGH,
                f"Partial-wildcard SAN: {san}",
                "Partial wildcards are rejected by modern clients and "
                "indicate a mis-issued certificate.",
                f"san={san}", "Reissue with exact names or a left-most *. wildcard.")
        elif low == "*" or (low.startswith("*.") and
                            (low[2:].count(".") == 0 or low[2:] in _MULTI_PART_SUFFIXES)):
            add("cert-wildcard-too-broad", Severity.CRITICAL,
                f"Overly broad wildcard SAN: {san}",
                "A wildcard over a public suffix would match unrelated "
                "tenants if any client accepted it.",
                f"san={san}", "Reissue scoped to a domain you control.")
    if hostname and role == "leaf":
        host = hostname.strip().lower()
        try:
            is_ip = bool(ipaddress.ip_address(host.strip("[]")))
        except ValueError:
            is_ip = False
        pool = [str(s) for s in cert["san_ip"]] if is_ip else sans
        if not pool:
            add("cert-san-missing", Severity.MEDIUM,
                f"No SAN for hostname check: {label}",
                "Certificate has no subjectAltName for this host type; "
                "CN fallback is deprecated and rejected by modern clients.",
                f"hostname={hostname} cn={_cn(subject)}",
                "Reissue with the hostname/IP in subjectAltName.")
        elif not any(hostname_matches_san(host, s) for s in pool):
            add("cert-san-mismatch", Severity.HIGH,
                f"Certificate SAN does not cover {hostname}",
                "None of the SANs match the hostname (wildcards cover "
                "exactly one label), so strict clients reject it.",
                f"hostname={hostname} san={','.join(pool)}",
                "Reissue covering the exact hostname.")
    ku, eku = cert["key_usage"], cert["ext_key_usage"]
    if role == "leaf":
        if cert.get("is_ca") is True:
            add("cert-leaf-ca-true", Severity.HIGH,
                f"Leaf certificate has CA:TRUE: {label}",
                "A server leaf that is also a CA can mint certificates "
                "for other names if its key leaks.",
                f"subject={subject} basicConstraints=CA:TRUE",
                "Reissue leaf with CA:FALSE; keep CA keys offline/HSM.")
        if "keyCertSign" in ku:
            add("cert-leaf-key-cert-sign", Severity.HIGH,
                f"Leaf certificate may sign certificates: {label}",
                "keyCertSign on a leaf grants CA capability in practice.",
                f"key_usage={','.join(ku)}",
                "Remove keyCertSign from leaf key usage.")
        if eku and "serverAuth" not in eku and \
                "anyExtendedKeyUsage" not in eku:
            add("cert-eku-no-server-auth", Severity.MEDIUM,
                f"Leaf EKU lacks serverAuth: {label}",
                "Extended key usage does not permit TLS server "
                "authentication, so conforming clients reject it.",
                f"ext_key_usage={','.join(eku)}",
                "Reissue with serverAuth EKU.")
        if "anyExtendedKeyUsage" in eku:
            add("cert-eku-any", Severity.MEDIUM,
                f"Leaf EKU is anyExtendedKeyUsage: {label}",
                "Unrestricted EKU lets the key be abused for code "
                "signing/client auth if compromised.",
                f"ext_key_usage={','.join(eku)}",
                "Scope EKU to serverAuth (and clientAuth only if needed).")
        if ku and alg.startswith("RSA") and not (
                {"digitalSignature", "keyEncipherment"} & set(ku)):
            add("cert-ku-missing-tls", Severity.MEDIUM,
                f"Leaf key usage permits no TLS operation: {label}",
                "RSA leaf lacks both digitalSignature and keyEncipherment.",
                f"key_usage={','.join(ku)}", "Reissue with TLS key usage.")
        if ku and alg == "EC" and "digitalSignature" not in ku:
            add("cert-ku-missing-tls", Severity.MEDIUM,
                f"EC leaf lacks digitalSignature: {label}",
                "ECDSA TLS handshakes need digitalSignature key usage.",
                f"key_usage={','.join(ku)}", "Reissue with digitalSignature.")
    else:  # intermediate / root
        if ku and "keyCertSign" not in ku:
            add("cert-ca-no-key-cert-sign", Severity.HIGH,
                f"CA certificate lacks keyCertSign: {label}",
                "An issuer without keyCertSign cannot validly sign the "
                "next certificate in the chain.",
                f"key_usage={','.join(ku)} subject={subject}",
                "Reissue the CA certificate with keyCertSign (+cRLSign).")
        if eku and "serverAuth" not in eku and \
                "anyExtendedKeyUsage" not in eku:
            add("cert-ca-eku-restricted", Severity.LOW,
                f"CA EKU excludes serverAuth: {label}",
                "EKU on a CA constrains everything below it; server "
                "certificates under it will fail path validation.",
                f"ext_key_usage={','.join(eku)}",
                "Remove EKU from the CA or include serverAuth.",
                confidence="POSSIBLE")
    excluded = set(exclude_kinds or ())
    return [f for f in out if f.metadata["crypto_kind"] not in excluded]


def analyze_certificate_chain(certificates: Sequence[Any], hostname: str = "",
                              now: Optional[datetime] = None,
                              exclude_kinds: Optional[Iterable[str]] = None
                              ) -> List[Finding]:
    """Analyse a supplied chain ordered leaf-first (as servers present it)."""
    certs: List[Dict[str, Any]] = []
    for item in list(certificates or [])[:_MAX_CERTIFICATES]:
        if isinstance(item, str) and "BEGIN CERTIFICATE" in item:
            certs.extend(parse_pem_certificates(item))
        else:
            certs.append(_normalise_cert(item))
    if not certs:
        return []
    out: List[Finding] = []
    for i, cert in enumerate(certs):
        role = "leaf" if i == 0 else ("root" if i == len(certs) - 1 and
                                      cert["subject"] == cert["issuer"]
                                      else "intermediate")
        out.extend(analyze_certificate(cert, hostname=hostname, now=now,
                                       role=role, exclude_kinds=exclude_kinds))
    subjects = [c["subject"] for c in certs]
    subject_positions: Dict[str, List[int]] = {}
    for pos, subject in enumerate(subjects):
        subject_positions.setdefault(subject, []).append(pos)
    ca_prefix = [0]
    for c in certs:
        ca_prefix.append(ca_prefix[-1] + (1 if c.get("is_ca") else 0))
    for i in range(len(certs) - 1):
        issuer = certs[i]["issuer"]
        if issuer and issuer != subjects[i + 1]:
            if any(pos > i + 1 for pos in subject_positions.get(issuer, ())):
                out.append(_finding(
                    "chain-order", Severity.MEDIUM, "Certificate chain out of order",
                    "Chain is not leaf->intermediate(s)->root; some clients "
                    "fail path building on misordered chains.",
                    f"position={i} issuer={issuer} next={subjects[i + 1]}",
                    "Serve the chain leaf first, then each issuer in order."))
            elif i == 0:
                out.append(_finding(
                    "chain-incomplete", Severity.HIGH,
                    "Certificate chain incomplete (missing intermediate)",
                    "The leaf's issuer is not in the supplied chain, so "
                    "clients without a cached intermediate cannot build a "
                    "path to a trusted root.",
                    f"leaf_issuer={issuer}",
                    "Serve leaf + all intermediates (root optional)."))
            else:
                out.append(_finding(
                    "chain-incomplete", Severity.MEDIUM,
                    "Certificate chain has a gap",
                    "An intermediate's issuer is missing from the supplied "
                    "chain (a missing root alone is normal; a missing "
                    "intermediate is not).",
                    f"position={i} issuer={issuer}",
                    "Serve the full intermediate chain."))
    if len(certs) == 1 and certs[0]["subject"] != certs[0]["issuer"]:
        out.append(_finding(
            "chain-incomplete", Severity.HIGH,
            "Certificate chain incomplete (missing intermediate)",
            "Only the leaf was supplied and it is not self-signed; its "
            "issuing intermediate is missing.",
            f"leaf_issuer={certs[0]['issuer']}",
            "Serve leaf + all intermediates (root optional)."))
    for i in range(1, len(certs)):
        if certs[i].get("is_ca") is False:
            out.append(_finding(
                "chain-issuer-not-ca", Severity.HIGH,
                "Chain issuer is not a CA certificate",
                "A certificate that issued the previous one has CA:FALSE, "
                "so path validation must fail.",
                f"subject={certs[i]['subject']}",
                "Replace with a proper CA intermediate."))
        path_len = certs[i].get("path_len")
        ca_below = ca_prefix[i] - ca_prefix[1]
        if isinstance(path_len, int) and ca_below > path_len:
            out.append(_finding(
                "chain-path-len-exceeded", Severity.HIGH,
                "Certificate path length constraint exceeded",
                "More CA certificates sit below this CA than its "
                "pathLenConstraint allows.",
                f"subject={certs[i]['subject']} path_len={path_len} ca_below={ca_below}",
                "Shorten the chain or reissue with a larger path length."))
    if len(subjects) != len(set(subjects)):
        out.append(_finding(
            "chain-duplicate", Severity.LOW, "Duplicate certificate in chain",
            "The same subject appears twice, bloating the handshake and "
            "hinting at a misconfigured bundle.",
            f"subjects={'; '.join(subjects)[:400]}", "Serve each certificate once.",
            confidence="POSSIBLE"))
    excluded = set(exclude_kinds or ())
    return _dedupe(f for f in out if f.metadata["crypto_kind"] not in excluded)


# ---------------------------------------------------------------------------
# TLS protocol / cipher posture from supplied scan data or config text
# ---------------------------------------------------------------------------

_WEAK_PROTOCOLS = {
    "sslv2": (Severity.CRITICAL, "SSLv2 is broken (DROWN) and must be off"),
    "sslv3": (Severity.HIGH, "SSLv3 is broken (POODLE) and must be off"),
    "tlsv1": (Severity.HIGH, "TLS 1.0 is deprecated and vulnerable in CBC suites (BEAST/POODLE)"),
    "tlsv1.0": (Severity.HIGH, "TLS 1.0 is deprecated and vulnerable in CBC suites (BEAST/POODLE)"),
    "tlsv1.1": (Severity.MEDIUM, "TLS 1.1 is deprecated by all major clients"),
    "tls1.0": (Severity.HIGH, "TLS 1.0 is deprecated and vulnerable in CBC suites (BEAST/POODLE)"),
    "tls1.1": (Severity.MEDIUM, "TLS 1.1 is deprecated by all major clients"),
    "tlsv10": (Severity.HIGH, "TLS 1.0 is deprecated"),
    "tlsv11": (Severity.MEDIUM, "TLS 1.1 is deprecated"),
}
_PROTOCOL_ALIASES = {"tls1": "tlsv1.0", "tlsv1_0": "tlsv1.0", "tlsv1_1": "tlsv1.1",
                     "tlsv1_2": "tlsv1.2", "tlsv1_3": "tlsv1.3",
                     "versiontls10": "tlsv1.0", "versiontls11": "tlsv1.1",
                     "versiontls12": "tlsv1.2", "versiontls13": "tlsv1.3",
                     "ssl3": "sslv3", "ssl2": "sslv2"}


def _normalise_protocol(value: Any) -> str:
    text = re.sub(r"[\s_-]", "", str(value).strip().lower())
    text = text.replace("tlsversion", "tlsv").replace("sslversion", "sslv")
    if text in ("tls10", "tlsv10"):
        return "tlsv1.0"
    if text in ("tls11", "tlsv11"):
        return "tlsv1.1"
    if text in ("tls12", "tlsv12"):
        return "tlsv1.2"
    if text in ("tls13", "tlsv13"):
        return "tlsv1.3"
    if text == "tls1":
        return "tlsv1.0"
    return text


def analyze_cipher_suite(name: Any, bits: Optional[int] = None) -> List[Dict[str, Any]]:
    """Classify one cipher-suite name; returns issue dicts (kind/severity/detail)."""
    raw = str(name or "").strip()
    if not raw or raw.startswith(("!", "-", "@")) or \
            raw.upper() in ("HIGH", "MEDIUM", "LOW", "ALL", "DEFAULT",
                            "COMPLEMENTOFDEFAULT", "COMPLEMENTOFALL"):
        return []  # OpenSSL cipher-group selector, not a suite
    upper = raw.upper()
    tokens = [t for t in re.split(r"[-_:]", upper) if t]
    issues: List[Dict[str, Any]] = []

    def add(kind, severity, detail):
        if kind not in {i["kind"] for i in issues}:
            issues.append({"kind": kind, "severity": severity, "detail": detail,
                           "cipher": raw})

    is_3des = ("3DES" in upper or "DES-CBC3" in upper or "EDE" in tokens
               or upper.startswith("TLS_RSA_WITH_3DES"))
    if "RC4" in tokens or "ARC4" in upper:
        add("cipher-rc4", Severity.HIGH, "RC4 keystream biases allow plaintext recovery")
    if is_3des:
        add("cipher-3des", Severity.MEDIUM,
            "3DES has a 64-bit block (Sweet32) and only ~112-bit strength")
    elif "DES" in tokens:
        add("cipher-des", Severity.CRITICAL, "Single DES (56-bit) is brute-forceable")
    if "NULL" in tokens or "ENULL" in upper:
        add("cipher-null", Severity.CRITICAL, "NULL cipher provides no encryption")
    if "EXP" in tokens or "EXPORT" in upper or "EXP40" in upper:
        add("cipher-export", Severity.CRITICAL,
            "Export-grade cipher (FREAK/Logjam class) is deliberately weakened")
    if tokens and tokens[0] in ("ADH", "AECDH") or "ANON" in upper:
        add("cipher-anon", Severity.HIGH,
            "Anonymous DH/ECDH has no authentication, so MITM is trivial")
    if "MD5" in tokens:
        add("cipher-md5", Severity.MEDIUM, "MD5 MAC in the suite is collision-broken")
    if "IDEA" in tokens or "SEED" in tokens or "CAMELLIA" in tokens and "CBC" in tokens:
        add("cipher-legacy", Severity.LOW, "Legacy block cipher; prefer AES-GCM/ChaCha20-Poly1305")
    tls13 = upper.startswith("TLS_AES") or upper.startswith("TLS_CHACHA")
    forward_secret = tls13 or tokens[:1] in (["ECDHE"], ["DHE"], ["EDH"]) \
        or "ECDHE" in tokens[:2] or "DHE" in tokens[:2]
    if not forward_secret and not any(i["kind"] == "cipher-anon" for i in issues):
        add("cipher-no-forward-secrecy", Severity.MEDIUM,
            "Static RSA key transport: one leaked server key decrypts all "
            "recorded traffic (no forward secrecy)")
    aead = any(t in tokens for t in ("GCM", "CHACHA20", "POLY1305", "CCM"))
    if ("CBC" in tokens or (not aead and any(t.startswith("SHA") for t in tokens)
                            and "NULL" not in tokens and "RC4" not in tokens)) \
            and not is_3des and "DES" not in tokens:
        add("cipher-cbc", Severity.LOW,
            "CBC suite (padding-oracle history); prefer AEAD (GCM/ChaCha20)")
    if bits is not None and bits and bits < 128:
        add("cipher-weak-bits", Severity.HIGH,
            f"Only {bits}-bit effective strength")
    return issues


def _protocols_from_config(text: str) -> Tuple[List[str], List[str]]:
    """Return (enabled protocols, cipher names) from nginx/Apache/Go/Java config."""
    protocols: List[str] = []
    ciphers: List[str] = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        low = stripped.lower()
        if low.startswith("ssl_protocols"):
            protocols += re.findall(r"(?i)\b(SSLv[23]|TLSv1(?:\.[0-3])?)\b", stripped)
        elif low.startswith("sslprotocol"):
            for token in stripped.split()[1:]:
                if token.lower() == "all":
                    protocols += ["SSLv3", "TLSv1.0", "TLSv1.1"]
                elif token.startswith("+"):
                    protocols.append(token[1:])
                elif token.startswith("-"):
                    protocols = [p for p in protocols
                                 if _normalise_protocol(p) != _normalise_protocol(token[1:])]
        elif re.match(r"(?i)ssl_?ciphers?\b|sslciphersuite\b", stripped):
            value = re.sub(r"(?i)^\S+\s+", "", stripped).strip(" ;\"'")
            ciphers += [c for c in re.split(r"[:\s]+", value) if c]
        m = re.search(r"MinVersion\s*:\s*tls\.(Version\w+)", stripped)
        if m and _normalise_protocol(m.group(1)) in ("tlsv1.0", "tlsv1.1"):
            protocols.append(m.group(1))
        m = re.search(r"(?i)(?:enabledProtocols|jdk\.tls\.client\.protocols)"
                      r"\s*[:=]\s*\[?([^\]\n]+)", stripped)
        if m:
            protocols += re.findall(r"(?i)(SSLv[23]|TLSv1(?:\.[0-3])?)", m.group(1))
    return protocols, ciphers


def analyze_tls_posture(data: Optional[Dict[str, Any]] = None, **kwargs: Any
                        ) -> List[Finding]:
    """Analyse supplied TLS scan/config data. Absent fields mean 'unknown',
    never 'insecure' -- only explicitly supplied facts produce findings."""
    data = dict(data or {})
    data.update(kwargs)
    out: List[Finding] = []
    protocols: List[str] = []
    raw_protocols = data.get("protocols") or data.get("supported_protocols") or []
    if isinstance(raw_protocols, dict):
        protocols += [k for k, v in list(raw_protocols.items())[:_MAX_POSTURE_ITEMS] if v]
    elif isinstance(raw_protocols, (list, tuple)):
        protocols += [str(p) for p in list(raw_protocols)[:_MAX_POSTURE_ITEMS]]
    elif isinstance(raw_protocols, str):
        protocols += re.split(r"[,\s]+", raw_protocols[:65536])[:_MAX_POSTURE_ITEMS]
    if data.get("negotiated_protocol") or data.get("version"):
        protocols.append(str(data.get("negotiated_protocol") or data.get("version")))
    ciphers: List[Tuple[str, Optional[int]]] = []
    for entry in list(data.get("ciphers") or data.get("cipher_suites") or [])[:_MAX_POSTURE_ITEMS]:
        if isinstance(entry, dict):
            ciphers.append((str(entry.get("name") or entry.get("cipher") or ""),
                            entry.get("bits")))
        else:
            ciphers.append((str(entry), None))
    if data.get("cipher"):
        c = data["cipher"]
        ciphers.append((str(c[0]), c[2] if len(c) > 2 else None)
                       if isinstance(c, (list, tuple)) else (str(c), None))
    config_text = str(data.get("config") or data.get("config_text") or "")[:_MAX_SOURCE_CHARS]
    if config_text:
        cfg_protocols, cfg_ciphers = _protocols_from_config(config_text)
        protocols += cfg_protocols
        ciphers += [(c, None) for c in cfg_ciphers]

    seen_protocols = set()
    for proto in protocols:
        norm = _normalise_protocol(proto)
        if norm in seen_protocols:
            continue
        seen_protocols.add(norm)
        weak = _WEAK_PROTOCOLS.get(norm)
        if weak:
            out.append(_finding(
                "tls-weak-protocol", weak[0], f"Weak TLS protocol enabled: {proto}",
                weak[1] + ". Downgrade attacks can force clients onto it.",
                f"protocol={proto}",
                "Disable everything below TLS 1.2 (prefer TLS 1.3).",
                cwe="CWE-326"))
    for name, bits in ciphers:
        for issue in analyze_cipher_suite(name, bits):
            out.append(_finding(
                issue["kind"], issue["severity"],
                f"Weak cipher suite: {name}", issue["detail"] + ".",
                f"cipher={name}" + (f" bits={bits}" if bits else ""),
                "Offer only ECDHE/DHE + AEAD suites (AES-GCM/ChaCha20-Poly1305); "
                "TLS 1.3 suites are fine.", cwe="CWE-327"))
    if data.get("compression") is True or data.get("tls_compression") is True:
        out.append(_finding(
            "tls-compression", Severity.HIGH, "TLS compression enabled (CRIME)",
            "Compression before encryption leaks plaintext via length oracles.",
            "compression=true", "Disable TLS compression.", cwe="CWE-310"))
    if data.get("secure_renegotiation") is False or \
            data.get("renegotiation") in ("insecure", "client-initiated"):
        out.append(_finding(
            "tls-insecure-renegotiation", Severity.HIGH,
            "Insecure TLS renegotiation",
            "Without secure renegotiation (RFC 5746) an attacker can splice "
            "their prefix onto a victim session.",
            f"secure_renegotiation={data.get('secure_renegotiation')}",
            "Enable RFC 5746 secure renegotiation or disable renegotiation.",
            cwe="CWE-295"))
    if data.get("downgrade_protection") is False or \
            data.get("tls_fallback_scsv") is False:
        # Only meaningful when a weak protocol is also reachable.
        if seen_protocols & set(_WEAK_PROTOCOLS):
            out.append(_finding(
                "tls-no-downgrade-protection", Severity.MEDIUM,
                "No TLS downgrade protection (TLS_FALLBACK_SCSV)",
                "A weak protocol is enabled and fallback signalling is "
                "absent, so downgrade attacks are not detected.",
                "tls_fallback_scsv=false",
                "Support TLS_FALLBACK_SCSV and disable weak protocols.",
                cwe="CWE-757"))
    dh_bits = data.get("dh_bits") or data.get("dh_param_bits")
    if isinstance(dh_bits, (int, float)) and dh_bits < 2048:
        out.append(_finding(
            "tls-weak-dh", Severity.HIGH, f"Weak DH parameters ({int(dh_bits)}-bit)",
            "Sub-2048-bit DH is within Logjam precomputation reach.",
            f"dh_bits={int(dh_bits)}",
            "Use >=2048-bit DH (prefer ECDHE) or RFC 7919 groups.", cwe="CWE-326"))
    for curve in list(data.get("curves") or data.get("supported_groups") or [])[:_MAX_POSTURE_ITEMS]:
        bits = _CURVE_BITS.get(str(curve).lower())
        if bits and bits < 256:
            out.append(_finding(
                "tls-weak-curve", Severity.MEDIUM,
                f"Weak TLS curve offered: {curve}",
                "Curve is below the 128-bit security level.",
                f"curve={curve}", "Offer X25519 / P-256 or stronger only.",
                cwe="CWE-326"))
    if data.get("ocsp_stapling") is False:
        out.append(_finding(
            "tls-no-ocsp-stapling", Severity.LOW, "OCSP stapling not enabled",
            "Without stapling, revocation checking is slow, leaky and often "
            "soft-fails open.", "ocsp_stapling=false",
            "Enable OCSP stapling (and Must-Staple where feasible).",
            cwe="CWE-299", confidence="POSSIBLE"))
    if config_text:
        if re.search(r"(?im)^\s*ssl_prefer_server_ciphers\s+off\b", config_text):
            out.append(_finding(
                "tls-client-cipher-preference", Severity.LOW,
                "Client cipher preference honoured",
                "Clients can pick the weakest mutually supported suite.",
                "ssl_prefer_server_ciphers off",
                "Set ssl_prefer_server_ciphers on.", cwe="CWE-757",
                confidence="POSSIBLE"))
        if re.search(r"(?im)^\s*ssl_session_tickets\s+on\b", config_text):
            out.append(_finding(
                "tls-session-tickets", Severity.LOW,
                "TLS session tickets enabled",
                "Long-lived ticket keys undermine forward secrecy if not "
                "rotated frequently.", "ssl_session_tickets on",
                "Rotate ticket keys frequently or disable tickets.",
                cwe="CWE-311", confidence="POSSIBLE"))
    headers = data.get("headers")
    hsts_value = data.get("hsts")
    if isinstance(headers, dict):
        for key, value in headers.items():
            if key.lower() == "strict-transport-security":
                hsts_value = value
        if hsts_value is None:
            out.append(_finding(
                "hsts-missing", Severity.MEDIUM, "HSTS header missing",
                "Without HSTS, first-visit / downgrade (sslstrip) attacks "
                "can keep users on HTTP.",
                "headers supplied without Strict-Transport-Security",
                "Send Strict-Transport-Security: max-age=63072000; "
                "includeSubDomains; preload over HTTPS.", cwe="CWE-319"))
    if isinstance(hsts_value, str) and hsts_value:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts_value, re.IGNORECASE)
        max_age = int(m.group(1)) if m else 0
        reasons = []
        if max_age == 0:
            reasons.append("max-age=0 disables HSTS")
        elif max_age < 31536000:
            reasons.append(f"max-age={max_age} is under one year")
        if "includesubdomains" not in hsts_value.lower().replace(" ", ""):
            reasons.append("includeSubDomains missing")
        if reasons:
            out.append(_finding(
                "hsts-weak", Severity.MEDIUM if max_age < 31536000 else Severity.LOW,
                "Weak HSTS policy", "; ".join(reasons) + ".",
                f"Strict-Transport-Security: {hsts_value[:120]}",
                "Use max-age>=31536000 with includeSubDomains (preload if ready).",
                cwe="CWE-319"))
    elif hsts_value is False:
        out.append(_finding(
            "hsts-missing", Severity.MEDIUM, "HSTS header missing",
            "HSTS explicitly reported absent; downgrade attacks stay viable.",
            "hsts=false",
            "Send Strict-Transport-Security over HTTPS.", cwe="CWE-319"))
    return _dedupe(out)


# ---------------------------------------------------------------------------
# Weak cryptography in supplied source / config text (heuristic: POSSIBLE)
# ---------------------------------------------------------------------------

_SECURITY_CTX = re.compile(
    r"password|passwd|pwd|token|secret|auth|session|signature|signing|hmac|"
    r"otp|reset|credential|api[_-]?key|private[_-]?key|jwt|cookie|csrf|"
    r"verification|activation|invite", re.IGNORECASE)
_CHECKSUM_CTX = re.compile(
    r"checksum|etag|cache|dedup|fingerprint|file[_-]?hash|content[_-]?hash|"
    r"integrity[_-]?check|usedforsecurity\s*=\s*False", re.IGNORECASE)
_PLACEHOLDER = re.compile(
    r"^(?:x+|\*+|changeme|change-me|example|test|placeholder|your[-_]|"
    r"<[^>]+>|\$\{|process\.env|os\.environ|getenv|todo|dummy|sample|"
    r"redacted|none|null|true|false)", re.IGNORECASE)


def _redact_line(line: str) -> str:
    """Evidence with string-literal contents removed (secrets never echoed)."""
    redacted = re.sub(r"(['\"])(?:(?!\1).){4,}?\1", r"\1[redacted]\1", line)
    redacted = re.sub(r"\bb(['\"])(?:(?!\1).){4,}?\1", r"b\1[redacted]\1", redacted)
    return redacted.strip()[:300]


def analyze_source_crypto(source: str, filename: str = "") -> List[Finding]:
    """Heuristic weak-crypto scan of supplied source/config text.

    Static evidence only: every finding is POSSIBLE/observed.  Checksum /
    ETag / cache-key uses of MD5/SHA-1 and ``usedforsecurity=False`` are
    deliberately not reported.
    """
    lines = [line[:_MAX_LINE_CHARS] for line in
             (source or "")[:_MAX_SOURCE_CHARS].splitlines()[:_MAX_SOURCE_LINES]]
    out: List[Finding] = []

    def add(kind, sev, title, desc, lineno, remediation, cwe="CWE-327"):
        out.append(_finding(kind, sev, title, desc,
                            _redact_line(lines[lineno - 1]) if lines else "",
                            remediation, cwe=cwe, confidence="POSSIBLE",
                            file_path=filename, line_number=lineno))

    if any("-----BEGIN" in line for line in lines) and \
            any("PRIVATE KEY-----" in line for line in lines):
        lineno = next(i for i, l in enumerate(lines, 1) if "PRIVATE KEY" in l)
        add("hardcoded-key", Severity.CRITICAL, "Private key embedded in source",
            "A PEM private key in source/config is compromised the moment "
            "the repo or artifact leaks.", lineno,
            "Move keys to a KMS/HSM or secret manager and rotate this key.",
            "CWE-798")

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*")):
            continue
        ctx = "\n".join(lines[max(0, idx - 2):idx + 1])
        security = bool(_SECURITY_CTX.search(ctx))
        checksum = bool(_CHECKSUM_CTX.search(ctx))

        # -- TLS verification disabled / trust-all -------------------------
        if re.search(
                r"verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|"
                r"rejectUnauthorized\s*:\s*false|strictSSL\s*:\s*false|"
                r"_create_unverified_context|CERT_NONE|"
                r"NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['\"]?0|"
                r"PYTHONHTTPSVERIFY\s*[:=]\s*['\"]?0|"
                r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|"
                r"verify_peer\s*(?:=>|:|=)\s*false|ssl_verify\s*[:=]\s*false|"
                r"curl\b[^\n]*\s(?:-k|--insecure)\b|"
                r"wget\b[^\n]*--no-check-certificate", line):
            add("tls-verify-disabled", Severity.HIGH,
                "TLS certificate verification disabled",
                "Any MITM with a self-signed certificate is accepted; "
                "encryption without authentication.",
                idx, "Enable verification with the system/private CA bundle; "
                "pin only with a rotation plan.", "CWE-295")
        elif re.search(r"check_hostname\s*=\s*False", line):
            add("tls-verify-disabled", Severity.MEDIUM,
                "TLS hostname verification disabled",
                "Certificates for other names are accepted, enabling MITM "
                "with any valid certificate.", idx,
                "Keep hostname verification on.", "CWE-297")
        if re.search(r"checkServerTrusted\s*\([^)]*\)\s*(?:throws[^{]*)?\{\s*\}|"
                     r"TrustAll|trust_all|ALLOW_ALL_HOSTNAME_VERIFIER|"
                     r"verify\s*\([^)]*\)\s*\{\s*return\s+true", line):
            add("tls-trust-all", Severity.CRITICAL, "Trust-all TLS verifier",
                "A trust manager / hostname verifier that accepts "
                "everything removes TLS authentication entirely.", idx,
                "Use the platform trust store; fail closed.", "CWE-295")

        # -- JWT -------------------------------------------------------------
        jwt_line = bool(re.search(r"\bjwt\b|jsonwebtoken|jose", line, re.IGNORECASE))
        if jwt_line or "algorithms" in line:
            if re.search(r"algorithms?\s*[:=]\s*\[?[^\]\n]*['\"]none['\"]|"
                         r"['\"]alg['\"]\s*:\s*['\"]none['\"]", line, re.IGNORECASE):
                add("jwt-alg-none", Severity.CRITICAL, "JWT alg=none accepted",
                    "Unsigned tokens are accepted, so anyone can forge claims.",
                    idx, "Allowlist a strong alg (RS256/ES256/EdDSA) only.",
                    "CWE-347")
            if re.search(r"verify_signature['\"]?\s*[:=]\s*False|"
                         r"verify\s*=\s*False|ignoreExpiration\s*:\s*true", line) \
                    and jwt_line:
                add("jwt-no-verify", Severity.CRITICAL,
                    "JWT signature verification disabled",
                    "Tokens are decoded without verifying the signature.",
                    idx, "Verify signature, exp, iss and aud on every token.",
                    "CWE-347")
            algs = re.findall(r"['\"](HS\d{3}|RS\d{3}|ES\d{3}|PS\d{3})['\"]", line)
            if any(a.startswith("HS") for a in algs) and \
                    any(not a.startswith("HS") for a in algs):
                add("jwt-alg-confusion", Severity.HIGH,
                    "JWT algorithm confusion surface (HS + RS/ES allowlist)",
                    "Mixing HMAC and asymmetric algs invites RS256->HS256 "
                    "confusion using the public key as HMAC secret.", idx,
                    "Pin exactly one alg family per key/issuer.", "CWE-347")
            elif any(a.startswith("HS") for a in algs) and \
                    re.search(r"public[_-]?key", line, re.IGNORECASE):
                add("jwt-alg-confusion", Severity.HIGH,
                    "JWT HMAC verified with a public key",
                    "HS* verification keyed by an RSA/EC public key is the "
                    "classic alg-confusion forgery.", idx,
                    "Use RS256/ES256 with the public key, or a real HMAC secret.",
                    "CWE-347")
            if re.search(r"\bjwt\.decode\s*\(", line) and "algorithms" not in ctx \
                    and "verify" not in line:
                add("jwt-no-alg-allowlist", Severity.MEDIUM,
                    "jwt.decode without an algorithms allowlist",
                    "Without a pinned allowlist the token header chooses "
                    "the algorithm.", idx,
                    "Pass algorithms=[...] explicitly.", "CWE-347")

        # -- Weak / fast hashes ---------------------------------------------
        weak_hash = re.search(
            r"hashlib\.(md5|sha1)\s*\(|createHash\(\s*['\"](md5|sha1)['\"]|"
            r"MessageDigest\.getInstance\(\s*['\"](MD5|SHA-?1)['\"]|"
            r"Digest::(MD5|SHA1)|CryptoJS\.(MD5|SHA1)\s*\(|"
            r"\b(md5|sha1)\s*\(", line, re.IGNORECASE)
        if weak_hash and "usedforsecurity" not in line.replace(" ", ""):
            if security:
                add("weak-hash-security", Severity.HIGH,
                    f"{weak_hash.group(0).split('(')[0]} used in a security context",
                    "MD5/SHA-1 are collision-broken and far too fast for "
                    "passwords/tokens/signatures.", idx,
                    "Use SHA-256+ for integrity, HMAC for authentication, "
                    "Argon2id/bcrypt for passwords.", "CWE-327")
            elif not checksum:
                add("weak-hash-security", Severity.MEDIUM,
                    "Weak hash (MD5/SHA-1) in unspecified context",
                    "If this digest guards integrity/authenticity it is "
                    "forgeable; checksum-only use should say so "
                    "(usedforsecurity=False).", idx,
                    "Use SHA-256+, or mark checksum-only use explicitly.",
                    "CWE-327")
        fast_pw = re.search(r"hashlib\.(sha256|sha512|sha224|sha384)\s*\(", line)
        if fast_pw and re.search(r"password|passwd|pwd", ctx, re.IGNORECASE):
            salted = "salt" in ctx.lower()
            add("fast-password-hash", Severity.HIGH,
                "Fast unsalted hash used for passwords" if not salted
                else "Fast hash used for passwords",
                "General-purpose hashes allow billions of guesses/sec "
                "offline; passwords need a slow, salted KDF.", idx,
                "Use Argon2id (preferred), bcrypt or scrypt with per-user salt.",
                "CWE-916")
        m = re.search(r"gensalt\(\s*(?:rounds|cost)\s*=\s*(\d+)|"
                      r"bcrypt[^\n]*cost\s*[:=]\s*(\d+)", line, re.IGNORECASE)
        if m and int(m.group(1) or m.group(2)) < 10:
            add("weak-password-hash-params", Severity.MEDIUM,
                "bcrypt cost factor too low",
                "Cost below 10 makes offline cracking cheap.", idx,
                "Use bcrypt cost >=12 or Argon2id.", "CWE-916")
        m = re.search(r"pbkdf2\w*\s*\(([^)]*)\)", line, re.IGNORECASE)
        if m:
            numbers = [int(n) for n in re.findall(r"\b(\d{3,})\b", m.group(1))]
            iterations = numbers[-1] if numbers else None
            if iterations is not None and iterations < 100_000:
                add("weak-password-hash-params", Severity.HIGH,
                    f"PBKDF2 iterations too low ({iterations})",
                    "OWASP guidance is >=600k iterations for PBKDF2-HMAC-SHA256.",
                    idx, "Raise iterations (>=600k) or move to Argon2id.",
                    "CWE-916")
            elif iterations is not None and iterations < 600_000:
                add("weak-password-hash-params", Severity.LOW,
                    f"PBKDF2 iterations below current guidance ({iterations})",
                    "OWASP guidance is >=600k iterations for PBKDF2-HMAC-SHA256.",
                    idx, "Raise iterations or move to Argon2id.", "CWE-916")

        # -- Weak ciphers / ECB ----------------------------------------------
        if re.search(r"MODE_ECB|['\"]AES/ECB|ECBMode|createCipheriv\(\s*['\"]"
                     r"aes-\d+-ecb", line, re.IGNORECASE):
            add("ecb-mode", Severity.HIGH, "ECB block-cipher mode",
                "ECB leaks plaintext structure (identical blocks encrypt "
                "identically).", idx,
                "Use an AEAD mode (AES-GCM / ChaCha20-Poly1305) with unique nonce.",
                "CWE-327")
        if re.search(r"\bDES(?:ede)?\.new|['\"]DES(?:ede)?/|createCipheriv\(\s*['\"]"
                     r"(?:des|des-ede3|rc4)|ARC4\.new|RC4\.new|Cipher\.getInstance"
                     r"\(\s*['\"](?:DES|RC4|ARCFOUR)", line, re.IGNORECASE):
            add("weak-cipher-code", Severity.HIGH, "Weak cipher (DES/3DES/RC4) in code",
                "DES is brute-forceable, 3DES has Sweet32, RC4 has keystream "
                "biases.", idx,
                "Use AES-GCM or ChaCha20-Poly1305.", "CWE-327")

        # -- Hardcoded key/IV/salt/secret (evidence redacted) -----------------
        assign = re.search(
            r"(?i)\b([A-Za-z_][\w-]*)\s*[:=]\s*(?:b)?(['\"])"
            r"((?:(?!\2).){8,}?)\2", line)
        if assign and re.search(r"key|secret|password|passwd|token|iv|nonce|salt",
                                assign.group(1), re.IGNORECASE) \
                and not _PLACEHOLDER.match(assign.group(3).strip()):
            name = assign.group(1).lower()
            if re.search(r"(?:^|[_-])iv(?:$|[_-])|nonce", name):
                add("static-iv", Severity.HIGH, "Hardcoded/static IV or nonce",
                    "A fixed IV/nonce with CBC/GCM leaks plaintext relations "
                    "and, for GCM, destroys authenticity.", idx,
                    "Generate a fresh random IV/nonce per message and store "
                    "it alongside the ciphertext.", "CWE-329")
            elif "salt" in name:
                add("static-salt", Severity.MEDIUM, "Hardcoded/static salt",
                    "A shared static salt defeats per-user salting (rainbow "
                    "tables / cross-user cracking).", idx,
                    "Generate a per-user random salt.", "CWE-760")
            else:
                add("hardcoded-key", Severity.HIGH,
                    f"Hardcoded credential/key material: {assign.group(1)}",
                    "Secrets in source leak with the repo/artifact and "
                    "cannot be rotated per deployment.", idx,
                    "Load from a secret manager / environment and rotate "
                    "the exposed value.", "CWE-798")
        if re.search(r"(?i)\b(?:iv|nonce)\s*[:=]\s*(?:b?['\"]\\x00['\"]\s*\*\s*\d+|"
                     r"bytes\(\s*\d+\s*\)|bytearray\(\s*\d+\s*\)|"
                     r"Buffer\.alloc\(\s*\d+\s*\))", line):
            add("static-iv", Severity.HIGH, "Zero/static IV or nonce",
                "An all-zero IV/nonce is reused for every message.", idx,
                "Generate a fresh random IV/nonce per message.", "CWE-329")

        # -- Insecure RNG for security values ---------------------------------
        if re.search(r"Math\.random\s*\(|\brandom\.(?:random|randint|choice|"
                     r"choices|getrandbits|randrange)\s*\(|\bmt_rand\s*\(|"
                     r"new\s+Random\s*\(", line) and security:
            add("insecure-rng", Severity.HIGH,
                "Non-cryptographic RNG used for a security value",
                "Predictable PRNG output makes tokens/OTPs/session ids "
                "guessable.", idx,
                "Use secrets / crypto.randomBytes / SecureRandom.", "CWE-338")

        # -- Weak key generation ----------------------------------------------
        m = re.search(r"RSA\.generate\(\s*(\d+)|generate_private_key\([^)]*"
                      r"key_size\s*=\s*(\d+)|KeyPairGenerator[^\n]*initialize\(\s*(\d+)",
                      line)
        if m:
            bits = int(next(g for g in m.groups() if g))
            if bits < 2048:
                add("weak-key-generation", Severity.HIGH,
                    f"Weak RSA key generation ({bits}-bit)",
                    "Sub-2048-bit RSA is factorable with feasible resources.",
                    idx, "Generate RSA >=3072 or Ed25519/P-256 keys.", "CWE-326")
        if re.search(r"SECP192R1|secp192|prime192|SECP224R1|secp224", line):
            add("weak-key-generation", Severity.MEDIUM,
                "Weak EC curve in key generation",
                "P-192/P-224 are below the 128-bit security level.", idx,
                "Use P-256+ or Ed25519.", "CWE-326")
    return _dedupe(out)


# ---------------------------------------------------------------------------
# Batch-GCD: shared RSA prime factor & duplicate modulus detection (offline)
# ---------------------------------------------------------------------------

def _parse_modulus(value: Any) -> Optional[int]:
    """Parse an RSA modulus into a bounded positive integer (> 1)."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        n = value
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value).lstrip(b"\x00")
        if not raw:
            return None
        n = int.from_bytes(raw, "big")
    elif isinstance(value, str):
        text = re.sub(r"[\s:_]", "", value.strip())
        if not text:
            return None
        try:
            if text.lower().startswith("0x"):
                n = int(text, 16)
            elif re.fullmatch(r"[0-9]+", text):
                n = int(text, 10)
            elif re.fullmatch(r"[0-9a-fA-F]+", text):
                n = int(text, 16)
            else:
                return None
        except ValueError:
            return None
    else:
        return None
    if n <= 1 or n.bit_length() > _MAX_MODULUS_BITS:
        return None
    return n


def extract_rsa_modulus(raw: Any) -> Optional[int]:
    """Extract a bounded RSA modulus integer from DER, PEM, or cert dict."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            return _parse_modulus(parse_der_certificate(bytes(raw)).get("rsa_modulus"))
        except ValueError:
            return None
    if isinstance(raw, str):
        parsed = parse_pem_certificates(raw)
        if not parsed:
            return None
        return _parse_modulus(parsed[0].get("rsa_modulus"))
    if not isinstance(raw, dict):
        return None
    for key in ("rsa_modulus", "modulus", "n"):
        if key in raw:
            mod = _parse_modulus(raw.get(key))
            if mod is not None:
                return mod
    for pk_key in ("public_key", "publicKey"):
        pk = raw.get(pk_key)
        if isinstance(pk, dict):
            for key in ("modulus", "n"):
                if key in pk:
                    mod = _parse_modulus(pk.get(key))
                    if mod is not None:
                        return mod
    return None


def batch_gcd(moduli: Sequence[Any]) -> List[int]:
    """Compute ``gcd(n_i, prod_{j != i} n_j)`` via product/remainder trees.

    Clean-room implementation of Bernstein's batch-GCD algorithm (used by
    Heninger et al. to detect weak/shared RSA primes across certificate
    populations).  Returns a list aligned with ``moduli`` where invalid or
    non-positive entries yield ``1``.  Bounded by ``_MAX_BATCH_GCD_MODULI``
    and ``_MAX_MODULUS_BITS``.
    """
    items = list(moduli or [])[:_MAX_BATCH_GCD_MODULI]
    if not items:
        return []
    out = [1] * len(items)
    valid_indices: List[int] = []
    valid_vals: List[int] = []
    for idx, val in enumerate(items):
        n = _parse_modulus(val)
        if n is not None:
            valid_indices.append(idx)
            valid_vals.append(n)
    if len(valid_vals) < 2:
        return out

    # Product tree (bottom-up)
    tree: List[List[int]] = [valid_vals]
    while len(tree[-1]) > 1:
        prev = tree[-1]
        level: List[int] = []
        for i in range(0, len(prev), 2):
            if i + 1 < len(prev):
                level.append(prev[i] * prev[i + 1])
            else:
                level.append(prev[i])
        tree.append(level)

    # Remainder tree (top-down): parent_rem mod (node ** 2)
    rems = tree[-1]
    for level_idx in range(len(tree) - 2, -1, -1):
        nodes = tree[level_idx]
        next_rems: List[int] = []
        for i, node in enumerate(nodes):
            parent_rem = rems[i // 2]
            next_rems.append(parent_rem % (node * node))
        rems = next_rems

    for pos, orig_idx in enumerate(valid_indices):
        n = valid_vals[pos]
        g = math.gcd(n, rems[pos] // n)
        out[orig_idx] = g
    return out


def _modulus_digest(n: int) -> str:
    length = max(1, (n.bit_length() + 7) // 8)
    return hashlib.sha256(n.to_bytes(length, "big")).hexdigest()[:16]


def analyze_rsa_batch_gcd(certificates: Sequence[Any]) -> List[Finding]:
    """Detect shared RSA prime factors and reused moduli across certificates.

    Never includes raw prime factors in finding evidence; reports factor
    bit lengths, truncated SHA-256 modulus digests, and peer labels only.
    Exact duplicate certificates (same subject, issuer, serial and modulus)
    are ignored so repeated bundle entries do not cause false positives.
    """
    entries: List[Dict[str, Any]] = []
    for raw in list(certificates or [])[:_MAX_BATCH_GCD_MODULI]:
        if isinstance(raw, str) and "BEGIN CERTIFICATE" in raw:
            for c in parse_pem_certificates(raw):
                mod = extract_rsa_modulus(c)
                if mod is not None:
                    entries.append({
                        "modulus": mod,
                        "subject": c.get("subject", ""),
                        "issuer": c.get("issuer", ""),
                        "serial": c.get("serial"),
                        "label": _cn(c.get("subject", "")) or c.get("subject", "") or "certificate",
                    })
            continue
        try:
            cert = _normalise_cert(raw)
        except ValueError:
            continue
        mod = extract_rsa_modulus(cert)
        if mod is None:
            continue
        entries.append({
            "modulus": mod,
            "subject": cert.get("subject", ""),
            "issuer": cert.get("issuer", ""),
            "serial": cert.get("serial"),
            "label": _cn(cert.get("subject", "")) or cert.get("subject", "") or "certificate",
        })
    if len(entries) < 2:
        return []

    moduli = [e["modulus"] for e in entries]
    gcds = batch_gcd(moduli)
    flagged_indices = [i for i, g in enumerate(gcds) if g > 1]
    if not flagged_indices:
        return []

    out: List[Finding] = []
    shared_peers: Dict[int, List[Tuple[str, int]]] = {}
    dup_peers: Dict[int, List[str]] = {}
    for pos_a in range(len(flagged_indices)):
        i = flagged_indices[pos_a]
        ni = entries[i]["modulus"]
        id_i = (entries[i]["subject"], entries[i]["issuer"], entries[i]["serial"])
        for pos_b in range(pos_a + 1, len(flagged_indices)):
            j = flagged_indices[pos_b]
            nj = entries[j]["modulus"]
            if ni == nj:
                id_j = (entries[j]["subject"], entries[j]["issuer"], entries[j]["serial"])
                if id_i != id_j:
                    dup_peers.setdefault(i, []).append(entries[j]["label"])
                    dup_peers.setdefault(j, []).append(entries[i]["label"])
                continue
            g = math.gcd(ni, nj)
            if 1 < g < min(ni, nj):
                shared_peers.setdefault(i, []).append((entries[j]["label"], g.bit_length()))
                shared_peers.setdefault(j, []).append((entries[i]["label"], g.bit_length()))

    for idx in sorted(shared_peers):
        entry = entries[idx]
        peers = shared_peers[idx]
        peer_names = sorted({p[0] for p in peers})
        factor_bits = max(p[1] for p in peers)
        digest = _modulus_digest(entry["modulus"])
        out.append(_finding(
            "cert-rsa-shared-prime", Severity.CRITICAL,
            f"RSA modulus shares a prime factor (batch-GCD): {entry['label']}",
            "Two distinct RSA certificates share a non-trivial prime factor "
            "(detected via batch-GCD), allowing private key recovery from "
            "public certificates alone (CWE-330/CWE-326).",
            evidence=(
                f"subject={entry['label']} modulus_sha256={digest} "
                f"factor_bits={factor_bits} shared_with={','.join(peer_names[:5])}"
            ),
            remediation=(
                "Revoke affected certificates immediately, fix CSPRNG/entropy "
                "seeding during key generation, and reissue with fresh keys "
                "(prefer Ed25519/ECDSA P-256 or RSA >=2048)."
            ),
            cwe="CWE-330", confidence="LIKELY",
            extra={
                "check_id": "cert-rsa-shared-prime",
                "cert_subject": entry["subject"],
                "modulus_sha256": digest,
                "factor_bits": factor_bits,
                "shared_with": peer_names,
            },
        ))

    for idx in sorted(dup_peers):
        if idx in shared_peers:
            continue
        entry = entries[idx]
        peer_names = sorted(set(dup_peers[idx]))
        digest = _modulus_digest(entry["modulus"])
        out.append(_finding(
            "cert-rsa-duplicate-modulus", Severity.MEDIUM,
            f"RSA modulus reused across distinct certificates: {entry['label']}",
            "Distinct certificates share the exact same RSA modulus/public "
            "key, expanding blast radius if a single key is compromised.",
            evidence=(
                f"subject={entry['label']} modulus_sha256={digest} "
                f"reused_with={','.join(peer_names[:5])}"
            ),
            remediation=(
                "Generate a unique key pair per certificate/service and rotate "
                "the shared key."
            ),
            cwe="CWE-326", confidence="LIKELY",
            extra={
                "check_id": "cert-rsa-duplicate-modulus",
                "cert_subject": entry["subject"],
                "modulus_sha256": digest,
                "reused_with": peer_names,
            },
        ))
    return _dedupe(out)


# ---------------------------------------------------------------------------
# PQC (Post-Quantum Cryptography) inventory & readiness (CBOM-style, offline)
# ---------------------------------------------------------------------------

_PQC_SAFE_TOKENS = (
    "ml-kem", "mlkem", "kyber", "ml-dsa", "mldsa", "dilithium",
    "slh-dsa", "slhdsa", "sphincs", "fn-dsa", "fndsa", "falcon",
    "frodokem", "mceliece", "classic-mceliece", "hqc", "bike",
)
_PQC_CLASSICAL_ASYM = (
    "rsa", "dsa", "dh", "ffdhe", "ecdsa", "ecdh", "ecdhe", "ec",
    "ed25519", "ed448", "x25519", "x448",
    "secp256r1", "prime256v1", "p-256", "secp384r1", "p-384",
    "secp521r1", "p-521", "secp256k1",
)
_PQC_BROKEN_TOKENS = (
    "rc4", "arc4", "des", "3des", "des-cbc3", "null", "exp", "export",
    "md2", "md4", "md5", "sha1", "sha-1", "secp192", "secp224",
    "prime192", "sslv2", "sslv3",
)
_PQC_SOURCE_PATTERNS: Tuple[Tuple[str, str, str], ...] = (
    (r"\b(?:ML[-_]?KEM|Kyber)\w*\b", "pqc-safe", "ML-KEM/Kyber"),
    (r"\b(?:ML[-_]?DSA|Dilithium|SLH[-_]?DSA|SPHINCS\+?)\w*\b", "pqc-safe", "PQC-signature"),
    (r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768Draft00)\b", "pqc-hybrid", "Hybrid-KEX"),
    (r"\b(?:RSA\.generate|RSAPrivateKey|rsa\.GenerateKey)\b", "quantum-vulnerable", "RSA"),
    (r"\b(?:ecdsa|ECDSA|SECP256R1|SECP384R1|Ed25519|X25519)\b", "quantum-vulnerable", "ECC"),
    (r"\b(?:AES[-_]?256|ChaCha20)\b", "quantum-resistant", "Symmetric-256"),
    (r"\b(?:AES[-_]?128)\b", "transitional", "Symmetric-128"),
)


def _classify_pqc_group(name: str) -> Tuple[str, bool, str]:
    """Return ``(status, is_draft, recommendation)`` for a TLS group/curve."""
    low = str(name or "").strip().lower()
    if not low:
        return "unknown", False, "Verify TLS key-exchange group."
    is_draft = "draft" in low or "kyber" in low
    has_pqc = any(tok in low for tok in ("mlkem", "ml-kem", "kyber", "frodokem", "sntrup", "hqc", "bike"))
    has_classical = any(tok in low for tok in ("x25519", "x448", "secp", "p256", "p384", "p521", "p-256", "p-384", "p-521", "ffdhe"))
    if has_pqc and has_classical:
        rec = (
            "Migrate from draft hybrid group to standardized X25519MLKEM768 / SecP256r1MLKEM768."
            if is_draft else "Hybrid post-quantum key exchange active."
        )
        return "pqc-hybrid", is_draft, rec
    if has_pqc:
        return "pqc-safe", is_draft, "Post-quantum KEM active."
    if any(b in low for b in ("secp192", "secp224", "prime192")):
        return "broken", False, "Replace weak curve with X25519MLKEM768 (or at least X25519/P-256)."
    if any(c in low for c in _PQC_CLASSICAL_ASYM):
        return (
            "quantum-vulnerable", False,
            "Enable hybrid post-quantum key exchange (e.g., X25519MLKEM768) to mitigate Harvest-Now-Decrypt-Later risk.",
        )
    return "unknown", False, "Review key-exchange group against NIST FIPS 203."


def _classify_pqc_asymmetric(name: str) -> Tuple[str, str]:
    """Return ``(status, recommendation)`` for a cert key or signature algorithm."""
    low = str(name or "").strip().lower()
    if not low:
        return "unknown", "Verify algorithm."
    if any(b in low for b in ("md2", "md4", "md5", "sha1", "sha-1")):
        return "broken", "Replace broken digest/signature immediately (migrate to SHA-256+/ML-DSA)."
    if any(tok in low for tok in _PQC_SAFE_TOKENS):
        return "pqc-safe", "NIST post-quantum algorithm in use."
    if any(tok in low for tok in _PQC_CLASSICAL_ASYM):
        return (
            "quantum-vulnerable",
            "Plan migration to NIST FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) / hybrid certificates.",
        )
    return "unknown", "Review algorithm for post-quantum readiness."


def _classify_pqc_cipher(name: str) -> Tuple[str, str]:
    """Return ``(status, recommendation)`` for a TLS cipher suite."""
    raw = str(name or "").strip()
    upper = raw.upper()
    if not upper:
        return "unknown", "Verify cipher suite."
    if any(tok in upper for tok in ("RC4", "ARC4", "DES-CBC3", "3DES", "NULL", "EXP-", "EXPORT", "MD5")):
        return "broken", "Disable broken cipher immediately; use TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256."
    if re.search(r"(?<![A-Z0-9])DES(?![A-Z0-9])", upper):
        return "broken", "Disable DES immediately."
    if "SHA384" in upper or "SHA512" in upper or "AES_256" in upper or "AES256" in upper or "CHACHA20" in upper:
        return "quantum-resistant", "Symmetric >=256-bit security resists Grover's algorithm."
    if "AES_128" in upper or "AES128" in upper or "SHA256" in upper:
        return "transitional", "Upgrade to AES-256-GCM-SHA384 or ChaCha20-Poly1305 for long-term Grover margin (CNSA 2.0)."
    return "unknown", "Review cipher suite strength."


def build_pqc_inventory(
    certificates: Optional[Sequence[Any]] = None,
    tls: Optional[Dict[str, Any]] = None,
    sources: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Build a CBOM-style post-quantum cryptography inventory over supplied data."""
    assets: List[Dict[str, Any]] = []

    def add_asset(component: str, location: str, algorithm: str, status: str,
                  recommendation: str, *, detail: str = "", draft: bool = False) -> None:
        hndl = status in ("quantum-vulnerable", "broken") and component in (
            "tls_kex", "certificate_key", "source_crypto",
        )
        risk = {
            "broken": "critical",
            "quantum-vulnerable": "high" if component == "tls_kex" else "medium",
            "transitional": "low",
            "pqc-hybrid": "low" if draft else "none",
            "quantum-resistant": "none",
            "pqc-safe": "none",
        }.get(status, "unknown")
        assets.append({
            "component": component,
            "location": location,
            "algorithm": algorithm,
            "detail": detail,
            "pqc_status": status,
            "draft": draft,
            "risk": risk,
            "hndl_risk": hndl,
            "recommendation": recommendation,
        })

    # 1. Certificates
    for raw in list(certificates or [])[:_MAX_CERTIFICATES]:
        if isinstance(raw, str) and "BEGIN CERTIFICATE" in raw:
            parsed_list = parse_pem_certificates(raw)
        else:
            try:
                parsed_list = [_normalise_cert(raw)]
            except ValueError:
                continue
        for cert in parsed_list:
            loc = _cn(cert.get("subject", "")) or cert.get("subject", "") or "certificate"
            pk = cert.get("public_key") or {}
            alg = str(pk.get("algorithm") or "")
            bits = pk.get("bits")
            curve = str(pk.get("curve") or "")
            if alg:
                status, rec = _classify_pqc_asymmetric(curve or alg)
                detail = f"bits={bits}" if bits else (curve or "")
                add_asset("certificate_key", loc, alg, status, rec, detail=detail)
            sig = str(cert.get("signature_algorithm") or "")
            if sig:
                status, rec = _classify_pqc_asymmetric(sig)
                add_asset("certificate_signature", loc, sig, status, rec)

    # 2. TLS posture (groups/curves + cipher suites)
    tls_data = tls if isinstance(tls, dict) else {}
    groups = list(tls_data.get("groups") or tls_data.get("supported_groups") or [])
    for c in list(tls_data.get("curves") or []):
        if c not in groups:
            groups.append(c)
    for grp in groups[:_MAX_POSTURE_ITEMS]:
        status, is_draft, rec = _classify_pqc_group(str(grp))
        add_asset("tls_kex", "tls", str(grp), status, rec,
                  detail="draft-hybrid" if is_draft else "", draft=is_draft)

    raw_ciphers = list(tls_data.get("ciphers") or tls_data.get("cipher_suites") or [])
    if tls_data.get("cipher"):
        c_val = tls_data["cipher"]
        raw_ciphers.append(c_val[0] if isinstance(c_val, (list, tuple)) else c_val)
    seen_ciphers = set()
    for entry in raw_ciphers[:_MAX_POSTURE_ITEMS]:
        cname = str(entry.get("name") or entry.get("cipher") or "") if isinstance(entry, dict) else str(entry)
        if not cname or cname in seen_ciphers:
            continue
        seen_ciphers.add(cname)
        status, rec = _classify_pqc_cipher(cname)
        add_asset("tls_cipher", "tls", cname, status, rec)

    # 3. Source code inventory
    for filename, text in list((sources or {}).items())[:200]:
        body = (text or "")[:_MAX_SOURCE_CHARS]
        seen_src = set()
        for pat, status, label in _PQC_SOURCE_PATTERNS:
            for m in re.finditer(pat, body):
                tok = m.group(0)
                key = (label, tok)
                if key in seen_src:
                    continue
                seen_src.add(key)
                is_draft = "draft" in tok.lower() or "kyber" in tok.lower()
                rec = {
                    "pqc-safe": "Post-quantum primitive referenced.",
                    "pqc-hybrid": "Migrate draft hybrid to standardized ML-KEM hybrid." if is_draft else "Hybrid PQC primitive referenced.",
                    "quantum-vulnerable": "Plan crypto-agility migration away from classical asymmetric primitive.",
                    "quantum-resistant": "256-bit symmetric primitive resists Grover's algorithm.",
                    "transitional": "Prefer 256-bit symmetric keys for long-term quantum margin.",
                }.get(status, "")
                add_asset("source_crypto", filename, tok, status, rec,
                          detail=label, draft=is_draft)

    counts = {
        "total": len(assets),
        "pqc_safe": 0,
        "pqc_hybrid": 0,
        "quantum_resistant": 0,
        "transitional": 0,
        "quantum_vulnerable": 0,
        "broken": 0,
        "unknown": 0,
    }
    weights = {
        "pqc-safe": 100,
        "pqc-hybrid": 100,
        "quantum-resistant": 90,
        "transitional": 60,
        "quantum-vulnerable": 20,
        "broken": 0,
        "unknown": 50,
    }
    score_sum = 0
    for a in assets:
        st = a["pqc_status"]
        key = st.replace("-", "_")
        if key in counts:
            counts[key] += 1
        w = 80 if (st == "pqc-hybrid" and a.get("draft")) else weights.get(st, 50)
        score_sum += w
    readiness_score = round(score_sum / len(assets)) if assets else 0
    has_pqc = (counts["pqc_safe"] + counts["pqc_hybrid"]) > 0
    pqc_ready = bool(
        has_pqc
        and counts["quantum_vulnerable"] == 0
        and counts["broken"] == 0
        and counts["transitional"] == 0
    )
    if pqc_ready:
        tier = "pqc-ready"
    elif counts["broken"] > 0 or (assets and readiness_score < 30):
        tier = "critical-exposure"
    elif readiness_score >= 60 and has_pqc:
        tier = "hybrid-transitioning"
    else:
        tier = "classical-legacy"
    counts["readiness_score"] = readiness_score
    counts["readiness_tier"] = tier
    return {
        "assets": assets,
        "summary": counts,
        "quantum_vulnerable_count": counts["quantum_vulnerable"],
        "pqc_ready": pqc_ready,
        "metadata": {"schema": "webripper-pqc-inventory/v1", "tier": "observed"},
    }


def analyze_pqc_readiness(
    certificates: Optional[Sequence[Any]] = None,
    tls: Optional[Dict[str, Any]] = None,
    sources: Optional[Dict[str, str]] = None,
    emit_findings: bool = False,
) -> Tuple[Dict[str, Any], List[Finding]]:
    """Build PQC inventory and optionally emit readiness findings.

    When ``emit_findings`` is False, returns only the inventory dict and an
    empty findings list so classical clean-controls keep zero false positives.
    """
    inv = build_pqc_inventory(certificates=certificates, tls=tls, sources=sources)
    if not emit_findings:
        return inv, []

    findings: List[Finding] = []
    has_kex_group = False
    has_pqc_group = False
    for asset in inv["assets"]:
        comp = asset["component"]
        st = asset["pqc_status"]
        alg = asset["algorithm"]
        loc = asset["location"]
        if comp == "tls_kex":
            has_kex_group = True
            if st in ("pqc-hybrid", "pqc-safe"):
                has_pqc_group = True
            if st == "quantum-vulnerable":
                findings.append(_finding(
                    "pqc-quantum-vulnerable-kex", Severity.LOW,
                    f"Quantum-vulnerable TLS key exchange: {alg}",
                    "Classical elliptic-curve/DH key exchange is vulnerable to "
                    "future quantum computers (Harvest Now, Decrypt Later).",
                    evidence=f"group={alg} status={st}",
                    remediation=asset["recommendation"], cwe="CWE-326",
                    confidence="LIKELY",
                    extra={"check_id": "pqc-quantum-vulnerable-kex"},
                ))
            elif st == "pqc-hybrid" and asset.get("draft"):
                findings.append(_finding(
                    "pqc-legacy-draft-hybrid", Severity.LOW,
                    f"Draft hybrid PQC group configured: {alg}",
                    "Pre-standard draft hybrid group is offered; migrate to "
                    "standardized FIPS 203 hybrid groups.",
                    evidence=f"group={alg} draft=true",
                    remediation=asset["recommendation"], cwe="CWE-327",
                    confidence="LIKELY",
                    extra={"check_id": "pqc-legacy-draft-hybrid"},
                ))
        elif comp == "certificate_key" and st == "quantum-vulnerable":
            findings.append(_finding(
                "pqc-quantum-vulnerable-key", Severity.LOW,
                f"Quantum-vulnerable certificate key: {loc} ({alg})",
                "Classical public key algorithm is vulnerable to Shor's algorithm.",
                evidence=f"subject={loc} algorithm={alg} {asset['detail']}".strip(),
                remediation=asset["recommendation"], cwe="CWE-326",
                confidence="LIKELY",
                extra={"check_id": "pqc-quantum-vulnerable-key"},
            ))
        elif comp == "certificate_signature" and st == "quantum-vulnerable":
            findings.append(_finding(
                "pqc-quantum-vulnerable-sig", Severity.LOW,
                f"Quantum-vulnerable certificate signature: {loc} ({alg})",
                "Classical certificate signature algorithm is not post-quantum safe.",
                evidence=f"subject={loc} signature_algorithm={alg}",
                remediation=asset["recommendation"], cwe="CWE-326",
                confidence="LIKELY",
                extra={"check_id": "pqc-quantum-vulnerable-sig"},
            ))
        elif comp == "tls_cipher" and st == "transitional":
            findings.append(_finding(
                "pqc-symmetric-sub256", Severity.LOW,
                f"Symmetric cipher below 256-bit PQC margin: {alg}",
                "128-bit symmetric suites / SHA-256 provide reduced Grover "
                "margin compared with CNSA 2.0 guidance (AES-256/SHA-384).",
                evidence=f"cipher={alg} status={st}",
                remediation=asset["recommendation"], cwe="CWE-326",
                confidence="LIKELY",
                extra={"check_id": "pqc-symmetric-sub256"},
            ))
    if (isinstance(tls, dict) and (tls.get("protocols") or has_kex_group)
            and not has_pqc_group):
        findings.append(_finding(
            "pqc-no-hybrid-kex", Severity.LOW,
            "No post-quantum hybrid TLS key exchange offered",
            "TLS posture does not advertise any ML-KEM/Kyber hybrid key "
            "exchange group.",
            evidence="pqc_hybrid_groups=none",
            remediation="Enable hybrid TLS 1.3 key exchange (e.g., X25519MLKEM768).",
            cwe="CWE-326", confidence="LIKELY",
            extra={"check_id": "pqc-no-hybrid-kex"},
        ))
    return inv, _dedupe(findings)


# ---------------------------------------------------------------------------
# Authorized live TLS protocol probing behind LiveChecker rails
# ---------------------------------------------------------------------------

def _default_tls_prober(host: str, port: int, probe_spec: Dict[str, Any],
                        timeout: float) -> Dict[str, Any]:
    """Bounded stdlib TLS handshake prober (read-only, no HTTP payload)."""
    kind = str(probe_spec.get("kind") or "protocol")
    value = str(probe_spec.get("value") or "")
    if kind == "metadata":
        return {}

    version_map = {}
    if hasattr(ssl, "TLSVersion"):
        for name in ("TLSv1_3", "TLSv1_2", "TLSv1_1", "TLSv1"):
            if hasattr(ssl.TLSVersion, name):
                label = name.replace("_", ".")
                if label == "TLSv1":
                    label = "TLSv1.0"
                version_map[label] = getattr(ssl.TLSVersion, name)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if kind == "protocol":
        if value == "SSLv3":
            if not hasattr(ssl.TLSVersion, "SSLv3"):
                return {"accepted": False, "error": "SSLv3 unsupported locally"}
            proto_enum = ssl.TLSVersion.SSLv3
        elif value in version_map:
            proto_enum = version_map[value]
        else:
            return {"accepted": False, "error": f"{value} unsupported locally"}
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        try:
            ctx.minimum_version = proto_enum
            ctx.maximum_version = proto_enum
        except (ValueError, ssl.SSLError) as exc:
            return {"accepted": False, "error": str(exc)}
    elif kind == "cipher":
        if "TLSv1.2" in version_map:
            ctx.minimum_version = version_map["TLSv1.2"]
            ctx.maximum_version = version_map["TLSv1.2"]
        try:
            ctx.set_ciphers(f"{value}:@SECLEVEL=0")
        except ssl.SSLError as exc:
            return {"accepted": False, "error": str(exc)}
    else:
        return {"accepted": False}

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                parsed_cert = None
                if der:
                    try:
                        parsed_cert = parse_der_certificate(der)
                    except ValueError:
                        parsed_cert = None
                out: Dict[str, Any] = {
                    "accepted": True,
                    "version": ssock.version() or value,
                    "cipher": ssock.cipher(),
                }
                comp = ssock.compression()
                if comp is not None:
                    out["compression"] = bool(comp)
                alpn = ssock.selected_alpn_protocol()
                if alpn:
                    out["alpn"] = alpn
                if parsed_cert is not None:
                    out["cert"] = parsed_cert
                return out
    except (ssl.SSLError, ValueError, OSError, socket.timeout) as exc:
        return {"accepted": False, "error": str(exc)[:200]}


def analyze_crypto_tls_live(
    targets: Sequence[Any],
    ctx: Any = None,
    prober: Optional[Callable[[str, int, Dict[str, Any], float], Dict[str, Any]]] = None,
) -> ScanResult:
    """Authorized live TLS protocol/cipher/PQC/batch-GCD probe behind rails.

    Enforces ``--authorized``, explicit allowlist, ``active-probe`` approval
    gate, kill switch, dry-run default, target/probe budgets, metadata-IP
    denial and audit logging via :class:`app.live_specialists.LiveChecker`.
    """
    from .live_specialists import (
        LiveCheckContext, LiveChecker, _resolved_metadata_block,
    )
    from .universal import KillSwitchEngaged

    ctx = ctx or LiveCheckContext()
    use_default = prober is None
    probe_fn = prober or _default_tls_prober
    checker = LiveChecker("crypto_tls", "live_crypto_tls", ctx)
    checker.prepare(list(targets or []), list(targets or []))
    # Normalize planned labels to TLS_PROBE (no HTTP GETs performed).
    checker.planned = [f"TLS_PROBE {u}" for u in checker.targets]

    started = time.time()
    findings: List[Finding] = []
    targets_detail: Dict[str, Any] = {}
    all_certs: List[Any] = []
    all_groups: List[str] = []
    all_ciphers: List[Any] = []
    all_protocols: List[str] = []

    if ctx.dry_run:
        return ScanResult(
            scanner_name="crypto_tls",
            description="Authorized live TLS protocol/cipher/PQC/batch-GCD probe (dry-run)",
            scan_time=time.time() - started,
            findings=[],
            metadata={
                "enabled": True, "tier": "observed",
                "live": {**checker.metadata(), "targets_detail": {}},
            },
        )

    def _run_probe(url: str, host: str, port: int, spec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        ctx.kill_switch.check("live_crypto_tls")
        if checker.requests_made >= ctx.max_requests:
            if not checker._budget_noted:
                checker._budget_noted = True
                checker.errors.append(
                    f"request budget exhausted ({ctx.max_requests} probes); "
                    "remaining checks skipped")
            return None
        checker.requests_made += 1
        t0 = time.time()
        try:
            res = probe_fn(host, port, spec, ctx.timeout) or {}
        except KillSwitchEngaged:
            raise
        except Exception as exc:
            checker.errors.append(f"TLS_PROBE {url} ({spec}): {exc}")
            ctx.audit.record(
                "live_crypto_tls", mode="live-specialist", target=url,
                decision="failed", detail=f"{spec.get('kind')}:{spec.get('value')} {exc}",
                decider=ctx.decider)
            return {"accepted": False, "error": str(exc)[:200]}
        ctx.audit.record(
            "live_crypto_tls", mode="live-specialist", target=url,
            decision="executed",
            detail=(f"TLS_PROBE {spec.get('kind')}:{spec.get('value')} -> "
                    f"accepted={bool(res.get('accepted'))} "
                    f"({time.time() - t0:.2f}s)"),
            decider=ctx.decider)
        checker.checks.append({
            "url": url,
            "kind": spec.get("kind"),
            "value": spec.get("value"),
            "accepted": bool(res.get("accepted")),
        })
        return res

    for url in checker.targets:
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        display_url = f"{scheme}://{host}:{port}"
        if scheme != "https":
            f = checker.finding(
                Severity.HIGH, "crypto_tls.live.cleartext_target",
                f"Cleartext HTTP target supplied for TLS probe: {display_url}",
                "Target uses unencrypted HTTP instead of HTTPS/TLS; traffic is "
                "exposed in plaintext.",
                url=display_url, category="crypto-tls",
                evidence=f"scheme={scheme} url={display_url}",
                remediation="Enable HTTPS with TLS 1.2+ (prefer TLS 1.3).",
            )
            f.metadata["crypto_kind"] = "crypto_tls.live.cleartext_target"
            findings.append(f)
            targets_detail[display_url] = {"scheme": scheme, "protocols": {}}
            continue

        if use_default:
            blocked = _resolved_metadata_block(url)
            if blocked:
                checker.errors.append(blocked)
                ctx.audit.record(
                    "live_crypto_tls", mode="live-specialist", target=url,
                    decision="denied", detail=blocked, decider=ctx.decider)
                continue

        proto_results: Dict[str, Any] = {}
        accepted_protos: List[str] = []
        observed_ciphers: List[Any] = []
        observed_groups: List[str] = []
        target_certs: List[Any] = []
        posture_meta: Dict[str, Any] = {}

        for proto in _LIVE_PROTOCOLS:
            res = _run_probe(display_url, host, port, {"kind": "protocol", "value": proto})
            if res is None:
                break
            accepted = bool(res.get("accepted"))
            entry: Dict[str, Any] = {"accepted": accepted}
            if res.get("cipher"):
                entry["cipher"] = res["cipher"]
                observed_ciphers.append(res["cipher"])
                all_ciphers.append(res["cipher"])
            if res.get("group"):
                entry["group"] = res["group"]
                observed_groups.append(str(res["group"]))
                all_groups.append(str(res["group"]))
            if res.get("compression") is True:
                posture_meta["compression"] = True
            if res.get("alpn"):
                entry["alpn"] = res["alpn"]
            if res.get("error"):
                entry["error"] = str(res["error"])[:200]
            if res.get("cert") and not target_certs:
                target_certs.append(res["cert"])
                all_certs.append(res["cert"])
            proto_results[proto] = entry
            if accepted:
                accepted_protos.append(proto)
                all_protocols.append(proto)

        weak_cipher_results: Dict[str, Any] = {}
        if "TLSv1.2" in accepted_protos or (not use_default and accepted_protos):
            for cname in _LIVE_WEAK_CIPHER_PROBES:
                res = _run_probe(display_url, host, port, {"kind": "cipher", "value": cname})
                if res is None:
                    break
                if res.get("accepted"):
                    weak_cipher_results[cname] = True
                    observed_ciphers.append(res.get("cipher") or cname)
                    all_ciphers.append(res.get("cipher") or cname)
                else:
                    weak_cipher_results[cname] = False

        # Optional handshake metadata probe (custom probers can supply full flags)
        if not use_default and checker.requests_made < ctx.max_requests:
            meta_res = _run_probe(display_url, host, port, {"kind": "metadata", "value": "handshake"})
            if isinstance(meta_res, dict):
                posture_meta.update(meta_res)
                if meta_res.get("curves"):
                    for c in meta_res["curves"]:
                        all_groups.append(str(c))
                if meta_res.get("cert") and not target_certs:
                    target_certs.append(meta_res["cert"])
                    all_certs.append(meta_res["cert"])
                if isinstance(meta_res.get("chain"), list) and not target_certs:
                    target_certs.extend(meta_res["chain"])
                    all_certs.extend(meta_res["chain"])

        posture_payload: Dict[str, Any] = dict(posture_meta)
        posture_payload["protocols"] = accepted_protos
        posture_payload["ciphers"] = [
            {"name": c[0], "bits": c[2] if len(c) > 2 else None}
            if isinstance(c, (list, tuple)) else c
            for c in observed_ciphers
        ]
        if observed_groups:
            posture_payload["groups"] = observed_groups
        # Reuse existing posture analyser (maps compression/reneg/fallback/dh/curves/ocsp)
        for f in analyze_tls_posture(posture_payload):
            f.url = display_url
            f.metadata["live"] = True
            f.metadata.setdefault("check_id", f.metadata.get("crypto_kind", ""))
            findings.append(f)
        # Additional live-only flags from metadata probe
        if posture_meta.get("server_preference") is False:
            f = checker.finding(
                Severity.LOW, "tls-client-cipher-preference",
                "Client cipher preference honoured",
                "Server does not enforce cipher preference order.",
                url=display_url, category="crypto-tls",
                evidence="server_preference=false",
                remediation="Enforce server cipher suite preference order.",
                confidence="POSSIBLE",
            )
            f.metadata["crypto_kind"] = "tls-client-cipher-preference"
            findings.append(f)
        if posture_meta.get("session_tickets") is True:
            f = checker.finding(
                Severity.LOW, "tls-session-tickets",
                "TLS session tickets enabled",
                "Long-lived ticket keys weaken forward secrecy if unrotated.",
                url=display_url, category="crypto-tls",
                evidence="session_tickets=true",
                remediation="Rotate session ticket keys frequently or disable tickets.",
                confidence="POSSIBLE",
            )
            f.metadata["crypto_kind"] = "tls-session-tickets"
            findings.append(f)

        # Certificate chain check (skip chain-incomplete when only a leaf cert is returned)
        if target_certs:
            excl = {"chain-incomplete"} if len(target_certs) == 1 else None
            for f in analyze_certificate_chain(target_certs, hostname=host,
                                               exclude_kinds=excl):
                f.url = display_url
                f.metadata["live"] = True
                f.metadata.setdefault("check_id", f.metadata.get("crypto_kind", ""))
                findings.append(f)

        targets_detail[display_url] = {
            "scheme": scheme,
            "protocols": proto_results,
            "weak_ciphers": weak_cipher_results,
            "metadata": posture_meta,
        }

    # Cross-target batch-GCD over all collected live certificates
    gcd_findings = analyze_rsa_batch_gcd(all_certs)
    for f in gcd_findings:
        f.metadata["live"] = True
        f.metadata.setdefault("check_id", f.metadata.get("crypto_kind", ""))
        findings.append(f)

    pqc_inventory = build_pqc_inventory(
        certificates=all_certs or None,
        tls={
            "protocols": all_protocols,
            "groups": all_groups,
            "ciphers": [
                c[0] if isinstance(c, (list, tuple)) else c
                for c in all_ciphers
            ],
        } if (all_protocols or all_groups or all_ciphers) else None,
    )
    findings = _dedupe(findings)
    return ScanResult(
        scanner_name="crypto_tls",
        description="Authorized live TLS protocol/cipher/PQC/batch-GCD probe",
        scan_time=time.time() - started,
        findings=findings,
        metadata={
            "enabled": True, "tier": "observed",
            "live": {**checker.metadata(), "targets_detail": targets_detail},
            "pqc_inventory": pqc_inventory,
            "batch_gcd": {
                "certificates_checked": len(all_certs),
                "shared_prime_count": sum(
                    1 for f in gcd_findings
                    if f.metadata.get("crypto_kind") == "cert-rsa-shared-prime"),
                "duplicate_modulus_count": sum(
                    1 for f in gcd_findings
                    if f.metadata.get("crypto_kind") == "cert-rsa-duplicate-modulus"),
            },
        },
    )


# ---------------------------------------------------------------------------
# Aggregate entry point
# ---------------------------------------------------------------------------

def _catalog_total() -> int:
    from .check_catalog import list_checks
    return len(list_checks("crypto_tls"))


def discover_crypto_tls_corpus(corpus, *, events=()):
    """Corpus discovery over TLS endpoint/cert snapshots + handshake-
    event aggregates (app.crypto_diff, corpus-seeded offline, nothing
    contacted or probed)."""
    from .crypto_diff import discover_crypto_tls_corpus as _discover
    return _discover(corpus, events=events)


def analyze_crypto_tls_differential(baseline, current):
    """Snapshot differential between two TLS endpoint corpora
    (app.crypto_diff)."""
    from .crypto_diff import analyze_crypto_tls_differential as _diff
    return _diff(baseline, current)


_CORPUS_KEYS = ("crypto_corpus", "tls_corpus", "endpoint_snapshots",
                "tls_snapshots", "cert_snapshots")
_EVENT_KEYS = ("handshake_events", "handshake_aggregates",
               "tls_events", "event_aggregates")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _EVENT_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def _split_bundle(data):
    """Split a corpus/differential bundle dict from posture data.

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
        found, discovery = discover_crypto_tls_corpus(
            corpus if corpus is not None else [],
            events=events if isinstance(events, list) else [events])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_crypto_tls_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra, bundle


def analyze_crypto_tls(certificates: Optional[Sequence[Any]] = None,
                       hostname: str = "", now: Optional[datetime] = None,
                       tls: Optional[Dict[str, Any]] = None,
                       sources: Optional[Dict[str, str]] = None,
                       exclude_kinds: Optional[Iterable[str]] = None,
                       corpus: Any = None,
                       events: Sequence[Any] = (),
                       baseline: Any = None,
                       current: Any = None
                       ) -> List[Finding]:
    """Run every provided-data lane and return deduped findings.

    ``corpus``/``events`` run Wave 25 corpus discovery and
    ``baseline``/``current`` the snapshot differential
    (app.crypto_diff); a ``tls`` dict may instead carry the bundle
    keys (``crypto_corpus``/``endpoint_snapshots`` +
    ``handshake_events``, ``baseline_snapshot`` +
    ``current_snapshot``), which are analysed there and excluded
    from the posture analysis.
    """
    out: List[Finding] = []
    if certificates:
        out.extend(analyze_certificate_chain(certificates, hostname=hostname,
                                             now=now, exclude_kinds=exclude_kinds))
        out.extend(analyze_rsa_batch_gcd(certificates))
    if tls and any(k in tls for k in _BUNDLE_KEYS):
        _disc, _diff, _extra, tls = _split_bundle(tls)
        out.extend(_extra)
    if tls:
        out.extend(analyze_tls_posture(tls))
    for filename, text in list((sources or {}).items())[:200]:
        out.extend(analyze_source_crypto(text, filename=filename))
    if corpus is not None or events:
        out.extend(discover_crypto_tls_corpus(
            corpus if corpus is not None else [],
            events=list(events))[0])
    if baseline is not None and current is not None:
        out.extend(analyze_crypto_tls_differential(
            baseline, current)[0])
    excluded = set(exclude_kinds or ())
    return _dedupe(f for f in out if f.metadata["crypto_kind"] not in excluded)


class CryptoTlsScanner:
    """Scanner wrapper: provided certs / TLS posture / source (offline).

    Reads ``crypto_tls_paths`` from settings.  Each path is a certificate
    (PEM/DER), a TLS-posture JSON file (``protocols``/``ciphers``/... or a
    ``crypto_tls``/``tls`` wrapper key), a config/source file, or a
    directory of those.  The live TLS scanner and white-box lane also
    exercise this module's analysers on data they already collected.
    """

    _MAX_FILES = 200
    _MAX_BYTES = 2_000_000
    _CERT_EXTS = (".pem", ".crt", ".cer", ".cert", ".der")
    _SOURCE_EXTS = (".py", ".js", ".ts", ".java", ".go", ".rb", ".php",
                    ".cs", ".c", ".cpp", ".rs", ".conf", ".cnf", ".ini",
                    ".yaml", ".yml", ".toml", ".txt")

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "crypto_tls"

    @property
    def description(self) -> str:
        return ("Certificate, TLS posture and source-crypto analysis of "
                "provided data (observed tier, offline)")

    def scan(self) -> ScanResult:
        import json
        import time
        from pathlib import Path

        started = time.time()
        paths = [str(p) for p in
                 (getattr(self._settings, "crypto_tls_paths", []) or [])]
        live_targets = [str(t) for t in
                        (getattr(self._settings, "live_crypto_tls_targets", [])
                         or []) if str(t or "").strip()]
        if not paths and not live_targets:
            return ScanResult(scanner_name="crypto_tls",
                              description=self.description,
                              scan_time=time.time() - started,
                              metadata={"enabled": False})
        files: List[Path] = []
        errors: List[str] = []
        for path in paths:
            p = Path(path)
            if p.is_dir():
                files.extend(sorted(f for f in p.rglob("*") if f.is_file()))
            elif p.is_file():
                files.append(p)
            else:
                errors.append(f"{path}: not found")
        certificates: List[Any] = []
        tls: Dict[str, Any] = {}
        sources: Dict[str, str] = {}
        examined: List[str] = []
        for f in files[:self._MAX_FILES]:
            try:
                if f.stat().st_size > self._MAX_BYTES:
                    errors.append(f"{f}: skipped (over size cap)")
                    continue
                suffix = f.suffix.lower()
                if suffix == ".der":
                    certificates.append(f.read_bytes())
                elif suffix in self._CERT_EXTS:
                    text = f.read_text(encoding="utf-8", errors="ignore")
                    certs = parse_pem_certificates(text)
                    if certs:
                        certificates.extend(certs)
                    else:
                        sources[str(f)] = text
                elif suffix == ".json":
                    data = json.loads(
                        f.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(data, dict):
                        for key in ("crypto_tls", "tls"):
                            if isinstance(data.get(key), dict):
                                data = data[key]
                                break
                        certs = data.get("certificates")
                        if isinstance(certs, list):
                            certificates.extend(certs)
                        tls.update({k: v for k, v in data.items()
                                    if k != "certificates"})
                    elif isinstance(data, list):
                        certificates.extend(data)
                elif suffix in self._SOURCE_EXTS:
                    sources[str(f)] = f.read_text(
                        encoding="utf-8", errors="ignore")
                else:
                    continue
            except Exception as exc:  # one bad input must not kill the lane
                errors.append(f"{f}: {exc}")
                continue
            examined.append(str(f))
        discovery: Dict[str, Any] = {}
        differential: Dict[str, Any] = {}
        extra_findings: List[Finding] = []
        if tls and any(k in tls for k in _BUNDLE_KEYS):
            discovery, differential, extra_findings, tls = \
                _split_bundle(tls)
        findings = analyze_crypto_tls(
            certificates=certificates or None,
            tls=tls or None,
            sources=sources or None,
        )
        findings.extend(extra_findings)
        pqc_inventory = build_pqc_inventory(
            certificates=certificates or None,
            tls=tls or None,
            sources=sources or None,
        )
        batch_gcd_meta = {
            "certificates_checked": len(certificates),
            "shared_prime_count": sum(
                1 for f in findings
                if f.metadata.get("crypto_kind") == "cert-rsa-shared-prime"),
            "duplicate_modulus_count": sum(
                1 for f in findings
                if f.metadata.get("crypto_kind") == "cert-rsa-duplicate-modulus"),
        }
        live_meta: Dict[str, Any] = {}
        if live_targets:
            from .live_specialists import LiveCheckContext, live_denied_metadata
            live_ctx = LiveCheckContext.from_settings(self._settings)
            try:
                live_result = analyze_crypto_tls_live(live_targets, ctx=live_ctx)
                findings.extend(live_result.findings)
                live_meta = live_result.metadata.get("live") or {}
                if live_result.metadata.get("pqc_inventory") and not (
                        certificates or tls or sources):
                    pqc_inventory = live_result.metadata["pqc_inventory"]
                if live_result.metadata.get("batch_gcd") and not certificates:
                    batch_gcd_meta = live_result.metadata["batch_gcd"]
            except Exception as exc:  # rails denial recorded, not a crash
                live_meta = live_denied_metadata(
                    "crypto_tls", "live_crypto_tls", live_targets, exc, live_ctx)
        findings = _dedupe(findings)
        return ScanResult(
            scanner_name="crypto_tls",
            description=self.description,
            scan_time=time.time() - started,
            findings=findings,
            metadata={
                "enabled": True, "tier": "observed",
                "summary": {"files": len(examined),
                            "certificates": len(certificates),
                            "findings": len(findings),
                            "checks_total": _catalog_total()},
                "sources": examined, "errors": errors,
                "discovery": discovery,
                "differential": differential,
                "pqc_inventory": pqc_inventory,
                "batch_gcd": batch_gcd_meta,
                "live": live_meta,
            })
