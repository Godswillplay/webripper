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

No third-party dependency is used.  ``cryptography`` is not a project
dependency, so PEM/DER certificates are decoded with a small, bounds-checked
ASN.1 reader below (only the fields this analysis needs).
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .models import Finding, ScanResult, Severity

_OWASP = "A02:2021 Cryptographic Failures"
_MAX_CERTIFICATES = 128
_MAX_FINDINGS = 5000
_MAX_SOURCE_CHARS = 2_000_000
_MAX_SOURCE_LINES = 100_000
_MAX_LINE_CHARS = 8192
_MAX_POSTURE_ITEMS = 1000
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
}
_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC", "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "1.3.101.110": "X25519", "1.3.101.111": "X448",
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
    if len(spki) > 1 and spki[1][1]:
        bit_string = spki[1][1][1:]  # drop unused-bits byte
        if key_alg in ("RSA", "RSA-PSS"):
            try:
                _t, rsa_body, _e = _read_tlv(bit_string, 0)
                modulus = _children(rsa_body)[0][1].lstrip(b"\x00")
                public_key["bits"] = (len(modulus) - 1) * 8 + modulus[0].bit_length() \
                    if modulus else 0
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
# Aggregate entry point
# ---------------------------------------------------------------------------

def analyze_crypto_tls(certificates: Optional[Sequence[Any]] = None,
                       hostname: str = "", now: Optional[datetime] = None,
                       tls: Optional[Dict[str, Any]] = None,
                       sources: Optional[Dict[str, str]] = None,
                       exclude_kinds: Optional[Iterable[str]] = None
                       ) -> List[Finding]:
    """Run every provided-data lane and return deduped findings."""
    out: List[Finding] = []
    if certificates:
        out.extend(analyze_certificate_chain(certificates, hostname=hostname,
                                             now=now, exclude_kinds=exclude_kinds))
    if tls:
        out.extend(analyze_tls_posture(tls))
    for filename, text in list((sources or {}).items())[:200]:
        out.extend(analyze_source_crypto(text, filename=filename))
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
        if not paths:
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
        findings = analyze_crypto_tls(
            certificates=certificates or None,
            tls=tls or None,
            sources=sources or None,
        )
        return ScanResult(
            scanner_name="crypto_tls",
            description=self.description,
            scan_time=time.time() - started,
            findings=findings,
            metadata={
                "enabled": True, "tier": "observed",
                "summary": {"files": len(examined),
                            "certificates": len(certificates),
                            "findings": len(findings)},
                "sources": examined, "errors": errors,
            })
