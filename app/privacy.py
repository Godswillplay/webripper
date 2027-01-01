"""Privacy / compliance lane over operator-provided data.

Everything here analyses artifacts the operator already has -- provided
datasets/records/exports, saved page HTML, cookie inventories and
``Set-Cookie`` headers, consent/CMP configuration (including TCF/GPP consent strings and
consent-mode settings), retention schedules and the log/backup config
they claim to describe, privacy-policy text, endpoint/link and
tracker-SDK inventories, HAR-style request records, DSAR/export
manifests and datasets whose quasi-identifier combinations may
re-identify people.
Nothing is fetched or probed and no third party is contacted.

Findings are tiered ``observed`` and capped below ``VERIFIED``:
provided data alone cannot prove a live consent violation or a legal
breach, and this lane is a surface review, not legal advice.  Absence
findings (no privacy-policy link, no opt-out mechanism, trackers with
no consent signal) are only raised when the provided document is
recognisably that kind of surface, are confidence ``POSSIBLE``, and
say the item was not present in the provided data -- a partial export
can explain the absence.

Evidence discipline is stricter than the other lanes: raw personal
data is never stored in a finding.  Emails, phones, payment cards,
government IDs, IBANs, dates of birth, addresses, names, precise
coordinates and cookie values are masked/redacted in evidence,
metadata and summaries; only the type, count, source/line and a
masked shape (e.g. card last-4) are reported.

Wave 33 D4 adds offline corpus discovery over processing-system
snapshots plus data-activity aggregates and a snapshot
differential (``app.privacy_diff``); aggregates are provided
data, never VERIFIED, discovery crawls no consent flow and
contacts no third party, and subject identifiers match only as
fingerprints that are never echoed.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .fixture_scope import is_fixture_dir_name, is_fixture_path
from .forensics import redact_text as _forensics_redact
from .models import Finding, ScanResult, Severity
from .privacy_consent import (
    CONSENT_FLOW_CHECK_IDS,
    analyze_consent_flow,
    analyze_consent_flow_from_files,
    analyze_consent_flow_with_summary,
    analyze_pre_consent_differential,
)

MAX_LINES = 200_000
MAX_LINE_CHARS = 8192
MAX_FINDINGS = 1000
MAX_FILE_BYTES = 5_000_000
MAX_FILES = 200
MAX_FLATTEN_NODES = 50_000
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "privacy"

AREAS = ("pii", "cookies", "retention", "rights")

_REMEDIATION = {
    "pii": "Remove or tokenise personal data from datasets, logs and URLs; "
           "never store CVVs or full card numbers (use a PCI DSS payment "
           "processor), encrypt government IDs at rest, and minimise what "
           "is collected and retained.",
    "cookies": "Load non-essential trackers only after opt-in consent with "
               "an equally easy reject path, honour Global Privacy Control, "
               "cap cookie lifetimes, and set Secure/HttpOnly/SameSite on "
               "session cookies.",
    "retention": "Define per-category retention periods, expire logs and "
                 "backups, hard-delete (not just soft-delete) erased data, "
                 "and state concrete periods in the retention policy.",
    "rights": "Publish a complete privacy policy, provide working access / "
              "export / deletion / opt-out-of-sale-or-share and sensitive-"
              "data limit-use mechanisms, and review the surface with "
              "privacy counsel (this lane is not legal advice).",
}


# --------------------------------------------------------------------------
# Checksum helpers (public: useful to callers and tests)
# --------------------------------------------------------------------------

def luhn_valid(digits: str) -> bool:
    digits = re.sub(r"\D", "", str(digits or ""))
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_valid(digits: str) -> bool:
    """Verhoeff checksum (Aadhaar)."""
    digits = re.sub(r"\D", "", str(digits or ""))
    if len(digits) != 12 or digits[0] in "01":
        return False
    check = 0
    for i, ch in enumerate(reversed(digits)):
        check = _VERHOEFF_D[check][_VERHOEFF_P[i % 8][int(ch)]]
    return check == 0


def iban_valid(value: str) -> bool:
    """IBAN mod-97 validation."""
    text = re.sub(r"\s+", "", str(value or "")).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", text):
        return False
    rearranged = text[4:] + text[:4]
    numeric = "".join(str(int(ch, 36)) if ch.isalpha() else ch
                      for ch in rearranged)
    return int(numeric) % 97 == 1


# --------------------------------------------------------------------------
# Masking / redaction: raw PII must never reach a finding
# --------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ \-]?){12,18}\d\b")
_SSN_RE = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
_AADHAAR_RE = re.compile(r"\b[2-9]\d{3}[ \-]\d{4}[ \-]\d{4}\b|\b[2-9]\d{11}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}"
                      r"(?:[ ]?[A-Z0-9]{1,3})?\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_NI_RE = re.compile(r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\d{6}[A-D]\b")
_PHONE_RE = re.compile(
    r"(?<![\d\-])\+\d{1,3}[ \-.]?\(?\d{2,4}\)?(?:[ \-.]?\d{3,4}){1,3}\b"
    r"|(?<![\d\-])\(\d{3}\)[ \-.]?\d{3}[ \-.]?\d{4}\b"
    r"|(?<![\d\-])\b\d{3}[ \-.]\d{3}[ \-.]\d{4}\b"
    r"|(?<![\d\-])\b0\d{4}[ \-]\d{6}\b")
_COORD_RE = re.compile(r"-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}")
_LABEL_VALUE_RE = re.compile(
    r"(?i)\b(full[_ ]?name|first[_ ]?name|last[_ ]?name|home[_ ]?address|"
    r"street[_ ]?address|postal[_ ]?address|date[_ ]?of[_ ]?birth|dob|"
    r"passport(?:[_ ]?(?:number|no|id))?|diagnosis|medical[_ ]?condition|"
    r"cvv|cvc|card[_ ]?security[_ ]?code|ssn|social[_ ]?security(?:[_ ]?number)?|"
    r"aadhaar|national[_ ]?insurance(?:[_ ]?number)?|latitude|longitude|"
    r"fingerprint[_ ]?template|face[_ ]?embedding|biometric[_ ]?template|"
    r"tc[_ ]?string|tcf[_ ]?string|gpp[_ ]?string|euconsent-v2|"
    r"consent[_ ]?string)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+(?: [^\s,;\"']+){0,5})")
_COOKIE_VALUE_RE = re.compile(
    r"(?i)\b(set-cookie|cookie)(\s*:\s*)([A-Za-z0-9_\-\.]+)=([^;\s]+)")
_KV_SECRET_RE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:sessionid|session[_-]?id|auth[_-]?token|"
    r"access[_-]?token|password|passwd|secret|api[_-]?key|token)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")


def mask_email(value: str) -> str:
    local, _, domain = str(value).partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"


def _mask_digits(value: str, keep: int = 4) -> str:
    digits = re.sub(r"\D", "", value)
    return f"****{digits[-keep:]}" if len(digits) > keep else "****"


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Mask every personal-data shape this lane detects, then bound."""
    text = str(value or "")[:65536]
    text = re.sub(
        r"(?i)([?&](?:user_)?(?:email|phone|ssn|dob|date_of_birth|name|"
        r"address|card|passport|aadhaar|diagnosis)=)[^&\s\"']+",
        r"\1[redacted]", text)
    text = _COOKIE_VALUE_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}=[redacted]", text)
    text = _LABEL_VALUE_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _KV_SECRET_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _EMAIL_RE.sub(lambda m: mask_email(m.group(0)), text)
    text = _IBAN_RE.sub(
        lambda m: "[redacted-iban]" if iban_valid(m.group(0)) else m.group(0),
        text)
    text = _AADHAAR_RE.sub(
        lambda m: f"**** **** {_mask_digits(m.group(0))[-4:]}"
        if verhoeff_valid(m.group(0)) else m.group(0), text)
    text = _SSN_RE.sub(r"***-**-\3", text)

    def _card_sub(m: "re.Match[str]") -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return _mask_digits(digits) if luhn_valid(digits) else m.group(0)

    text = _CARD_CANDIDATE_RE.sub(_card_sub, text)
    text = _PAN_RE.sub("[redacted-pan]", text)
    text = _NI_RE.sub("[redacted-ni]", text)
    text = _PHONE_RE.sub(lambda m: f"***-***-{_mask_digits(m.group(0))[-4:]}",
                         text)
    text = _COORD_RE.sub("[redacted-coordinates]", text)
    return _forensics_redact(text, max_chars)


def _clean_meta(value: Any, _depth: int = 0) -> Any:
    if _depth > 32:
        return "[truncated]"
    if isinstance(value, dict):
        return {str(k)[:80]: _clean_meta(v, _depth + 1)
                for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple)):
        return [_clean_meta(v, _depth + 1) for v in list(value)[:50]]
    if isinstance(value, str):
        return redact_text(value, 200)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value), 200)


# --------------------------------------------------------------------------
# Input normalisation (same shape as the physical lane)
# --------------------------------------------------------------------------

Line = Tuple[str, int, str]


def _flatten(data: Any, prefix: str, out: List[str],
             budget: List[int], _depth: int = 0) -> None:
    if budget[0] <= 0 or _depth > 64 or len(out) > MAX_LINES:
        return
    budget[0] -= 1
    if isinstance(data, dict):
        for key, val in list(data.items())[:2000]:
            name = f"{prefix}.{key}" if prefix else str(key)
            _flatten(val, name[:512], out, budget, _depth + 1)
    elif isinstance(data, (list, tuple)):
        for idx, val in enumerate(list(data)[:2000]):
            _flatten(val, f"{prefix}[{idx}]"[:512], out, budget, _depth + 1)
    elif isinstance(data, str):
        if "\n" in data:
            out.extend(data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES])
        elif prefix:
            out.append(f"{prefix} = {data}")
        else:
            out.append(data)
    elif isinstance(data, bool):
        out.append(f"{prefix} = {str(data).lower()}")
    elif data is None:
        out.append(f"{prefix} = none")
    elif isinstance(data, (int, float)):
        out.append(f"{prefix} = {data}")
    else:
        out.append(f"{prefix} = {data}")


def _to_lines(data: Any, source: str) -> Tuple[List[Line], List[str]]:
    errors: List[str] = []
    raw: List[str] = []
    if isinstance(data, str):
        text = data[:MAX_FILE_BYTES].strip()
        if text[:1] in ("{", "["):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, (dict, list)):
                _flatten(doc, "", raw, [MAX_FLATTEN_NODES])
            else:
                raw = data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES]
        else:
            raw = data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES]
    elif isinstance(data, (dict, list, tuple)):
        _flatten(data, "", raw, [MAX_FLATTEN_NODES])
    else:
        errors.append(f"unsupported privacy input: {type(data).__name__}")
        return [], errors
    lines: List[Line] = []
    for idx, line in enumerate(raw[:MAX_LINES], start=1):
        text = str(line)[:MAX_LINE_CHARS].rstrip()
        if text.strip():
            lines.append((source, idx, text))
    return lines, errors


def _finding(sev: Severity, area: str, kind: str, title: str,
             description: str, *, evidence: str = "",
             confidence: str = "LIKELY", source: str = "",
             line_no: int = 0, **meta: Any) -> Finding:
    if confidence == "VERIFIED":      # provided data alone never verifies
        confidence = "LIKELY"
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind, "area": area,
                                "source": source, "line": line_no}
    metadata.update(_clean_meta(meta))
    return Finding(severity=sev, category=CATEGORY, title=title[:200],
                   description=description[:700],
                   evidence=redact_text(evidence),
                   file_path=source, line_number=line_no,
                   confidence=confidence, metadata=metadata, tier=TIER,
                   remediation=_REMEDIATION.get(area, ""))


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("kind"), f.metadata.get("id_type"),
               f.metadata.get("vendor"), f.metadata.get("element"),
               f.file_path, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out[:MAX_FINDINGS]


def _doc(lines: List[Line]) -> str:
    return "\n".join(t for _, _, t in lines)




# --------------------------------------------------------------------------
# PII detection in provided data
# --------------------------------------------------------------------------

_ROLE_LOCALPARTS = {
    "noreply", "no-reply", "no_reply", "privacy", "dpo", "data-protection",
    "dataprotection", "gdpr", "ccpa", "contact", "support", "info",
    "admin", "hello", "sales", "legal", "abuse", "postmaster", "webmaster",
    "donotreply", "do-not-reply", "notifications", "notification",
    "mailer-daemon", "example", "test", "user", "username", "your-email",
    "you", "name", "email", "firstname.lastname", "john.doe", "jane.doe",
}
_PLACEHOLDER_DOMAINS = ("example.com", "example.org", "example.net",
                        "example.invalid", "test.com", "domain.com",
                        "yourdomain.com", "localhost", "invalid")
# Published payment-processor test PANs: fixtures, not cardholder data.
_TEST_PANS = {
    "4111111111111111", "4242424242424242", "4012888888881881",
    "378282246310005", "371449635398431", "6011111111111117",
    "6011000990139424", "3530111333300000", "3566002020360505",
    "5555555555554444", "2223003122003222", "6759649826438453",
    "6759649826438453", "378282246310005", "340000000000009",
    "4000056655665556", "5200828282828210", "5105105105105100",
}
_EXAMPLE_SSNS = {"123-45-6789", "078-05-1120"}


def _is_placeholder_email(value: str) -> bool:
    local, _, domain = value.lower().partition("@")
    return (local in _ROLE_LOCALPARTS
            or domain in _PLACEHOLDER_DOMAINS
            or domain.endswith((".example", ".invalid", ".test", ".local"))
            or local.startswith(("test", "example", "sample", "demo")))


def _ssn_valid(value: str) -> bool:
    if value in _EXAMPLE_SSNS:
        return False
    area, group, serial = (int(p) for p in value.split("-"))
    return (area not in (0, 666) and area < 900 and group != 0
            and serial != 0)


def _card_brand(digits: str) -> str:
    if digits.startswith("4"):
        return "Visa"
    if digits[:2] in ("34", "37"):
        return "Amex"
    if digits[:2] in ("51", "52", "53", "54", "55") or \
            2221 <= int(digits[:4]) <= 2720:
        return "Mastercard"
    if digits.startswith(("6011", "65")) or 644 <= int(digits[:3]) <= 649:
        return "Discover"
    if digits[:2] in ("36", "38") or 300 <= int(digits[:3]) <= 305:
        return "Diners"
    if 3528 <= int(digits[:4]) <= 3589:
        return "JCB"
    if digits.startswith("62"):
        return "UnionPay"
    return ""


def _phone_plausible(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 7 <= len(digits) <= 15:
        return False
    # Fictional 555-0100..0199 range and toll-free business numbers.
    if re.search(r"555[ \-.](?:01\d\d)\b", value):
        return False
    if re.match(r"(?:\+?1[ \-.]?)?\(?(?:800|888|877|866|855|844|833)\)?",
                value):
        return False
    return True


_SENSITIVE_LABEL_RE = re.compile(
    r"(?i)\b(diagnosis|medical[_ ]?(?:condition|record|history)|"
    r"health[_ ]?condition|hiv[_ ]?status|blood[_ ]?type|"
    r"fingerprint[_ ]?template|face[_ ]?(?:embedding|template|geometry)|"
    r"voiceprint|biometric[_ ]?(?:template|identifier|data)|"
    r"genetic[_ ]?(?:data|test|marker)|dna[_ ]?profile|"
    r"religion|religious[_ ]?belief|political[_ ]?(?:opinion|affiliation)|"
    r"sexual[_ ]?orientation|union[_ ]?membership|"
    r"racial[_ ]?or[_ ]?ethnic|ethnicity)\b\s*[:=]\s*\S+")
_CHILD_RE = re.compile(
    r"(?i)\b(?:child|minor|kid)[_ ]?age\s*[:=]\s*(\d{1,2})\b|"
    r"\bage\s*[:=]\s*(\d{1,2})\b[^.\n]*\b(?:child|minor|under\s*1[36])\b|"
    r"\bdate[_ ]?of[_ ]?birth\s*[:=]\s*(\d{4})-\d{2}-\d{2}")
_DOB_LABEL_RE = re.compile(
    r"(?i)\b(?:date[_ ]?of[_ ]?birth|dob|birth[_ ]?date)\b\s*[:=]\s*"
    r"(\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4}|"
    r"\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*"
    r"\s+\d{4})")
_FIELD_PII_RE = re.compile(
    r"(?i)\b(full[_ ]?name|first[_ ]?name|last[_ ]?name|"
    r"home[_ ]?address|street[_ ]?address|postal[_ ]?address|"
    r"mailing[_ ]?address)\b\s*[:=]\s*(\S.*)$")
_PASSPORT_RE = re.compile(
    r"(?i)\bpassport(?:[_ ]?(?:number|no|id))?\b\s*[:=]\s*"
    r"([A-Z0-9]{6,12})\b")
_CVV_RE = re.compile(
    r"(?i)\b(?:cvv|cvc|cvv2|card[_ ]?security[_ ]?code|"
    r"security[_ ]?code)\b\s*[:=]\s*(\d{3,4})\b")
_GEO_LABEL_RE = re.compile(
    r"(?i)\b(?:latitude|lat)\b\s*[:=]\s*(-?\d{1,3}\.\d{4,})"
    r"[^.\n]*\b(?:longitude|lon|lng)\b\s*[:=]\s*(-?\d{1,3}\.\d{4,})|"
    r"\bgps[_ ]?coordinates?\b\s*[:=]\s*(-?\d{1,3}\.\d{4,})\s*,\s*"
    r"(-?\d{1,3}\.\d{4,})")
_IP_LABEL_RE = re.compile(
    r"(?i)\b(?:user|client|customer|visitor)[_ ]?ip(?:[_ ]?address)?\b"
    r"\s*[:=]\s*((?:\d{1,3}\.){3}\d{1,3})\b")
_PLACEHOLDER_VALUE_RE = re.compile(
    r"(?i)^(?:\[?redacted\]?|\*+|x+|none|null|n/?a|unknown|test|example|"
    r"sample|placeholder|masked|hashed|tokeni[sz]ed)\b")


def _pii_lines(lines: List[Line]) -> List[Finding]:
    area = "pii"
    findings: List[Finding] = []
    seen_values = set()          # in-memory dedupe only; never reported
    counts: Counter = Counter()  # distinct values per type
    url_hits: List[Line] = []
    log_hits: List[Line] = []

    def add(sev, kind, title, desc, src, no, line, conf="LIKELY", **meta):
        findings.append(_finding(sev, area, kind, title, desc,
                                 evidence=line, confidence=conf,
                                 source=src, line_no=no, **meta))

    def fresh(kind: str, value: str) -> bool:
        key = (kind, re.sub(r"[\s\-]", "", value).lower())
        if key in seen_values:
            return False
        seen_values.add(key)
        counts[kind] += 1
        return True

    for src, no, line in lines:
        line_has_pii = False

        for m in _EMAIL_RE.finditer(line):
            value = m.group(0)
            if _is_placeholder_email(value):
                continue
            line_has_pii = True
            if not fresh("email", value):
                continue
            add(Severity.LOW, "privacy-pii-email",
                "Email address in provided data",
                "A personal email address appears in the provided data "
                "(masked in evidence).", src, no, line,
                masked=mask_email(value))
        # Cards before phones/IDs so digit runs are claimed once.
        card_spans = []
        if re.match(r"^\s*_?[A-Z][A-Z0-9_]*\s*[:=]\s*\d[\d_]*"
                    r"\s*,?\s*(?:#.*)?$", line):
            continue
        for m in _CARD_CANDIDATE_RE.finditer(line):
            digits = re.sub(r"\D", "", m.group(0))
            brand = _card_brand(digits)
            if len(digits) >= 13:
                card_spans.append(m.span())
            if not brand or digits in _TEST_PANS or not luhn_valid(digits):
                continue
            if len(digits) == 15 and brand != "Amex":
                continue
            line_has_pii = True
            if not fresh("payment-card", digits):
                continue
            add(Severity.HIGH, "privacy-pii-payment-card",
                f"Payment card number ({brand}) in provided data",
                "A Luhn-valid payment card number appears in the "
                "provided data (only last-4 shown). Full PANs must not "
                "be stored outside a PCI DSS environment.",
                src, no, line, brand=brand, masked=_mask_digits(digits))
        for m in _CVV_RE.finditer(line):
            if not fresh("cvv", f"{src}:{no}"):
                continue
            line_has_pii = True
            add(Severity.HIGH, "privacy-cvv-stored",
                "Card security code (CVV/CVC) in provided data",
                "A card security code appears in the provided data. "
                "CVVs must never be stored after authorisation.",
                src, no, line)
        for m in _SSN_RE.finditer(line):
            if not _ssn_valid(m.group(0)):
                continue
            line_has_pii = True
            if not fresh("ssn", m.group(0)):
                continue
            add(Severity.HIGH, "privacy-pii-gov-id",
                "US Social Security number in provided data",
                "A structurally valid SSN appears in the provided data "
                "(masked in evidence).", src, no, line, id_type="ssn",
                masked=f"***-**-{m.group(3)}")
        for m in _AADHAAR_RE.finditer(line):
            digits = re.sub(r"\D", "", m.group(0))
            if any(s <= m.start() < e for s, e in card_spans):
                continue
            labelled = "aadhaar" in line.lower() or \
                "uidai" in line.lower()
            if not verhoeff_valid(digits):
                continue
            if " " not in m.group(0) and "-" not in m.group(0) \
                    and not labelled:
                continue  # bare 12-digit runs need a label or grouping
            if not fresh("aadhaar", digits):
                continue
            line_has_pii = True
            add(Severity.HIGH, "privacy-pii-gov-id",
                "Aadhaar number in provided data",
                "A Verhoeff-valid Aadhaar number appears in the "
                "provided data (masked in evidence).",
                src, no, line, id_type="aadhaar",
                masked=f"**** **** {digits[-4:]}")
        for m in _IBAN_RE.finditer(line):
            value = re.sub(r"\s+", "", m.group(0))
            if not iban_valid(value) or not fresh("iban", value):
                continue
            line_has_pii = True
            add(Severity.HIGH, "privacy-pii-iban",
                "IBAN in provided data",
                "A mod-97-valid IBAN appears in the provided data "
                "(masked in evidence).", src, no, line,
                masked=f"{value[:2]}** **** {value[-4:]}")
        if re.search(r"(?i)\bpan\b|permanent[_ ]account", line) or \
                _PAN_RE.search(line):
            for m in _PAN_RE.finditer(line):
                value = m.group(0)
                if value[3] not in "PCHFATBLJG":
                    continue
                if not fresh("pan", value):
                    continue
                line_has_pii = True
                labelled = bool(re.search(r"(?i)\bpan\b", line))
                add(Severity.MEDIUM, "privacy-pii-gov-id",
                    "Indian PAN in provided data",
                    "A PAN-shaped identifier appears in the provided "
                    "data (redacted in evidence).", src, no, line,
                    conf="LIKELY" if labelled else "POSSIBLE",
                    id_type="pan", masked="[redacted-pan]")
        for m in _NI_RE.finditer(line):
            value = m.group(0)
            if value[:2] in ("BG", "GB", "KN", "NK", "NT", "TN", "ZZ"):
                continue
            if not fresh("national-insurance", value):
                continue
            line_has_pii = True
            labelled = bool(re.search(
                r"(?i)national[_ ]?insurance|\bni[_ ]?number\b", line))
            add(Severity.MEDIUM, "privacy-pii-gov-id",
                "UK National Insurance number in provided data",
                "A National-Insurance-shaped identifier appears in the "
                "provided data (redacted in evidence).", src, no, line,
                conf="LIKELY" if labelled else "POSSIBLE",
                id_type="national-insurance", masked="[redacted-ni]")
        for m in _PASSPORT_RE.finditer(line):
            value = m.group(1)
            if _PLACEHOLDER_VALUE_RE.match(value) or \
                    not fresh("passport", value):
                continue
            line_has_pii = True
            add(Severity.HIGH, "privacy-pii-passport",
                "Passport number in provided data",
                "A passport number appears in the provided data "
                "(redacted in evidence).", src, no, line)
        for m in _PHONE_RE.finditer(line):
            value = m.group(0)
            if any(s <= m.start() < e for s, e in card_spans):
                continue
            if _SSN_RE.fullmatch(value.strip()):
                continue
            if re.search(r"(?i)\b(?:order|invoice|tracking|reference|"
                         r"ticket|case)[_ ]?(?:id|number|no)?\b\s*[:=#]?\s*$",
                         line[:m.start()]):
                continue  # order/reference number, not a phone
            if not _phone_plausible(value):
                continue
            line_has_pii = True
            if not fresh("phone", value):
                continue
            add(Severity.MEDIUM, "privacy-pii-phone",
                "Phone number in provided data",
                "A phone number appears in the provided data (masked "
                "in evidence).", src, no, line,
                masked=f"***-***-{_mask_digits(value)[-4:]}")
        if _DOB_LABEL_RE.search(line) and fresh("dob", f"{src}:{no}"):
            line_has_pii = True
            add(Severity.MEDIUM, "privacy-pii-date-of-birth",
                "Date of birth in provided data",
                "A date of birth appears in the provided data "
                "(redacted in evidence); DOB is a common identity-"
                "verification factor.", src, no, line)
        m = _FIELD_PII_RE.search(line)
        if m and not _PLACEHOLDER_VALUE_RE.match(m.group(2).strip()):
            field_name = re.sub(r"[\s]+", "_", m.group(1).lower())
            kind = ("privacy-pii-address" if "address" in field_name
                    else "privacy-pii-name")
            if fresh(kind, f"{src}:{no}:{field_name}"):
                line_has_pii = True
                add(Severity.MEDIUM if "address" in field_name
                    else Severity.LOW, kind,
                    f"{'Postal address' if 'address' in field_name else 'Name'}"
                    " field in provided data",
                    "A populated name/address field appears in the "
                    "provided data (value redacted in evidence).",
                    src, no, line, field=field_name)
        if _GEO_LABEL_RE.search(line) and fresh("geo", f"{src}:{no}"):
            line_has_pii = True
            add(Severity.MEDIUM, "privacy-precise-geolocation",
                "Precise geolocation in provided data",
                "Precise latitude/longitude coordinates appear in the "
                "provided data (redacted in evidence); precise "
                "location is sensitive personal data.", src, no, line)
        if _SENSITIVE_LABEL_RE.search(line) and \
                fresh("sensitive", f"{src}:{no}"):
            line_has_pii = True
            add(Severity.HIGH, "privacy-sensitive-category-data",
                "Sensitive-category data in provided data",
                "Health, biometric, genetic or other special-category "
                "data appears in the provided data (value redacted); "
                "it needs a heightened lawful basis and safeguards.",
                src, no, line)
        m = _CHILD_RE.search(line)
        if m:
            age = None
            if m.group(1) or m.group(2):
                age = int(m.group(1) or m.group(2))
            elif m.group(3):
                age = date.today().year - int(m.group(3))
            if age is not None and age < 16 and \
                    fresh("child", f"{src}:{no}"):
                line_has_pii = True
                add(Severity.HIGH, "privacy-childrens-data",
                    "Child's personal data in provided data",
                    "The provided data includes a record for a child "
                    "under 16; children's data needs parental consent "
                    "and heightened protection.", src, no, line)
        m = _IP_LABEL_RE.search(line)
        if m and fresh("ip", m.group(1)):
            line_has_pii = True
            add(Severity.LOW, "privacy-pii-ip-address",
                "User IP address in provided data",
                "A user/client IP address appears in the provided "
                "data; IP addresses are personal data under GDPR.",
                src, no, line, masked="[redacted-ip]")
        if line_has_pii:
            if re.search(r"(?i)[?&](?:email|phone|ssn|dob|name|address|"
                         r"card|passport|aadhaar)=", line) or \
                    re.search(r"(?i)\b(?:GET|POST)\s+\S*[?&]\S*@", line):
                url_hits.append((src, no, line))
            if re.search(r"(?i)\b(?:INFO|DEBUG|WARN|ERROR|TRACE)\b", line) \
                    and re.search(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", line):
                log_hits.append((src, no, line))

    if url_hits:
        src, no, line = url_hits[0]
        findings.append(_finding(
            Severity.HIGH, area, "privacy-pii-in-url",
            "Personal data in URL query string",
            f"{len(url_hits)} provided line(s) carry personal data in "
            "a URL query string, where it leaks into logs, referrers "
            "and browser history (values masked in evidence).",
            evidence=line, source=src, line_no=no,
            occurrences=len(url_hits)))
    if log_hits:
        src, no, line = log_hits[0]
        findings.append(_finding(
            Severity.MEDIUM, area, "privacy-pii-in-logs",
            "Personal data in log lines",
            f"{len(log_hits)} provided log line(s) contain personal "
            "data (masked in evidence); logs are widely copied and "
            "retained, so PII should be redacted before logging.",
            evidence=line, source=src, line_no=no,
            occurrences=len(log_hits)))
    total = sum(counts.values())
    biggest = max(counts.values()) if counts else 0
    if biggest >= 10 or total >= 25:
        src, no, line = lines[0] if lines else ("provided", 0, "")
        findings.append(_finding(
            Severity.HIGH, area, "privacy-pii-bulk-dataset",
            "Bulk personal-data dataset in provided data",
            f"The provided data contains personal data at bulk scale "
            f"({total} distinct value(s) across "
            f"{len(counts)} type(s)); a breach or over-retention "
            "affects many people at once. Counts only -- no raw "
            "values are reported.",
            evidence=line, source=src, line_no=no,
            record_count=biggest, distinct_values=total,
            pii_types=sorted(counts)))
    return _dedupe(findings)


def analyze_pii(data: Any, *, source: str = "provided") -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _pii_lines(lines)


# --------------------------------------------------------------------------
# Cookie / consent analysis
# --------------------------------------------------------------------------

# Known tracking/analytics/advertising cookie names -> vendor.
_TRACKER_COOKIES = {
    "_ga": "Google", "_gid": "Google", "_gat": "Google",
    "_gcl_au": "Google", "_gac_": "Google", "__utma": "Google",
    "__utmb": "Google", "__utmz": "Google", "ide": "Google",
    "test_cookie": "Google", "n_id": "Google",
    "_fbp": "Meta", "_fbc": "Meta", "fr": "Meta",
    "_hjid": "Hotjar", "_hj": "Hotjar",
    "_clck": "Microsoft Clarity", "_clsk": "Microsoft Clarity",
    "_uetsid": "Microsoft", "_uetvid": "Microsoft", "muid": "Microsoft",
    "ajs_anonymous_id": "Segment", "ajs_user_id": "Segment",
    "mp_": "Mixpanel", "amplitude_id": "Amplitude", "amp_": "Amplitude",
    "_ttp": "TikTok", "li_fat_id": "LinkedIn", "lidc": "LinkedIn",
    "bcookie": "LinkedIn", "bscookie": "LinkedIn",
    "_pin_unauth": "Pinterest", "_pinterest_sess": "Pinterest",
    "_scid": "Snap", "_sc_at": "Snap", "_rdt_uuid": "Reddit",
    "__hstc": "HubSpot", "__hssc": "HubSpot", "hubspotutk": "HubSpot",
    "_mkto_trk": "Marketo", "pardot": "Salesforce Pardot",
    "fs_uid": "FullStory", "_fs_uid": "FullStory",
    "_ym_uid": "Yandex", "_ym_d": "Yandex",
    "_pk_id": "Matomo", "_pk_ses": "Matomo",
    "_sp_id": "Snowplow", "_sp_ses": "Snowplow",
    "personalization_id": "X/Twitter", "guest_id": "X/Twitter",
    "__qca": "Quantcast", "__kla_id": "Klaviyo",
    "intercom-id-": "Intercom", "driftt_aid": "Drift",
    "optimizelyenduserid": "Optimizely", "_vwo_uuid": "VWO",
    "cto_bundle": "Criteo", "uid": "Criteo",
    "_tt_enable_cookie": "TikTok", "ttcsid": "TikTok",
    "sbjs_current": "Sourcebuster", "_derived_epik": "Pinterest",
    "kndctr_": "Adobe", "mbox": "Adobe", "s_vi": "Adobe",
    "_sctr": "Snap", "ar_debug": "Google", "_gcl_aw": "Google",
    "aws-waf-token": "",  # functional, not tracking
}
_TRACKER_DOMAINS = {
    "google-analytics.com": "Google", "googletagmanager.com": "Google",
    "doubleclick.net": "Google", "googleadservices.com": "Google",
    "connect.facebook.net": "Meta", "facebook.net": "Meta",
    "static.hotjar.com": "Hotjar", "hotjar.com": "Hotjar",
    "cdn.segment.com": "Segment", "api.segment.io": "Segment",
    "cdn.mxpnl.com": "Mixpanel", "mixpanel.com": "Mixpanel",
    "cdn.amplitude.com": "Amplitude", "amplitude.com": "Amplitude",
    "fullstory.com": "FullStory", "clarity.ms": "Microsoft Clarity",
    "bat.bing.com": "Microsoft", "analytics.tiktok.com": "TikTok",
    "snap.licdn.com": "LinkedIn", "px.ads.linkedin.com": "LinkedIn",
    "ct.pinterest.com": "Pinterest", "tr.snapchat.com": "Snap",
    "alb.reddit.com": "Reddit", "js.hs-scripts.com": "HubSpot",
    "widget.intercom.io": "Intercom", "js.driftt.com": "Drift",
    "mouseflow.com": "Mouseflow", "luckyorange.com": "Lucky Orange",
    "smartlook.com": "Smartlook", "cdn.heapanalytics.com": "Heap",
    "cdn.lr-ingest.io": "LogRocket", "logrocket.com": "LogRocket",
    "mc.yandex.ru": "Yandex", "criteo.com": "Criteo",
    "quantserve.com": "Quantcast", "scorecardresearch.com": "Comscore",
    "newrelic.com": "New Relic", "datadoghq-browser-agent.com": "Datadog",
    "static.ads-twitter.com": "X/Twitter", "analytics.twitter.com": "X/Twitter",
    "adsrvr.org": "The Trade Desk",
    "adnxs.com": "Xandr", "demdex.net": "Adobe", "omtrdc.net": "Adobe",
}
_CMP_MARKERS = re.compile(
    r"(?i)onetrust|cookiebot|trustarc|quantcast\s*choice|osano|iubenda|"
    r"didomi|usercentrics|termly|complianz|cookieyes|borlabs|"
    r"__tcfapi|iab\s*tcf|consent\s*mode|cookie[_ ]?banner|"
    r"cookie[_ ]?settings|cookie[_ ]?preferences|manage[_ ]?cookies|"
    r"cookie[_ ]?consent|consent[_ ]?banner|accept\s+all|reject\s+all|"
    r"gtag\(['\"]consent['\"]")
_SESSION_COOKIE_RE = re.compile(
    r"(?i)session|auth|token|login|sid$|^sid|jwt|remember[_-]?me|"
    r"csrf|xsrf")
LONG_COOKIE_DAYS = 395       # ~13 months (CNIL/ICO guidance ceiling)
VERY_LONG_COOKIE_DAYS = 730


def _tracker_vendor(cookie_name: str) -> str:
    name = cookie_name.strip().lower()
    if name in _TRACKER_COOKIES:
        return _TRACKER_COOKIES[name]
    for prefix, vendor in _TRACKER_COOKIES.items():
        if vendor and prefix.endswith(("_", "-")) and \
                name.startswith(prefix):
            return vendor
    if name.startswith("_ga_"):
        return "Google"
    if name.startswith(("_hj", "mp_", "_pk_", "_sp_", "kndctr_")):
        return {"_hj": "Hotjar", "mp_": "Mixpanel", "_pk_": "Matomo",
                "_sp_": "Snowplow", "kndctr_": "Adobe"}[
                    next(p for p in ("_hj", "mp_", "_pk_", "_sp_", "kndctr_")
                         if name.startswith(p))]
    return ""


@dataclass
class _Cookie:
    name: str
    domain: str = ""
    secure: Optional[bool] = None
    httponly: Optional[bool] = None
    samesite: str = ""
    max_age_days: Optional[float] = None
    source: str = ""
    line_no: int = 0
    line: str = ""


def _parse_cookie_header(line: str) -> Optional[_Cookie]:
    m = re.search(r"(?i)set-cookie\s*:\s*([^=;\s]+)=([^;]*)?(.*)$", line) or \
        re.search(r"(?i)^\s*cookie\s*:\s*([^=;\s]+)=([^;]*)?(.*)$", line)
    if not m:
        return None
    cookie = _Cookie(name=m.group(1).strip())
    attrs = m.group(3) or ""
    # Inventory-style suffixes after the value (domain=, expires_days=).
    rest = (m.group(2) or "") + attrs
    cookie.secure = bool(re.search(r"(?i)(?:^|;)\s*secure\b", attrs)) \
        if attrs else None
    cookie.httponly = bool(re.search(r"(?i)httponly", attrs)) if attrs else None
    m2 = re.search(r"(?i)samesite\s*=\s*(\w+)", rest)
    cookie.samesite = m2.group(1).lower() if m2 else ""
    m2 = re.search(r"(?i)domain\s*=\s*\.?([\w.\-]+)", rest)
    cookie.domain = m2.group(1).lower() if m2 else ""
    m2 = re.search(r"(?i)max-age\s*=\s*(\d+)", rest)
    if m2:
        cookie.max_age_days = int(m2.group(1)) / 86400.0
    m2 = re.search(r"(?i)expires[_ ]?days\s*[:=]\s*(\d+(?:\.\d+)?)", rest)
    if m2:
        cookie.max_age_days = float(m2.group(1))
    m2 = re.search(r"(?i)expires\s*=\s*[^;]*?(\d{4})", rest)
    if m2 and cookie.max_age_days is None:
        cookie.max_age_days = max(
            0.0, (int(m2.group(1)) - date.today().year) * 365.0)
    return cookie


def _structured_cookies(lines: List[Line]) -> List[_Cookie]:
    """Cookies from flattened JSON: cookies[0].name = _ga, etc."""
    groups: Dict[str, _Cookie] = {}
    pattern = re.compile(
        r"^(.+?)\.(name|domain|secure|httponly|http_only|samesite|"
        r"same_site|max_age|max-age|expires_days|lifetime_days|path)"
        r"\s*=\s*(.*)$", re.I)
    for src, no, line in lines:
        m = pattern.match(line.strip())
        if not m:
            continue
        prefix, key, value = m.group(1), m.group(2).lower(), \
            m.group(3).strip().strip("\"'")
        if "cookie" not in prefix.lower():
            continue
        cookie = groups.setdefault(
            prefix, _Cookie(name="", source=src, line_no=no, line=line))
        if key == "name":
            cookie.name = value
            cookie.line, cookie.line_no, cookie.source = line, no, src
        elif key == "domain":
            cookie.domain = value.lstrip(".").lower()
        elif key == "secure":
            cookie.secure = value.lower() in ("true", "yes", "1")
        elif key in ("httponly", "http_only"):
            cookie.httponly = value.lower() in ("true", "yes", "1")
        elif key in ("samesite", "same_site"):
            cookie.samesite = value.lower()
        elif key in ("max_age", "max-age"):
            try:
                cookie.max_age_days = float(value) / 86400.0
            except ValueError:
                pass
        elif key in ("expires_days", "lifetime_days"):
            try:
                cookie.max_age_days = float(value)
            except ValueError:
                pass
    return [c for c in groups.values() if c.name]


def _site_domain(lines: List[Line]) -> str:
    for _, _, line in lines:
        m = re.search(r"(?i)\b(?:site[_ ]?domain|hostname|host|url|domain)"
                      r"\s*[:=]\s*(?:https?://)?([\w.\-]+\.[a-z]{2,})", line)
        if m and "cookie" not in line.lower().split("=")[0]:
            return m.group(1).lower().removeprefix("www.")
    return ""


def _cookie_lines(lines: List[Line]) -> List[Finding]:
    area = "cookies"
    findings: List[Finding] = []
    doc = _doc(lines)
    site = _site_domain(lines)

    cookies: List[_Cookie] = []
    for src, no, line in lines:
        cookie = _parse_cookie_header(line)
        if cookie:
            cookie.source, cookie.line_no, cookie.line = src, no, line
            cookies.append(cookie)
    cookies.extend(_structured_cookies(lines))
    cookie_names = {c.name for c in cookies}
    # Bare inventory rows: "_ga .example.com 730 days" style.
    for src, no, line in lines:
        m = re.match(r"\s*(_[A-Za-z0-9_\-]+|sessionid|auth_token)\b"
                     r"[^.\n]*?(?:domain\s*[:=]\s*\.?([\w.\-]+))?"
                     r"[^.\n]*?(?:(\d+(?:\.\d+)?)\s*days?)?\s*$", line)
        if m and _tracker_vendor(m.group(1)) and \
                m.group(1) not in cookie_names:
            cookie_names.add(m.group(1))
            cookies.append(_Cookie(
                name=m.group(1), domain=(m.group(2) or "").lower(),
                max_age_days=float(m.group(3)) if m.group(3) else None,
                source=src, line_no=no, line=line))

    tracker_vendors = set()
    for cookie in cookies:
        vendor = _tracker_vendor(cookie.name)
        is_session = bool(_SESSION_COOKIE_RE.search(cookie.name))
        src, no, line = cookie.source, cookie.line_no, cookie.line

        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if vendor:
            tracker_vendors.add(vendor)
            add(Severity.MEDIUM, "privacy-tracking-cookie",
                f"Tracking cookie {cookie.name} ({vendor})",
                f"The provided cookie data includes the {vendor} "
                f"tracking cookie {cookie.name} (value not stored); "
                "non-essential tracking cookies need prior consent "
                "in GDPR/ePrivacy regimes.",
                cookie=cookie.name, vendor=vendor)
        third_party = ""
        if cookie.domain:
            for domain, dvendor in _TRACKER_DOMAINS.items():
                if cookie.domain == domain or \
                        cookie.domain.endswith("." + domain):
                    third_party = dvendor
                    break
            if not third_party and site and cookie.domain != site and \
                    not cookie.domain.endswith("." + site):
                third_party = "third-party"
        if third_party:
            tracker_vendors.add(third_party)
            add(Severity.MEDIUM, "privacy-third-party-cookie",
                f"Third-party cookie {cookie.name}",
                f"Cookie {cookie.name} is set for domain "
                f"{cookie.domain}, which is not the site domain in "
                "the provided data (cross-site tracking surface).",
                cookie=cookie.name, domain=cookie.domain,
                vendor=third_party if third_party != "third-party" else "")
        if (vendor or is_session) and cookie.secure is False:
            add(Severity.HIGH if is_session else Severity.MEDIUM,
                "privacy-cookie-missing-secure",
                f"Cookie {cookie.name} without Secure flag",
                f"The {'session' if is_session else 'tracking'} cookie "
                f"{cookie.name} is set without Secure, so it can leak "
                "over plaintext HTTP.", cookie=cookie.name,
                vendor=vendor)
        if is_session and cookie.httponly is False:
            add(Severity.MEDIUM, "privacy-cookie-missing-httponly",
                f"Session cookie {cookie.name} without HttpOnly",
                "The session cookie is readable from JavaScript, so "
                "any XSS can exfiltrate it.", cookie=cookie.name)
        if cookie.samesite == "none" and cookie.secure is not True:
            add(Severity.MEDIUM,
                "privacy-cookie-samesite-none-without-secure",
                f"Cookie {cookie.name} SameSite=None without Secure",
                "SameSite=None cookies must also be Secure; without "
                "it the cookie is rejected by modern browsers and "
                "signals cross-site use over an insecure channel.",
                cookie=cookie.name, vendor=vendor)
        if cookie.max_age_days is not None and \
                cookie.max_age_days > LONG_COOKIE_DAYS:
            add(Severity.HIGH
                if cookie.max_age_days > VERY_LONG_COOKIE_DAYS
                else Severity.MEDIUM,
                "privacy-cookie-long-lifetime",
                f"Cookie {cookie.name} lifetime over 13 months",
                f"Cookie {cookie.name} lives "
                f"{cookie.max_age_days:.0f} days in the provided "
                "data, beyond the ~13-month ceiling in CNIL/ICO "
                "guidance for tracking/consent cookies.",
                cookie=cookie.name, vendor=vendor,
                lifetime_days=round(cookie.max_age_days))

    # Third-party tracker scripts/embeds in provided HTML.
    script_domains = set()
    for src, no, line in lines:
        for m in re.finditer(
                r"(?i)(?:src|href)\s*=\s*[\"']https?://([\w.\-]+)", line):
            host = m.group(1).lower()
            for domain, vendor in _TRACKER_DOMAINS.items():
                if host == domain or host.endswith("." + domain):
                    if domain in script_domains:
                        continue
                    script_domains.add(domain)
                    tracker_vendors.add(vendor)
                    findings.append(_finding(
                        Severity.MEDIUM, area,
                        "privacy-third-party-tracker",
                        f"Third-party tracker loaded from {domain} ({vendor})",
                        f"The provided page loads {vendor} tracking "
                        f"code from {domain}; loading it shares visitor "
                        "IP/UA/page data with that third party and "
                        "generally needs prior consent.",
                        evidence=line, source=src, line_no=no,
                        domain=domain, vendor=vendor))
    # Tracker config/name mentions without a cookie/script row.
    if re.search(r"(?i)google[_ ]?analytics|gtag\(|_gaq|"
                 r"facebook[_ ]?pixel|meta[_ ]?pixel|fbq\(|"
                 r"hotjar|mixpanel|amplitude|segment\.load|"
                 r"fullstory|clarity\(|tiktok[_ ]?pixel|ttq\.", doc):
        tracker_vendors.add("analytics/advertising")

    has_consent_signal = bool(_CMP_MARKERS.search(doc)) or bool(re.search(
        r"(?i)consent\s*(?:[:=]|is)\s*(?:required|enabled|obtained|granted)"
        r"|cookie_consent|gdpr[_ ]?consent", doc))
    if tracker_vendors and not has_consent_signal:
        src, no, line = lines[0] if lines else ("provided", 0, "")
        findings.append(_finding(
            Severity.HIGH, area,
            "privacy-trackers-without-consent-signal",
            "Trackers present with no consent signal in provided data",
            "The provided data shows tracking cookies/scripts ("
            + ", ".join(sorted(tracker_vendors)) + ") but no consent "
            "banner, CMP, consent-mode default or cookie-settings "
            "signal; a partial export may explain the absence.",
            evidence=line, confidence="POSSIBLE", source=src, line_no=no,
            vendors=sorted(tracker_vendors)))

    # Consent dark patterns / configuration.
    for src, no, line in lines:

        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if re.search(r"(?i)consent[^.\n]*default[^.\n]*granted|"
                     r"gtag\(['\"]consent['\"],\s*['\"]default['\"][^)]*"
                     r"['\"]granted['\"]|ad_storage['\"]?\s*:\s*['\"]granted"
                     r"|consent[_ ]?default\s*[:=]\s*granted", line):
            add(Severity.HIGH, "privacy-consent-default-granted",
                "Consent default is granted (opt-out, not opt-in)",
                "The provided consent configuration defaults storage/"
                "ad consent to granted, so tracking runs before any "
                "affirmative consent.")
        if re.search(r"(?i)(?:marketing|newsletter|tracking|consent|"
                     r"opt[_ -]?in)[^.\n]*(?:pre-?checked|pre-?ticked|"
                     r"checked\s*=\s*[\"']?checked|default\s*[:=]\s*"
                     r"(?:true|yes|on|checked))|"
                     r"pre-?checked\s*=\s*true", line):
            add(Severity.MEDIUM, "privacy-consent-prechecked",
                "Pre-checked consent / marketing opt-in",
                "A consent or marketing opt-in is pre-checked in the "
                "provided data; pre-ticked boxes are not valid "
                "consent under GDPR.")
        if re.search(r"(?i)cookie[_ ]?wall|must accept cookies to|"
                     r"accept cookies to (?:continue|access|use)|"
                     r"no access without (?:accepting )?cookies", line):
            add(Severity.MEDIUM, "privacy-cookie-wall",
                "Cookie wall (access conditioned on consent)",
                "Access is conditioned on accepting cookies in the "
                "provided data, which undermines freely-given consent.")
        if re.search(r"(?i)(?:honor|honour)[_ ]?(?:global[_ ]?privacy|gpc)"
                     r"[^.\n]*[:=]\s*(?:false|no|off|ignored)|"
                     r"global[_ ]?privacy[_ ]?control[^.\n]*"
                     r"(?:ignored|not honored|not honoured|disabled)|"
                     r"do[_ ]?not[_ ]?track\s*[:=]\s*(?:ignored|off|false)|"
                     r"\bgpc\b[^.\n]*(?:ignored|not honored)", line):
            add(Severity.MEDIUM, "privacy-gpc-not-honored",
                "Global Privacy Control / Do Not Track not honored",
                "The provided configuration ignores GPC/DNT signals; "
                "GPC is a legally recognised opt-out signal in "
                "several US state laws.")
        # Bare "fingerprint" is not browser fingerprinting (takeover
        # fingerprints, hash fingerprints, cert fingerprints...):
        # require a browser/device tracking context.
        if re.search(r"(?i)fingerprintjs|browser[_ ]?fingerprint|"
                     r"device[_ ]?fingerprint|canvas[_ ]?fingerprint|"
                     r"audio[_ ]?fingerprint|font[_ ]?enumeration|"
                     r"fingerprinting\s+(?:enabled|active|script|"
                     r"library|sdk|tracking)", line) and \
                not re.search(r"(?i)anti[- ]?fingerprint|"
                              r"fingerprint[_ ]?protection|"
                              r"fingerprinting\s*[:=]\s*(?:disabled|off)",
                              line):
            add(Severity.MEDIUM, "privacy-browser-fingerprinting",
                "Browser fingerprinting in provided data",
                "The provided data indicates device/browser "
                "fingerprinting, a tracking technique that consent "
                "and cookie controls do not reach.")
        # (?<![-\w]) keeps authz "two-session replay" /
        # "two_session_replay_requests" from matching the tracking
        # technique (dogfood rerun FP class).
        if re.search(r"(?i)(?<![-\w])session[_ ]?replay|"
                     r"record(?:ing)?\s+(?:all\s+)?"
                     r"(?:keystrokes|form\s+input|user\s+sessions)|"
                     r"keystroke[_ ]?(?:logging|capture)|"
                     r"capture[_ ]?form[_ ]?data\s+before\s+submit", line) \
                and not re.search(r"(?i)disabled|off\b|masked|"
                                  r"inputs?\s+masked", line):
            add(Severity.HIGH, "privacy-session-replay",
                "Session replay / keystroke capture",
                "The provided data indicates session replay or "
                "keystroke/form capture, which can record sensitive "
                "input (including data never submitted).")
    # Accept-without-reject: consent UI present, no reject/decline path.
    explicit_no_reject = bool(re.search(
        r"(?i)no\s+reject\s+option|without\s+a\s+reject|"
        r"reject\s+option\s*[:=]\s*(?:false|none|disabled)", doc))
    if explicit_no_reject or (
            re.search(r"(?i)accept\s+all|accept\s+cookies|i\s+accept",
                      doc) and
            not re.search(r"(?i)reject|decline|refuse|only\s+necessary|"
                          r"essential\s+only|manage[_ ]?(?:cookies|"
                          r"preferences)|cookie[_ ]?settings", doc)):
        src, no, line = next(
            ((s, n, t) for s, n, t in lines
             if re.search(r"(?i)accept\s+all|accept\s+cookies", t)),
            ("provided", 0, ""))
        findings.append(_finding(
            Severity.MEDIUM, area, "privacy-consent-no-reject-option",
            "Consent UI with accept but no reject option",
            "The provided consent UI offers accept with no reject/"
            "decline or settings path of equal prominence; a partial "
            "export may explain the absence.",
            evidence=line, confidence="POSSIBLE", source=src, line_no=no))
    return _dedupe(findings)


def analyze_cookies(data: Any, *, source: str = "provided") -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _cookie_lines(lines)


# --------------------------------------------------------------------------
# Data-retention signals
# --------------------------------------------------------------------------

_INDEFINITE_RE = re.compile(
    r"(?i)\b(?:indefinite(?:ly)?|forever|never\s+(?:expire|delete|purge|"
    r"removed?)|no\s+(?:retention\s+)?(?:limit|expiry|expiration)|"
    r"keep\s+(?:all\s+)?(?:data|logs?|backups?|records?)\s+forever|"
    r"retained\s+indefinitely|permanent(?:ly)?\s+retention)\b")
class _RetentionMatch:
    def __init__(self, key, value, unit):
        self._groups = (key, value, unit)

    def group(self, idx):
        return self._groups[idx - 1]


def _retention_lines(lines: List[Line]) -> List[Finding]:
    area = "retention"
    findings: List[Finding] = []

    for src, no, line in lines:
        if not re.search(r"(?i)retention|retain|keep|backup|log|archive|"
                         r"delete|purge|ttl|expire|storage", line):
            continue

        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        indefinite = bool(_INDEFINITE_RE.search(line))
        zero_ttl = bool(re.search(
            r"(?i)(?:retention|ttl|expire|expiry|purge)[\w.\-]*\s*[:=]\s*"
            r"(?:0|-1|none|null|never|disabled|off)\b", line)) and \
            not re.search(r"(?i)retention[_ ]?policy", line)
        if indefinite or zero_ttl:
            if re.search(r"(?i)backup", line):
                add(Severity.MEDIUM,
                    "privacy-backup-retention-indefinite",
                    "Backups retained indefinitely",
                    "Backups never expire in the provided data, so "
                    "erased personal data survives indefinitely in "
                    "backup copies.")
            elif re.search(r"(?i)\blog", line):
                add(Severity.MEDIUM, "privacy-log-retention-indefinite",
                    "Logs retained indefinitely",
                    "Logs are kept indefinitely / rotation is off in "
                    "the provided data; logs commonly contain IPs, "
                    "identifiers and other personal data.")
            else:
                add(Severity.MEDIUM, "privacy-retention-indefinite",
                    "Indefinite data retention",
                    "The provided data indicates personal data is "
                    "retained indefinitely or with no expiry, "
                    "contrary to storage-limitation principles.")
        if re.search(r"(?i)log[^.\n]*(?:rotation\s*(?:disabled|off)|"
                     r"rotate\s*[:=]\s*(?:never|disabled|off|0))", line) \
                and not indefinite:
            add(Severity.MEDIUM, "privacy-log-retention-indefinite",
                "Log rotation disabled",
                "Log rotation/expiry is disabled in the provided "
                "data, so logs accumulate without bound.")
        if re.search(r"(?i)soft[-_ ]?delete[^.\n]*(?:only|never|no\s+purge)|"
                     r"deleted[^.\n]*(?:flag|marker)\s+only|"
                     r"deletion\s*[:=]\s*(?:deactivate|disable)\s+only|"
                     r"account\s+deletion[^.\n]*deactivat\w*\s+only|"
                     r"never\s+purged|not\s+purged", line):
            add(Severity.MEDIUM, "privacy-soft-delete-never-purged",
                "Soft-delete only / deleted data never purged",
                "Deletion only flags/deactivates records in the "
                "provided data; the personal data itself is never "
                "erased, undermining erasure rights.")
        # Excessive concrete periods, by category.
        m = re.search(
            r"(?i)([\w.\-]*(?:retention|keep|archive|backup|log)"
            r"[\w.\-]*?)[_\-](years?|months?|days?)\s*[:=]\s*"
            r"(\d+(?:\.\d+)?)\b", line)
        if m:  # normalise to (key, value, unit)
            m = _RetentionMatch(m.group(1), m.group(3), m.group(2))
        else:
            m = re.search(
                r"(?i)([\w.\-]*(?:retention|keep|archive|backup|log)"
                r"[\w.\-]*)\s*[:=]?\s*(\d+(?:\.\d+)?)\s*"
                r"(years?|yrs?|months?|days?)\b", line) or re.search(
                r"(?i)(retention|archive|backup|log)[^.\n]*?"
                r"(\d+(?:\.\d+)?)\s*(years?|yrs?|months?|days?)\b", line)
        if m:
            key = m.group(1).lower()
            value = float(m.group(2))
            unit = m.group(3).lower()
            days = value * (365 if unit.startswith(("y",))
                            else 30 if unit.startswith("month") else 1)
            if re.search(r"log|backup", key):
                limit, label = 400, "logs/backups"
            else:
                limit, label = 3 * 365, "personal data"
            if days > limit:
                add(Severity.MEDIUM, "privacy-retention-excessive-period",
                    f"Excessive retention period for {label}",
                    f"The provided retention period is "
                    f"{days / 365:.1f} year(s) for {label}, beyond "
                    f"the {limit // 365 if limit >= 365 else limit}"
                    f"{'-year' if limit >= 365 else '-day'} review "
                    "threshold used by this lane; long retention "
                    "needs a documented justification.",
                    retention_days=round(days))
        if re.search(r"(?i)as\s+long\s+as\s+(?:necessary|needed|required)|"
                     r"for\s+as\s+long\s+as\s+we\s+deem|"
                     r"period\s+we\s+determine", line) and \
                not re.search(r"\d+\s*(?:days?|months?|years?)", line):
            add(Severity.LOW, "privacy-retention-vague-policy",
                "Vague retention wording with no period or criteria",
                "Retention is described only as 'as long as "
                "necessary' with no period or criteria on the "
                "provided line; data subjects cannot tell how long "
                "their data is kept.", conf="POSSIBLE")
        if re.search(r"(?i)anonymi[sz]ation\s*[:=]\s*(?:disabled|off|"
                     r"never|none)|never\s+anonymi[sz]e|"
                     r"no\s+anonymi[sz]ation", line):
            add(Severity.LOW, "privacy-no-anonymisation",
                "No anonymisation of retained data",
                "Retained/analytics data is never anonymised in the "
                "provided configuration.")
    return _dedupe(findings)


def analyze_retention(data: Any, *, source: str = "provided"
                      ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _retention_lines(lines)


# --------------------------------------------------------------------------
# GDPR / CCPA surface checks
# --------------------------------------------------------------------------

_SENSITIVE_CATEGORIES = (
    (r"precise\s+(?:geo)?location|precise\s+gps", "precise geolocation"),
    (r"health\s+(?:data|information|records?)|medical\s+(?:data|records?)",
     "health data"),
    (r"biometric", "biometric identifiers"),
    (r"genetic", "genetic data"),
    (r"racial\s+or\s+ethnic|ethnic\s+origin", "racial/ethnic origin"),
    (r"religious\s+beliefs?|religion", "religious beliefs"),
    (r"political\s+opinions?", "political opinions"),
    (r"sexual\s+orientation", "sexual orientation"),
    (r"union\s+membership|trade\s+union", "union membership"),
    (r"contents?\s+of\s+(?:mail|email|messages|communications)",
     "contents of communications"),
    (r"financial\s+account\s+(?:credentials|login)|account\s+log-?in\s+"
     r"credentials", "account credentials"),
)
_POLICY_ELEMENTS = (
    ("controller-contact",
     r"data\s+controller|controller\s*:|data\s+protection\s+officer|"
     r"\bdpo\b|privacy\s+contact|contact\s+us\s+at\s+[\w.]+@|"
     r"privacy@|dpo@",
     "controller identity / privacy or DPO contact"),
    ("categories",
     r"categories\s+of\s+personal\s+data|types\s+of\s+(?:personal\s+)?"
     r"data\s+we\s+collect|information\s+we\s+collect\s*:|"
     r"personal\s+data\s+we\s+collect\s*:",
     "categories of personal data collected"),
    ("lawful-basis",
     r"lawful\s+basis|legal\s+basis|legitimate\s+interests|"
     r"basis\s+for\s+processing",
     "lawful/legal basis for processing"),
    ("recipients",
     r"recipients\s*:|categories\s+of\s+recipients|"
     r"(?:processors?|service\s+providers?|sub-?processors?)\s+(?:listed|"
     r"include|:)|third\s+parties\s+we\s+share",
     "recipients / processors the data is shared with"),
    ("retention",
     r"retention\s*:|retention\s+period|how\s+long\s+we\s+(?:keep|retain)|"
     r"keep\s+(?:your\s+)?data\s+for\s+\d|retained\s+for\s+\d|"
     r"logs?\s+\d+\s+days|backups?\s+\d+\s+days",
     "retention periods"),
    ("rights",
     r"your\s+rights|right\s+to\s+(?:access|erasure|deletion|"
     r"portability|object)|data\s+subject\s+(?:request|rights)|"
     r"delete\s+your\s+account|export\s+your\s+data",
     "data-subject rights and how to exercise them"),
    ("complaint",
     r"supervisory\s+authority|complaint\s+with|"
     r"data\s+protection\s+authority|regulator",
     "right to complain to a supervisory authority"),
    ("cookies",
     r"cookie\s+policy|cookies?\s*:|non-essential\s+cookies|"
     r"we\s+use\s+cookies",
     "cookie use"),
)


def _is_web_surface(doc: str) -> bool:
    return bool(re.search(
        r"(?i)<html|<body|<footer|href\s*=|endpoints?\s*:|"
        r"/api/[\w\-]+|sitemap|routes?\s*:", doc))


def _is_policy_text(doc: str) -> bool:
    return bool(re.search(r"(?i)privacy\s+(?:policy|notice)", doc)) and \
        len(doc) > 500


def _rights_lines(lines: List[Line]) -> List[Finding]:
    area = "rights"
    findings: List[Finding] = []
    doc = _doc(lines)
    web_surface = _is_web_surface(doc)
    policy_text = _is_policy_text(doc)

    def doc_add(sev, kind, title, desc, conf="POSSIBLE", **meta):
        src, no, line = lines[0] if lines else ("provided", 0, "")
        findings.append(_finding(sev, area, kind, title, desc,
                                 evidence=line, confidence=conf,
                                 source=src, line_no=no, **meta))

    has_policy = bool(re.search(
        r"(?i)privacy\s+(?:policy|notice)|href\s*=\s*[\"'][^\"']*privacy|"
        r"privacy_policy_url\s*[:=]\s*\S+|/privacy(?:-policy)?\b", doc))
    if web_surface and not has_policy:
        doc_add(Severity.MEDIUM, "privacy-policy-absent",
                "No privacy policy in provided surface",
                "The provided page/endpoint inventory contains no "
                "privacy-policy link or text; a partial export may "
                "explain the absence.")

    # Sale / share signals (negated and opt-out phrasing excluded).
    sale_lines = []
    for src, no, line in lines:
        if re.search(r"(?i)do\s+not\s+sell|opt[\s-]?out\s+of\s+(?:sale|"
                     r"sharing)|we\s+do\s+not\s+(?:sell|share)|"
                     r"never\s+sell", line):
            continue
        if re.search(r"(?i)\bwe\s+(?:sell|share)\b[^.\n]*personal|"
                     r"sell\s+(?:your\s+)?personal\s+(?:information|data)|"
                     r"sharing\s+for\s+(?:cross-context\s+)?"
                     r"(?:behavioural|behavioral)\s+advertising|"
                     r"data\s+brokers?\b[^.\n]*(?:sell|share|receive)|"
                     r"(?:sell|share)[\w.\-]*\s*[:=]\s*true|"
                     r"sell_personal_(?:data|information)\s*[:=]\s*true|"
                     r"share_for_advertising\s*[:=]\s*true", line):
            sale_lines.append((src, no, line))
    has_opt_out = bool(re.search(
        r"(?i)do\s+not\s+sell\s+or\s+share|do\s+not\s+sell|"
        r"opt[\s-]?out\s+of\s+(?:sale|sharing|targeted\s+advertising)|"
        r"your\s+privacy\s+choices|privacy\s+choices\s+icon|"
        r"honor(?:ing)?\s+(?:global\s+privacy\s+control|gpc)\s*[:=]\s*true",
        doc))
    if sale_lines:
        src, no, line = sale_lines[0]
        findings.append(_finding(
            Severity.MEDIUM, area, "privacy-sale-share-signal",
            "Sale/share of personal information signalled",
            "The provided data indicates personal information is "
            "sold or shared (e.g. for advertising / with data "
            "brokers); CCPA/CPRA and similar laws require notice "
            "and an opt-out.",
            evidence=line, source=src, line_no=no))
        if not has_opt_out:
            findings.append(_finding(
                Severity.HIGH, area, "privacy-no-opt-out-mechanism",
                "Sale/share with no opt-out mechanism in provided data",
                "Sale/share is signalled but no 'Do Not Sell or "
                "Share' / opt-out mechanism or honoured GPC signal "
                "is present in the provided data; a partial export "
                "may explain the absence.",
                evidence=line, confidence="POSSIBLE",
                source=src, line_no=no))

    # Sensitive categories without a limit-use / opt-in signal.
    sensitive_found = sorted({label for pattern, label
                              in _SENSITIVE_CATEGORIES
                              if re.search(rf"(?i){pattern}", doc)
                              and not re.search(
                                  rf"(?i)(?:do not|never|not)\s+collect"
                                  rf"[^.\n]*(?:{pattern})", doc)})
    has_limit_use = bool(re.search(
        r"(?i)limit\s+the\s+use\s+of\s+my\s+sensitive|"
        r"sensitive[_ ]?data[_ ]?(?:opt[\s-]?in|consent)\s*[:=]\s*true|"
        r"explicit\s+consent\s+for\s+(?:sensitive|health|biometric)",
        doc))
    if sensitive_found and not has_limit_use and \
            (web_surface or policy_text or sale_lines):
        doc_add(Severity.MEDIUM, "privacy-sensitive-data-no-limit-use",
                "Sensitive data categories with no limit-use signal",
                "The provided data references sensitive categories ("
                + ", ".join(sensitive_found) + ") but no 'limit the "
                "use of my sensitive personal information' or "
                "explicit-consent signal; a partial export may "
                "explain the absence.",
                categories=sensitive_found)

    # Children's data without a parental-consent / age-gate signal.
    if re.search(r"(?i)directed\s+to\s+children|children\s+under\s+"
                 r"(?:13|16)|users?\s+under\s+(?:13|16)|"
                 r"collect[^.\n]*from\s+children", doc) and \
            not re.search(r"(?i)parental\s+consent|age\s+gate|"
                          r"age\s+verification|verifiable\s+parental",
                          doc):
        doc_add(Severity.HIGH,
                "privacy-childrens-data-no-consent-signal",
                "Children's data with no parental-consent signal",
                "The provided data indicates the service is directed "
                "to / collects from children, with no parental-"
                "consent or age-gate signal present; a partial "
                "export may explain the absence.")

    # Explicit config switches and DSR barriers (line-level, LIKELY).
    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if re.search(r"(?i)(?:data[_ ]?deletion|account[_ ]?deletion|"
                     r"erasure)[\w.\-]*\s*[:=]\s*"
                     r"(?:false|disabled|off|no)\b", line):
            add(Severity.MEDIUM, "privacy-deletion-disabled",
                "Data/account deletion disabled in configuration",
                "Deletion/erasure is switched off in the provided "
                "configuration.")
        if re.search(r"(?i)(?:dsr|data[_ ]?subject[_ ]?request|"
                     r"privacy[_ ]?request|gdpr|ccpa)[\w.\-]*\s*[:=]\s*"
                     r"(?:false|disabled|off|no)\b", line) and \
                not re.search(r"(?i)banner|cookie", line):
            add(Severity.MEDIUM, "privacy-dsr-disabled",
                "Data-subject-request handling disabled",
                "DSR/GDPR/CCPA request handling is switched off in "
                "the provided configuration.")
        if re.search(r"(?i)opt[_ ]?out[\w.\-]*\s*[:=]\s*"
                     r"(?:false|disabled|off|no)\b", line):
            add(Severity.MEDIUM, "privacy-no-opt-out-mechanism",
                "Opt-out disabled in configuration",
                "Opt-out of sale/share is switched off in the "
                "provided configuration.")
        if re.search(r"(?i)(?:consent[_ ]?required|require[_ ]?consent)"
                     r"\s*[:=]\s*(?:false|no|off)\b", line):
            add(Severity.MEDIUM, "privacy-consent-not-required",
                "Consent not required in configuration",
                "The provided configuration does not require consent "
                "before processing/tracking.")
        if re.search(r"(?i)(?:delete|deletion|dsr|data\s+request)"
                     r"[^.\n]*(?:passport\s+copy|notarised|notarized|"
                     r"phone\s+call\s+only|call\s+us\s+to\s+delete|"
                     r"must\s+(?:create\s+an?\s+)?account|"
                     r"in\s+person\s+only)", line):
            add(Severity.MEDIUM, "privacy-dsr-barrier",
                "Excessive barrier to exercising privacy rights",
                "Exercising deletion/DSR rights requires an "
                "excessive step (ID copy, phone-only, forced "
                "account) in the provided data.")
        if re.search(r"(?i)bundled\s+consent|consent\s+to\s+marketing\s+"
                     r"(?:is\s+)?required\s+to\s+(?:sign\s+up|register|"
                     r"use)|must\s+accept\s+marketing", line):
            add(Severity.MEDIUM, "privacy-bundled-consent",
                "Bundled / forced marketing consent",
                "Marketing consent is bundled with sign-up in the "
                "provided data, so it is not freely given.")
        if re.search(r"(?i)collect\s+(?:all|every)\s+(?:contacts|"
                     r"location|data)|upload\s+(?:entire|full)\s+"
                     r"address\s+book|precise\s+location\s+always|"
                     r"background\s+location\s+always|"
                     r"microphone\s+always\s+on", line):
            add(Severity.MEDIUM, "privacy-excessive-collection",
                "Excessive data collection signalled",
                "The provided data indicates collection beyond what "
                "the service needs (entire address book, always-on "
                "precise location/microphone).")
        if re.search(r"(?i)automated\s+decision|profiling\s*[:=]\s*"
                     r"(?:true|enabled|yes)", line) and \
                not re.search(r"(?i)opt[\s-]?out|object|human\s+review",
                              doc):
            add(Severity.LOW, "privacy-profiling-no-objection",
                "Profiling/automated decisions with no objection path",
                "Profiling or automated decision-making is signalled "
                "with no objection/opt-out or human-review path in "
                "the provided data.", conf="POSSIBLE")
        if re.search(r"(?i)transfer(?:red|s)?\s+(?:to|data\s+to)\s+"
                     r"(?:the\s+)?(?:united\s+states|usa|third\s+"
                     r"countr\w+|outside\s+the\s+(?:eu|eea))", line) and \
                not re.search(r"(?i)standard\s+contractual\s+clauses|"
                              r"\bsccs?\b|adequacy", doc):
            add(Severity.LOW, "privacy-transfer-no-safeguard-signal",
                "International transfer with no safeguard signal",
                "Data is transferred internationally in the provided "
                "data with no SCC/adequacy signal present.",
                conf="POSSIBLE")

    # Absence of deletion/export mechanisms on a recognisable surface.
    if web_surface:
        if not re.search(r"(?i)delete\s+(?:my\s+)?(?:account|data)|"
                         r"account[_ ]?deletion|/delete\b|erasure|"
                         r"data\s+deletion", doc):
            doc_add(Severity.MEDIUM, "privacy-no-deletion-mechanism",
                    "No account/data deletion mechanism in provided surface",
                    "No deletion endpoint, link or instructions are "
                    "present in the provided surface; a partial "
                    "export may explain the absence.")
        if not re.search(r"(?i)export\s+(?:my\s+)?data|download\s+my\s+"
                         r"data|data\s+portability|/export\b|"
                         r"access\s+request|data\s+subject\s+request|"
                         r"privacy\s+request", doc):
            doc_add(Severity.LOW, "privacy-no-dsr-mechanism",
                    "No data access/export (DSR) mechanism in provided surface",
                    "No access/export/portability endpoint, link or "
                    "instructions are present in the provided "
                    "surface; a partial export may explain the "
                    "absence.")

    # Privacy-policy completeness and staleness.
    if policy_text:
        for element, pattern, label in _POLICY_ELEMENTS:
            if not re.search(rf"(?i){pattern}", doc):
                doc_add(Severity.LOW,
                        "privacy-policy-missing-element",
                        f"Privacy policy missing element: {label}",
                        f"The provided privacy policy contains no "
                        f"{label}; a partial policy export may "
                        "explain the absence.", element=element)
        m = re.search(r"(?i)(?:last\s+updated|effective\s+date|"
                      r"updated\s+on)\s*:?\s*(\d{4})-\d{2}-\d{2}", doc)
        if m and date.today().year - int(m.group(1)) >= 3:
            doc_add(Severity.LOW, "privacy-policy-stale",
                    "Privacy policy not updated in 3+ years",
                    f"The provided privacy policy was last updated "
                    f"in {m.group(1)}; processing, recipients and "
                    "law have likely moved on since.")
    return _dedupe(findings)


def analyze_privacy_surface(data: Any, *, source: str = "provided"
                            ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _rights_lines(lines)


# --------------------------------------------------------------------------
# Data-flow / egress: PII fields leaving to third-party destinations
# --------------------------------------------------------------------------

# Field-name aliases -> canonical field.  Exact-token matching only, so
# lookalikes such as email_template_id / email_domain never match.
_EGRESS_FIELDS = {
    "email": "email", "user_email": "email", "email_address": "email",
    "contact_email": "email", "customer_email": "email",
    "phone": "phone", "phone_number": "phone", "mobile": "phone",
    "mobile_number": "phone", "msisdn": "phone", "telephone": "phone",
    "ssn": "ssn", "social_security_number": "ssn",
    "date_of_birth": "date_of_birth", "dob": "date_of_birth",
    "birth_date": "date_of_birth",
    "full_name": "full_name", "first_name": "first_name",
    "last_name": "last_name", "customer_name": "full_name",
    "home_address": "address", "street_address": "address",
    "postal_address": "address", "mailing_address": "address",
    "latitude": "precise_location", "longitude": "precise_location",
    "precise_latitude": "precise_location",
    "precise_longitude": "precise_location", "lat": "precise_location",
    "lng": "precise_location", "lon": "precise_location",
    "gps_coordinates": "precise_location",
    "diagnosis": "health", "health_condition": "health",
    "medical_condition": "health", "health_data": "health",
    "passport_number": "passport", "aadhaar": "aadhaar",
    "national_insurance": "national_insurance", "iban": "iban",
    "card_number": "payment_card", "payment_card": "payment_card",
    "credit_card": "payment_card",
    "ip_address": "ip_address", "user_ip": "ip_address",
    "client_ip": "ip_address",
    "device_id": "device_identifier", "advertising_id": "device_identifier",
    "idfa": "device_identifier", "gaid": "device_identifier",
    "aaid": "device_identifier",
    "username": "username", "user_name": "username",
}
_EGRESS_SENSITIVE = {"ssn", "date_of_birth", "precise_location", "health",
                     "passport", "aadhaar", "national_insurance", "iban",
                     "payment_card", "address"}
_URL_RE = re.compile(r"(https?)://([\w.\-]+)(?::\d+)?([^\s\"'<>]*)", re.I)
_TRANSFER_RE = re.compile(
    r"(?i)\b(?:send|sends|sent|share|shares|shared|post|upload|export|"
    r"transmit|forward|sync|push)\b")


def _egress_fields_in_line(line: str) -> set:
    fields = set()
    # URL query parameter names.
    for m in _URL_RE.finditer(line):
        query = m.group(3).split("?", 1)[-1] if "?" in m.group(3) else ""
        for pair in query.split("&"):
            name = pair.split("=", 1)[0].strip().lower()
            if name in _EGRESS_FIELDS:
                fields.add(_EGRESS_FIELDS[name])
    # Explicit field/payload lists: fields=email,ssn / payload = [...]
    for m in re.finditer(
            r"(?i)[\w.\-]*(?:fields|payload|params|parameters)\s*[:=]\s*"
            r"\[?([A-Za-z0-9_,\s\-]+)", line):
        for token in re.split(r"[,\s]+", m.group(1).strip().lower()):
            if token in _EGRESS_FIELDS:
                fields.add(_EGRESS_FIELDS[token])
    # JSON-ish body keys on a request line.
    if _URL_RE.search(line):
        for m in re.finditer(r"[\"']([a-z_]+)[\"']\s*:", line.lower()):
            if m.group(1) in _EGRESS_FIELDS:
                fields.add(_EGRESS_FIELDS[m.group(1)])
        # Prose transfer: "send email and phone to https://..." --
        # the field must sit near the transfer verb, so "share via
        # email" next to a social link does not count.
        for m in _TRANSFER_RE.finditer(line):
            # Direct-object shape only: "send email and phone to ..."
            window = line[m.end():m.end() + 80].lower()
            obj = re.match(
                r"\s+(?:the\s+|your\s+)?"
                r"((?:user\s+|customer\s+)?[a-z_]+s?"
                r"(?:\s*(?:,|and|&)\s*(?:user\s+|customer\s+)?"
                r"[a-z_]+s?)*)\s+(?:to|with|via)\b", window)
            if obj:
                for token in re.findall(r"[a-z_]+", obj.group(1)):
                    token = token.rstrip("s") if token not in \
                        _EGRESS_FIELDS else token
                    if token in _EGRESS_FIELDS:
                        fields.add(_EGRESS_FIELDS[token])
    return fields


def _destination_class(host: str, line: str, site: str) -> Tuple[str, str]:
    """Return (class, vendor): third-party / first-party / unknown."""
    host = host.lower()
    for domain, vendor in _TRACKER_DOMAINS.items():
        if host == domain or host.endswith("." + domain):
            return "third-party", vendor
    if site and (host == site or host.endswith("." + site)):
        return "first-party", ""
    if site:
        return "third-party", ""
    if re.search(r"(?i)webhook|analytics|partner|third[- ]party|"
                 r"tracking|pixel|\bads\b|advertis", line):
        return "third-party", ""
    return "unknown", ""


def _egress_lines(lines: List[Line]) -> List[Finding]:
    area = "pii"
    findings: List[Finding] = []
    site = _site_domain(lines)
    # destination -> [fields, vendor, first (src, no, line)]
    third_party: Dict[str, list] = {}
    cleartext: Dict[str, list] = {}

    def record(table, host, fields, vendor, src, no, line):
        entry = table.setdefault(host, [set(), vendor, (src, no, line)])
        entry[0].update(fields)
        entry[1] = entry[1] or vendor

    endpoint_dests = []   # labelled endpoint/webhook destinations
    orphan_fields = []    # payload-field lines with no URL of their own
    for src, no, line in lines:
        urls = list(_URL_RE.finditer(line))
        fields = _egress_fields_in_line(line)
        if not urls:
            if fields and re.search(
                    r"(?i)[\w.\-]*(?:fields|payload|params)\s*[:=]", line):
                orphan_fields.append((fields, src, no, line))
            continue
        for m in urls:
            scheme, host = m.group(1).lower(), m.group(2).lower()
            if not fields and re.search(
                    r"(?i)[\w.\-]*(?:endpoint|webhook|destination|"
                    r"ingest)[\w.\-]*\s*[:=]", line):
                endpoint_dests.append((host, line, src, no))
            if not fields:
                continue
            cls, vendor = _destination_class(host, line, site)
            if cls == "third-party":
                record(third_party, host, fields, vendor, src, no, line)
            if scheme == "http" and cls != "unknown":
                record(cleartext, host, fields, vendor, src, no, line)
    # Pair a labelled endpoint with a separate payload-fields line,
    # only when exactly one field-less endpoint candidate exists --
    # with several, which one receives the payload is unknowable.
    candidates = [(h, l, s_, n) for h, l, s_, n in endpoint_dests
                  if _destination_class(h, l, site)[0] == "third-party"]
    for host, line, src, no in (candidates if len(candidates) == 1
                                else []):
        cls, vendor = _destination_class(host, line, site)
        if cls != "third-party":
            continue
        for fields, fsrc, fno, fline in orphan_fields:
            record(third_party, host, fields, vendor, fsrc, fno, fline)

    for host, (fields, vendor, (src, no, line)) in sorted(
            third_party.items()):
        sensitive = bool(fields & _EGRESS_SENSITIVE)
        findings.append(_finding(
            Severity.HIGH if sensitive else Severity.MEDIUM, area,
            "privacy-pii-egress-third-party",
            f"Personal data sent to third party {host}",
            f"The provided data shows personal-data fields ("
            f"{', '.join(sorted(fields))}) flowing to {host}"
            f"{' (' + vendor + ')' if vendor else ''}, outside the "
            "first party; each such flow needs a lawful basis, a "
            "processor/sharing agreement and disclosure. Field names "
            "and destination only -- values are masked.",
            evidence=line, source=src, line_no=no,
            destination_domain=host, vendor=vendor,
            fields=sorted(fields)))
    for host, (fields, vendor, (src, no, line)) in sorted(
            cleartext.items()):
        findings.append(_finding(
            Severity.HIGH, area, "privacy-pii-egress-cleartext",
            f"Personal data sent over cleartext HTTP to {host}",
            f"Personal-data fields ({', '.join(sorted(fields))}) are "
            f"sent to {host} over plaintext HTTP in the provided "
            "data, exposed to any network observer.",
            evidence=line, source=src, line_no=no,
            destination_domain=host, vendor=vendor,
            fields=sorted(fields)))
    # Hashed identifiers shared for matching are still personal data.
    for src, no, line in lines:
        if re.search(r"(?i)(?:hashed[_ ]?(?:email|phone|identifier)|"
                     r"(?:email|phone)[_ ]?hash)", line) and re.search(
                r"(?i)shar|sent|send|upload|match|meta|google|"
                r"third[- ]party|partner|advertis", line):
            findings.append(_finding(
                Severity.MEDIUM, area, "privacy-hashed-identifier-shared",
                "Hashed identifier shared with a third party",
                "A hashed email/phone identifier is shared for "
                "matching in the provided data; hashing is "
                "pseudonymisation, not anonymisation -- the value "
                "remains personal data and needs a lawful basis "
                "and disclosure.",
                evidence=line, source=src, line_no=no))
            break
    return _dedupe(findings)


def analyze_egress(data: Any, *, source: str = "provided") -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _egress_lines(lines)


# --------------------------------------------------------------------------
# Consent signals: TCF v2 / GPP string parsing, consent-mode checks
# --------------------------------------------------------------------------

class _BitReader:
    def __init__(self, data: bytes):
        self._data = data
        self._pos = 0

    def read(self, width: int) -> int:
        value = 0
        for _ in range(width):
            byte_idx, bit_idx = divmod(self._pos, 8)
            if byte_idx >= len(self._data):
                raise ValueError("truncated")
            value = (value << 1) | ((self._data[byte_idx] >> (7 - bit_idx))
                                     & 1)
            self._pos += 1
        return value

    def read_letters(self) -> str:
        return "".join(chr(65 + self.read(6)) for _ in range(2))


def _b64url_decode(text: str) -> Optional[bytes]:
    if not re.fullmatch(r"[A-Za-z0-9_\-]+", text or ""):
        return None
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, Exception):  # binascii.Error is a ValueError
        return None


def _tcf_vendor_count(reader: _BitReader) -> int:
    max_vendor = reader.read(16)
    if max_vendor > 10000:
        raise ValueError("vendor id out of range")
    if reader.read(1) == 0:                    # bitfield encoding
        return sum(reader.read(1) for _ in range(max_vendor))
    count = 0                                  # range encoding
    for _ in range(reader.read(12)):
        is_range = reader.read(1)
        start = reader.read(16)
        end = reader.read(16) if is_range else start
        if end < start or end > 10000:
            raise ValueError("vendor range out of bounds")
        count += end - start + 1
    return count


def parse_tcf_string(value: str) -> Optional[Dict[str, Any]]:
    """Decode an IAB TCF v2 core segment.  None if malformed.

    Only structural fields are returned; the raw string is never
    stored in a finding.
    """
    text = str(value or "").strip().split(".")[0]
    raw = _b64url_decode(text)
    if raw is None or len(raw) < 20:
        return None
    reader = _BitReader(raw)
    try:
        version = reader.read(6)
        if version != 2:
            return None
        created_ds = reader.read(36)
        reader.read(36)                        # last updated
        cmp_id = reader.read(12)
        reader.read(12)                        # cmp version
        reader.read(6)                         # consent screen
        language = reader.read_letters()
        vendor_list_version = reader.read(12)
        reader.read(6)                         # tcf policy version
        is_service_specific = reader.read(1)
        reader.read(1)                         # non-standard stacks
        reader.read(12)                        # special feature opt-ins
        purposes = [i + 1 for i in range(24) if reader.read(1)]
        reader.read(24)                        # purposes LI transparency
        reader.read(1)                         # purpose one treatment
        publisher_cc = reader.read_letters()
        vendors = _tcf_vendor_count(reader)    # vendor consent
        _tcf_vendor_count(reader)              # vendor legitimate interest
    except ValueError:
        return None
    created_epoch = created_ds / 10.0
    if not 1_514_764_800 <= created_epoch <= 4_102_444_800:  # 2018..2100
        return None
    return {
        "version": version, "cmp_id": cmp_id,
        "consent_language": language, "publisher_cc": publisher_cc,
        "vendor_list_version": vendor_list_version,
        "is_service_specific": bool(is_service_specific),
        "purposes_consented": purposes, "vendors_consented": vendors,
        "created_days_ago": int((time.time() - created_epoch) // 86400),
    }


def parse_gpp_string(value: str) -> Optional[Dict[str, Any]]:
    """Structurally parse an IAB GPP string (header + sections)."""
    text = str(value or "").strip()
    sections = text.split("~")
    if len(sections) < 2 or len(sections) > 64:
        return None
    if any(not re.fullmatch(r"[A-Za-z0-9_\-]+", s) for s in sections):
        return None
    raw = _b64url_decode(sections[0])
    if raw is None or len(raw) < 2:
        return None
    reader = _BitReader(raw)
    try:
        if reader.read(6) != 3:                # GPP header type
            return None
        version = reader.read(6)
    except ValueError:
        return None
    if version < 1:
        return None
    return {"version": version, "sections": len(sections)}


_TC_LABEL_RE = re.compile(
    r"(?i)\b(euconsent-v2|tc[_ ]?string|tcf[_ ]?string)\b\s*[:=]\s*"
    r"([A-Za-z0-9_\-\.]+)")
_GPP_LABEL_RE = re.compile(
    r"(?i)\bgpp[_ ]?string\b\s*[:=]\s*([A-Za-z0-9_\-~\.]+)")
_TRACKER_PRESENT_RE = re.compile(
    r"(?i)google-analytics\.com|googletagmanager\.com|doubleclick\.net|"
    r"connect\.facebook\.net|static\.hotjar\.com|clarity\.ms|"
    r"analytics\.tiktok\.com|set-cookie\s*:\s*_(?:ga|fbp|hjid|ttp)\b")


def _consent_signal_lines(lines: List[Line]) -> List[Finding]:
    area = "cookies"
    findings: List[Finding] = []
    doc = _doc(lines)
    trackers_present = bool(_TRACKER_PRESENT_RE.search(doc))

    seen = set()
    for src, no, line in lines:
        for m in _TC_LABEL_RE.finditer(line):
            value = m.group(2).rstrip(".;,")
            if value in seen:
                continue
            seen.add(value)
            parsed = parse_tcf_string(value)
            if parsed is None:
                findings.append(_finding(
                    Severity.MEDIUM, area, "privacy-tcf-string-invalid",
                    "Malformed TCF consent string",
                    "A labelled TCF/euconsent-v2 string in the "
                    "provided data does not decode as a TCF v2 core "
                    "segment, so downstream vendors cannot honour "
                    "the consent signal it claims to carry (raw "
                    "string not stored).",
                    evidence=line, source=src, line_no=no))
                continue
            if parsed["created_days_ago"] > LONG_COOKIE_DAYS:
                findings.append(_finding(
                    Severity.MEDIUM, area, "privacy-tcf-consent-stale",
                    "TCF consent string older than 13 months",
                    f"The provided TCF consent string was created "
                    f"{parsed['created_days_ago']} days ago, beyond "
                    "the ~13-month consent-refresh ceiling in "
                    "CNIL/ICO guidance (raw string not stored).",
                    evidence=line, source=src, line_no=no,
                    created_days_ago=parsed["created_days_ago"],
                    cmp_id=parsed["cmp_id"]))
            if trackers_present and 1 not in parsed["purposes_consented"]:
                findings.append(_finding(
                    Severity.HIGH, area,
                    "privacy-consent-signal-contradiction",
                    "Trackers present but TCF purpose 1 not consented",
                    "The provided data loads tracking code while "
                    "the TCF consent string records no consent for "
                    "purpose 1 (store/access information on a "
                    "device); the signal and the behaviour "
                    "contradict each other (raw string not stored).",
                    evidence=line, source=src, line_no=no,
                    purposes_consented=parsed["purposes_consented"],
                    vendors_consented=parsed["vendors_consented"]))
        for m in _GPP_LABEL_RE.finditer(line):
            value = m.group(1).rstrip(".;,")
            if value in seen:
                continue
            seen.add(value)
            if parse_gpp_string(value) is None:
                findings.append(_finding(
                    Severity.MEDIUM, area, "privacy-gpp-string-invalid",
                    "Malformed GPP consent string",
                    "A labelled GPP string in the provided data "
                    "does not parse as a GPP header plus sections, "
                    "so opt-out signals it claims to carry cannot "
                    "be honoured downstream (raw string not stored).",
                    evidence=line, source=src, line_no=no))
        if re.search(r"(?i)consent['\"]?\s*,\s*['\"]update['\"][^)]*"
                     r"['\"]granted['\"]|consent[_ ]?update\s*[:=]\s*"
                     r"granted", line) and re.search(
                r"(?i)on page load|automatically|auto[- ]?grant|"
                r"without (?:user )?interaction|no user interaction",
                line):
            findings.append(_finding(
                Severity.HIGH, area, "privacy-consent-auto-granted",
                "Consent auto-granted without user interaction",
                "Consent is updated to granted automatically on "
                "page load in the provided data, with no user "
                "interaction -- that is not consent.",
                evidence=line, source=src, line_no=no))

    # Consent Mode v2 completeness, only where EEA/UK targeting is
    # signalled (the v2 parameters are mandatory there).
    if re.search(r"(?i)consent['\"]?\s*,\s*['\"]default['\"]|"
                 r"consent[_ ]?mode|consent[_ ]?default", doc) and \
            re.search(r"(?i)target[_ ]?regions?[^.\n]*(?:eea|\buk\b|\beu\b)"
                      r"|eea\s*(?:and|,|/)\s*uk|gdpr[_ ]?region", doc):
        missing = [p for p in ("ad_user_data", "ad_personalization")
                   if p not in doc]
        if missing:
            src, no, line = next(
                ((s, n, t) for s, n, t in lines
                 if "consent" in t.lower()), ("provided", 0, ""))
            findings.append(_finding(
                Severity.MEDIUM, area,
                "privacy-consent-mode-v2-incomplete",
                "Consent Mode v2 parameters missing for EEA/UK",
                "EEA/UK targeting is signalled and a consent-mode "
                "default is set, but the v2 parameters "
                + ", ".join(missing) + " are absent from the "
                "provided data; a partial export may explain the "
                "absence.",
                evidence=line, confidence="POSSIBLE",
                source=src, line_no=no, missing_fields=missing))
    return _dedupe(findings)


def analyze_consent_signals(data: Any, *, source: str = "provided"
                            ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _consent_signal_lines(lines)


# --------------------------------------------------------------------------
# Tracker SDK inventory in mobile / web artifacts
# --------------------------------------------------------------------------

# (pattern, vendor, category) -- dependency coordinates / package names,
# not mere mentions, so script tags are not double-counted here.
_TRACKER_SDKS = (
    (r"com\.facebook\.android|facebook-android-sdk|FBSDKCoreKit", "Meta", "ads"),
    (r"com\.appsflyer|AppsFlyerLib", "AppsFlyer", "attribution"),
    (r"com\.adjust\.sdk|pod\s+['\"]Adjust['\"]", "Adjust", "attribution"),
    (r"io\.branch|BranchSDK", "Branch", "attribution"),
    (r"com\.amplitude|@amplitude/|pod\s+['\"]Amplitude['\"]", "Amplitude", "analytics"),
    (r"com\.mixpanel|mixpanel-browser|pod\s+['\"]Mixpanel['\"]", "Mixpanel", "analytics"),
    (r"com\.segment\.analytics|@segment/analytics", "Segment", "analytics"),
    (r"firebase-analytics|@react-native-firebase/analytics|FirebaseAnalytics", "Google", "analytics"),
    (r"play-services-ads|GoogleMobileAds|Google-Mobile-Ads-SDK", "Google Ads", "ads"),
    (r"com\.onesignal|OneSignalSDK|@onesignal/", "OneSignal", "engagement"),
    (r"com\.klaviyo", "Klaviyo", "engagement"),
    (r"com\.hotjar|@hotjar/browser", "Hotjar", "analytics"),
    (r"com\.fullstory|@fullstory/browser", "FullStory", "analytics"),
    (r"com\.microsoft\.clarity|@microsoft/clarity", "Microsoft Clarity", "analytics"),
    (r"com\.tiktok|TikTokBusinessSDK", "TikTok", "ads"),
    (r"com\.snapchat|SnapKit", "Snap", "ads"),
    (r"com\.pinterest|PinterestSDK", "Pinterest", "ads"),
    (r"com\.criteo", "Criteo", "ads"),
    (r"com\.applovin", "AppLovin", "ads"),
    (r"com\.ironsource", "ironSource", "ads"),
    (r"com\.unity3d\.ads", "Unity Ads", "ads"),
    (r"com\.vungle", "Vungle", "ads"),
    (r"com\.chartboost", "Chartboost", "ads"),
    (r"com\.inmobi", "InMobi", "ads"),
    (r"com\.braze|Appboy", "Braze", "engagement"),
    (r"com\.iterable", "Iterable", "engagement"),
    (r"com\.intercom", "Intercom", "engagement"),
    (r"com\.heap|@heap/", "Heap", "analytics"),
    (r"com\.logrocket|[\"']logrocket[\"']\s*:", "LogRocket", "analytics"),
    (r"com\.snowplowanalytics|@snowplow/", "Snowplow", "analytics"),
    (r"org\.matomo|@matomo/", "Matomo", "analytics"),
    (r"com\.yandex\.metrica", "Yandex", "analytics"),
)
_SDK_DEV_ONLY_RE = re.compile(
    r"(?i)testImplementation|androidTest|debugImplementation|"
    r"devDependencies|dev_dependencies|testCompile|jest|mock")
_SDK_GATE_RE = re.compile(
    r"(?i)consent_required_before_sdk|sdk[^.\n]*consent|"
    r"consent[^.\n]*(?:before|gate)[^.\n]*sdk|"
    r"app_tracking_transparency|NSUserTrackingUsageDescription|"
    r"att_prompt|tracking_transparency|consent[_ ]?gate")
_SENSITIVE_PERMISSION_RE = re.compile(
    r"ACCESS_FINE_LOCATION|ACCESS_BACKGROUND_LOCATION|READ_CONTACTS|"
    r"RECORD_AUDIO|BODY_SENSORS|READ_SMS|READ_CALL_LOG")


def _tracker_sdk_lines(lines: List[Line]) -> List[Finding]:
    area = "cookies"
    findings: List[Finding] = []
    doc = _doc(lines)
    inventory: Dict[str, Tuple[str, str, int, str]] = {}
    for src, no, line in lines:
        if _SDK_DEV_ONLY_RE.search(line):
            continue
        for pattern, vendor, category in _TRACKER_SDKS:
            if vendor not in inventory and re.search(pattern, line):
                inventory[vendor] = (category, src, no, line)
    for vendor, (category, src, no, line) in sorted(inventory.items()):
        findings.append(_finding(
            Severity.LOW, area, "privacy-tracker-sdk-inventory",
            f"Tracker SDK present: {vendor}",
            f"The provided artifact bundles the {vendor} "
            f"({category}) SDK; it collects device/usage data "
            "under that vendor's terms and must be disclosed, "
            "consent-gated where required, and covered by a "
            "processor/sharing agreement.",
            evidence=line, source=src, line_no=no,
            vendor=vendor, sdk_category=category))
    if inventory and not _SDK_GATE_RE.search(doc):
        src, no, line = next(iter(inventory.values()))[1:]
        findings.append(_finding(
            Severity.HIGH, area, "privacy-tracker-sdk-no-consent-gate",
            "Tracker SDKs with no consent gate in provided data",
            "Tracker SDKs (" + ", ".join(sorted(inventory)) + ") "
            "are bundled with no consent-before-init, CMP or App "
            "Tracking Transparency signal in the provided data; a "
            "partial artifact may explain the absence.",
            evidence=line, confidence="POSSIBLE",
            source=src, line_no=no, vendors=sorted(inventory)))
    ad_id_lines = [
        (src, no, line) for src, no, line in lines
        if "permission.AD_ID" in line or re.search(
            r"(?i)(?:advertising[_ ]?id|idfa|gaid|aaid)[\w.\-]*"
            r"(?:collection|collect|access)?\s*[:=]\s*"
            r"(?:enabled|true|yes|on)\b", line)]
    if ad_id_lines:
        src, no, line = ad_id_lines[0]
        findings.append(_finding(
            Severity.MEDIUM, area, "privacy-ad-id-collection",
            "Advertising ID collection enabled",
            "The provided artifact declares advertising-ID "
            "(AD_ID/IDFA/GAID) access or collection; ad IDs are "
            "personal data, need consent/ATT where required, and "
            "must be resettable and disclosed.",
            evidence=line, source=src, line_no=no))
    ad_vendors = sorted(v for v, (c, *_rest) in inventory.items()
                        if c in ("ads", "attribution"))
    perm = next(((src, no, line) for src, no, line in lines
                 if _SENSITIVE_PERMISSION_RE.search(line)), None)
    if ad_vendors and perm:
        src, no, line = perm
        findings.append(_finding(
            Severity.MEDIUM, area,
            "privacy-sdk-sensitive-permission-combo",
            "Sensitive permission alongside ad/attribution SDKs",
            "The artifact requests a sensitive permission "
            "(location/contacts/microphone/sensors/SMS) while "
            "bundling ad/attribution SDKs ("
            + ", ".join(ad_vendors) + "); verify the permission "
            "data cannot reach those SDKs.",
            evidence=line, source=src, line_no=no, vendors=ad_vendors))
    return _dedupe(findings)


def analyze_tracker_sdks(data: Any, *, source: str = "provided"
                         ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _tracker_sdk_lines(lines)


# --------------------------------------------------------------------------
# Retention schedule cross-check vs actual log/backup config
# --------------------------------------------------------------------------

_RETENTION_CATEGORIES = (
    ("logs", r"(?:^|[\s_])logs?(?:[\s_:]|$)|log[_ ]?group|cloudwatch"),
    ("backups", r"(?:^|[\s_])backups?(?:[\s_:]|$)"),
    ("account", r"account|user[_ ]?data|personal[_ ]?data|customer[_ ]?data"),
    ("analytics", r"analytics"),
    ("support", r"support[_ ]?tickets?"),
)
_UNIT_DAYS = {"day": 1, "month": 30, "year": 365, "yr": 365}


def _period_days(value: float, unit: str) -> int:
    return int(round(value * _UNIT_DAYS.get(unit.rstrip("s"), 1)))


def _retention_category(text: str) -> str:
    for category, pattern in _RETENTION_CATEGORIES:
        if re.search(rf"(?i){pattern}", text):
            return category
    return ""


def _retention_schedule_lines(lines: List[Line]) -> List[Finding]:
    area = "retention"
    findings: List[Finding] = []
    stated: Dict[str, Tuple[int, str, int, str]] = {}
    actual: Dict[str, Tuple[int, str, int, str]] = {}
    erasure_stated: Optional[int] = None
    explicit_schedule = False

    for src, no, line in lines:
        low = line.lower()
        if re.search(r"(?i)retention[_ ]?schedule|schedule\s*:", line):
            explicit_schedule = True
        # Stated erasure SLA (key or prose).
        m = re.search(r"(?i)(?:erasure|deletion)[\w.\-]*(?:period|sla|"
                      r"within)[\w.\-]*\s*[:=]?\s*(\d+)(?:\s*days?)?\b", line) \
            or re.search(r"(?i)(?:hard[- ]?delete|erase|delete)[^,;]*?"
                         r"within\s+(\d+)\s*days?\b", line)
        if m:
            erasure_stated = int(m.group(1))
        is_stated_line = bool(re.search(
            r"(?i)retention[_ ]?schedule|retention[_ ]?policy|"
            r"^\s*retention\s*:|stated|privacy[_ ]?policy", line)) or \
            bool(re.search(r"(?i)\b(?:logs?|backups?|account data|"
                           r"personal data|analytics data)\b[^,;]*?"
                           r"\b(?:retained|kept|expire|expires|deleted|"
                           r"erased)\b[^,;]*?\d+\s*(?:days?|months?|"
                           r"years?)", line))
        if is_stated_line:
            # Drop the schedule label itself, then skip config
            # assignments and erasure-SLA segments: neither states a
            # retention period for a data category.
            body = re.sub(r"(?i)^\s*(?:retention[_ ]?schedule|"
                          r"retention[_ ]?policy|retention)\s*[:=]\s*",
                          "", line)
            for segment in re.split(r"[,;]", body):
                key_match = re.match(r"\s*([\w.\-]+)\s*[:=]", segment)
                if (key_match and ("_" in key_match.group(1)
                                   or "." in key_match.group(1))) or \
                        re.search(r"(?i)hard[- ]?delete|erasure|"
                                  r"deletion|erased\s+within", segment):
                    continue
                category = _retention_category(segment)
                m = re.search(r"(\d+(?:\.\d+)?)\s*(days?|months?|years?)",
                              segment)
                if category and m and category not in stated:
                    stated[category] = (
                        _period_days(float(m.group(1)), m.group(2)),
                        src, no, line)
            continue
        # Actual config: key = number [unit], unit may be in the key.
        m = re.search(
            r"(?i)([\w.\-]*(?:retention|expiry|expire|lifecycle|"
            r"rotation)[\w.\-]*)\s*[:=]\s*(\d+(?:\.\d+)?)\s*"
            r"(days?|months?|years?)?\b", line)
        if not m:
            continue
        key, value, unit = m.group(1).lower(), float(m.group(2)), m.group(3)
        if not unit:
            suffix = re.search(r"_(days?|months?|years?)$", key)
            unit = suffix.group(1) if suffix else "days"
        category = _retention_category(key)
        if not category:
            continue
        days = _period_days(value, unit)
        if days == 0:
            # 0 means "never expire" for cloud log groups; elsewhere
            # it is ambiguous (immediate deletion) and left alone.
            if re.search(r"log[_ ]?group|cloudwatch", key):
                days = 36500
            else:
                continue
        if category not in actual or days > actual[category][0]:
            actual[category] = (days, src, no, line)

    for category, (actual_days, src, no, line) in sorted(actual.items()):
        if category in stated:
            stated_days = stated[category][0]
            if actual_days > stated_days:
                findings.append(_finding(
                    Severity.HIGH if actual_days >= 2 * stated_days
                    else Severity.MEDIUM, area,
                    "privacy-retention-schedule-mismatch",
                    f"Actual {category} retention exceeds the "
                    "stated schedule",
                    f"The stated retention schedule promises "
                    f"{stated_days} days for {category}, but the "
                    f"provided config keeps them "
                    f"{'indefinitely' if actual_days >= 36500 else str(actual_days) + ' days'}"
                    "; the published schedule and the system "
                    "disagree.",
                    evidence=line, source=src, line_no=no,
                    element=category, stated_days=stated_days,
                    actual_days=actual_days))
        elif explicit_schedule and len(stated) >= 2:
            findings.append(_finding(
                Severity.MEDIUM, area, "privacy-retention-schedule-gap",
                f"No {category} entry in the stated retention schedule",
                f"The provided config retains {category} for "
                f"{actual_days} days, but the stated retention "
                "schedule has no entry for that category; a "
                "partial schedule may explain the absence.",
                evidence=line, confidence="POSSIBLE",
                source=src, line_no=no, element=category,
                actual_days=actual_days))
    if erasure_stated and "backups" in actual:
        backup_days, src, no, line = actual["backups"]
        doc = _doc(lines)
        if backup_days > max(2 * erasure_stated, erasure_stated + 30) \
                and not re.search(
                    r"(?i)backup[^.\n]*(?:erasure|purge|delete)"
                    r"[^.\n]*(?:restore|immediately)|crypto[- ]?shred",
                    doc):
            findings.append(_finding(
                Severity.MEDIUM, area, "privacy-erasure-backup-lag",
                "Erased data survives long past the erasure period "
                "in backups",
                f"Erasure is promised within {erasure_stated} "
                f"days, but backups are kept {backup_days} days "
                "with no backup-erasure-on-restore signal, so "
                "erased personal data remains recoverable far "
                "past the promised period.",
                evidence=line, source=src, line_no=no,
                element="backups", stated_days=erasure_stated,
                actual_days=backup_days))
    return _dedupe(findings)


def analyze_retention_schedule(data: Any, *, source: str = "provided"
                               ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _retention_schedule_lines(lines)


# --------------------------------------------------------------------------
# DSAR / export artifact completeness
# --------------------------------------------------------------------------

_DSAR_CATEGORIES = (
    ("location", r"precise\s+(?:geo)?location|location\s+data|\bgps\b",
     r"location|geo|gps"),
    ("communications", r"private\s+messages|messages|communications|"
     r"message\s+content", r"messages|communications|inbox|chats"),
    ("health", r"health\s+(?:data|information|records?)|medical",
     r"health|medical"),
    ("payments", r"payment\s+(?:history|data)|billing|transactions|"
     r"order\s+history", r"payments|billing|transactions|orders|invoices"),
    ("profile", r"account\s+profile|profile\s+data",
     r"profile|account"),
    ("usage", r"usage\s+(?:analytics|data)|activity\s+data",
     r"usage|activity|analytics"),
    ("devices", r"device\s+data|device\s+identifiers",
     r"devices|sessions"),
    ("support", r"support\s+(?:tickets?|history)",
     r"support|tickets"),
    ("search", r"search\s+history", r"search"),
    ("media", r"photos|uploaded\s+media|media\s+uploads",
     r"media|photos|uploads"),
)


def _dsar_lines(lines: List[Line]) -> List[Finding]:
    area = "rights"
    findings: List[Finding] = []
    doc = _doc(lines)

    manifest_entries: List[str] = []
    manifest_at: Optional[Line] = None
    for src, no, line in lines:
        m = re.search(r"(?i)(?:dsar|data[_ ]?export|export|subject[_ ]?"
                      r"access)[\w.\-]*manifest\s*[:=]\s*(.+)$", line)
        if m:
            manifest_entries.extend(
                e.strip().lower() for e in re.split(r"[,;]", m.group(1))
                if e.strip())
            manifest_at = manifest_at or (src, no, line)
        m = re.match(r"(?i)[\w.\-]*(?:export|dsar)[\w.\-]*"
                     r"\.(?:files?|entries|sections)\[\d+\]\s*=\s*(\S+)",
                     line.strip())
        if m:
            manifest_entries.append(m.group(1).strip("\"'").lower())
            manifest_at = manifest_at or (src, no, line)
    # Continuation lines of a manifest (indented file lists).
    if manifest_at:
        start = next(i for i, (s, n, _t) in enumerate(lines)
                     if (s, n) == manifest_at[:2])
        for _s, _n, line in lines[start + 1:start + 4]:
            if re.fullmatch(r"\s*[\w.\-/]+(?:\.(?:json|csv|xml|txt|pdf))"
                            r"(?:\s*,\s*[\w.\-/]+"
                            r"(?:\.(?:json|csv|xml|txt|pdf)))*,?\s*",
                            line):
                manifest_entries.extend(
                    e.strip().lower()
                    for e in re.split(r"[,;]", line) if e.strip())
            else:
                break

    if manifest_at and len(manifest_entries) >= 2:
        entries_text = " ".join(manifest_entries)
        src, no, line = manifest_at
        for category, collected_re, entry_re in _DSAR_CATEGORIES:
            if re.search(rf"(?i){collected_re}", doc) and \
                    not re.search(rf"(?i){entry_re}", entries_text):
                findings.append(_finding(
                    Severity.MEDIUM, area,
                    "privacy-dsar-export-incomplete",
                    f"DSAR export missing {category} data",
                    f"The provided data says {category} data is "
                    f"collected, but the DSAR/export manifest "
                    f"({', '.join(manifest_entries[:8])}) has no "
                    f"{category} section; a partial manifest may "
                    "explain the absence.",
                    evidence=line, confidence="POSSIBLE",
                    source=src, line_no=no, element=category))

    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if re.search(r"(?i)export[_ ]?format\s*[:=][^.\n]*"
                     r"\b(?:pdf|image|paper|scanned)\b", line) and \
                not re.search(r"(?i)json|csv|xml|machine[- ]readable",
                              line):
            add(Severity.MEDIUM,
                "privacy-dsar-export-not-machine-readable",
                "DSAR export is not machine-readable",
                "The export format is PDF/image/paper only in the "
                "provided data; portability requires a structured, "
                "commonly used, machine-readable format.")
        if re.search(r"(?i)export[^.\n]*(?:download|link|url)", line) \
                and re.search(r"(?i)public\s*=\s*true|expires\s*=\s*never|"
                              r"no\s+expiry|unauthenticated|"
                              r"no\s+authentication|anyone\s+with\s+"
                              r"the\s+link", line):
            add(Severity.HIGH, "privacy-dsar-export-link-unprotected",
                "DSAR export download link is unprotected",
                "The export download link is public / never "
                "expires / unauthenticated in the provided data; "
                "an export is a complete copy of a person's data "
                "and its link must expire and require auth.")
        m = re.search(r"(?i)(?:dsar|data[_ ]?subject|privacy[_ ]?request)"
                      r"[\w.\-]*(?:response|fulfil\w*|sla)[\w.\-]*"
                      r"\s*[:=]\s*(\d+)\s*(days?)?\b", line)
        if m and int(m.group(1)) > 45:
            add(Severity.HIGH if int(m.group(1)) > 90 else Severity.MEDIUM,
                "privacy-dsar-response-period-excessive",
                "DSAR response period exceeds statutory window",
                f"DSAR responses take {m.group(1)} days in the "
                "provided data, beyond the 45-day CCPA window "
                "(and GDPR's one month plus a reasoned extension).",
                response_days=int(m.group(1)))
        if re.search(r"(?i)export[^.\n]*other[_ ]users|"
                     r"other[_ ]users?[^.\n]*\bin\s+(?:the\s+)?export|"
                     r"includes?\s+other\s+(?:users|people)'?\s+data",
                     line):
            add(Severity.HIGH, "privacy-dsar-export-third-party-data",
                "DSAR export includes other people's data",
                "The export includes other users' data in the "
                "provided data, disclosing third parties' "
                "personal data to the requester.")
    return _dedupe(findings)


def analyze_dsar_export(data: Any, *, source: str = "provided"
                        ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _dsar_lines(lines)


# --------------------------------------------------------------------------
# Re-identification risk: quasi-identifier equivalence classes
# --------------------------------------------------------------------------

_QI_FIELDS = {
    "zip_code", "zip", "postal_code", "zip_prefix", "postcode",
    "age", "age_band", "birth_year", "year_of_birth", "date_of_birth",
    "gender", "sex", "city", "town", "region", "state", "country",
    "occupation", "job_title", "employer", "education",
    "marital_status", "household_size", "income_band",
    "admission_date", "discharge_date", "visit_date", "device_model",
}
_SENSITIVE_FIELDS = {
    "diagnosis", "condition", "health_condition", "disease",
    "treatment", "medication", "salary", "income", "hiv_status",
    "disability", "religion", "sexual_orientation", "political_party",
}
MAX_REID_ROWS = 5000
MIN_REID_ROWS = 10
K_THRESHOLD = 5


def _norm_field(name: str) -> str:
    return re.sub(r"[\s\-]+", "_", str(name).strip().lower())


def _csv_datasets(lines: List[Line]):
    """Yield (source, header, rows) for CSV blocks in the lines."""
    idx = 0
    while idx < len(lines):
        src, _no, line = lines[idx]
        if "," in line:
            try:
                header = [_norm_field(h) for h in
                          next(csv.reader(io.StringIO(line)))]
            except (csv.Error, StopIteration):
                header = []
            known = [h for h in header
                     if h in _QI_FIELDS or h in _SENSITIVE_FIELDS]
            if len(header) >= 2 and len(known) >= 2 and \
                    all(re.fullmatch(r"[a-z][a-z0-9_]*", h) for h in header):
                rows = []
                j = idx + 1
                while j < len(lines) and len(rows) < MAX_REID_ROWS:
                    text = lines[j][2]
                    if "," not in text:
                        break
                    try:
                        row = next(csv.reader(io.StringIO(text)))
                    except (csv.Error, StopIteration):
                        break
                    if len(row) != len(header):
                        break
                    rows.append([c.strip() for c in row])
                    j += 1
                if rows:
                    yield src, header, rows
                    idx = j
                    continue
        idx += 1


def _structured_datasets(lines: List[Line]):
    """Yield (source, header, rows) for flattened record lists."""
    groups: Dict[str, Dict[int, Dict[str, str]]] = {}
    sources: Dict[str, str] = {}
    pattern = re.compile(r"^(.+?)\[(\d+)\]\.([A-Za-z_][\w]*)\s*=\s*(.*)$")
    for src, _no, line in lines:
        m = pattern.match(line.strip())
        if not m:
            continue
        prefix, index, field_name, value = (
            m.group(1), int(m.group(2)), _norm_field(m.group(3)),
            m.group(4).strip())
        if index >= MAX_REID_ROWS:
            continue
        groups.setdefault(prefix, {}).setdefault(index, {})[field_name] \
            = value
        sources[prefix] = src
    for prefix, records in groups.items():
        if len(records) < MIN_REID_ROWS:
            continue
        header = sorted({f for rec in records.values() for f in rec})
        rows = [[rec.get(h, "") for h in header]
                for _i, rec in sorted(records.items())]
        yield sources[prefix], header, rows


def _reidentification_lines(lines: List[Line]) -> List[Finding]:
    area = "pii"
    findings: List[Finding] = []
    doc = _doc(lines)
    claims_anonymised = bool(re.search(
        r"(?i)\banonymi[sz]ed\b|\bde-?identified\b", doc)) and \
        not re.search(r"(?i)not\s+anonymi[sz]ed|never\s+anonymi[sz]e|"
                      r"anonymi[sz]ation\s*[:=]\s*(?:disabled|off|never)",
                      doc)
    datasets = list(_csv_datasets(lines)) + \
        list(_structured_datasets(lines))
    for src, header, rows in datasets[:20]:
        qi = [h for h in header if h in _QI_FIELDS]
        if len(qi) < 2 or len(rows) < MIN_REID_ROWS:
            continue
        qi_idx = [header.index(h) for h in qi]
        classes: Counter = Counter(
            tuple(row[i] for i in qi_idx) for row in rows)
        k = min(classes.values())
        unique_records = sum(1 for c in classes.values() if c == 1)
        evidence = (f"dataset in {src}: {len(rows)} records, "
                    f"quasi-identifiers {', '.join(qi)}, smallest "
                    f"equivalence class k={k} (values not stored)")
        if k < K_THRESHOLD:
            findings.append(_finding(
                Severity.HIGH if k == 1 and
                unique_records >= len(rows) / 2 else Severity.MEDIUM,
                area, "privacy-reidentification-risk",
                "Re-identification risk from quasi-identifier "
                "combinations",
                f"Grouping {len(rows)} provided records by "
                f"{', '.join(qi)} gives a smallest equivalence "
                f"class of k={k} ({unique_records} record(s) are "
                "unique on that combination); people in small "
                "classes can be singled out by anyone who knows "
                "those attributes. Generalise (age bands, "
                "truncated postcodes) or suppress small classes. "
                "Counts only -- no values are reported.",
                evidence=evidence, source=src, k=k,
                records=len(rows), unique_records=unique_records,
                quasi_identifiers=qi))
            if claims_anonymised:
                findings.append(_finding(
                    Severity.HIGH, area,
                    "privacy-anonymisation-ineffective",
                    "Dataset claimed anonymised is re-identifiable",
                    "The provided data describes the dataset as "
                    "anonymised/de-identified, yet quasi-identifier "
                    f"combinations ({', '.join(qi)}) still single "
                    f"out records (k={k}); it remains personal "
                    "data. Counts only -- no values are reported.",
                    evidence=evidence, source=src, k=k,
                    records=len(rows), quasi_identifiers=qi))
        else:
            # l-diversity check: a large class sharing one sensitive
            # value discloses that value for every member.
            sensitive = [h for h in header if h in _SENSITIVE_FIELDS]
            for field_name in sensitive:
                s_idx = header.index(field_name)
                if len({row[s_idx] for row in rows}) < 2:
                    continue
                by_class: Dict[tuple, set] = {}
                sizes: Counter = Counter()
                for row in rows:
                    key = tuple(row[i] for i in qi_idx)
                    by_class.setdefault(key, set()).add(row[s_idx])
                    sizes[key] += 1
                homogeneous = [sizes[key] for key, values
                               in by_class.items() if len(values) == 1]
                if homogeneous:
                    findings.append(_finding(
                        Severity.MEDIUM, area,
                        "privacy-reidentification-homogeneity",
                        "Homogeneous equivalence class discloses "
                        "sensitive attribute",
                        f"An equivalence class of "
                        f"{max(homogeneous)} records (grouped by "
                        f"{', '.join(qi)}) shares a single "
                        f"{field_name} value, so class membership "
                        "alone discloses it even though k>="
                        f"{K_THRESHOLD}. Counts only -- no values "
                        "are reported.",
                        evidence=evidence, source=src, k=k,
                        records=len(rows), quasi_identifiers=qi,
                        sensitive_field=field_name,
                        class_size=max(homogeneous)))
                    break
    return _dedupe(findings)


def analyze_reidentification(data: Any, *, source: str = "provided"
                             ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _reidentification_lines(lines)


# --------------------------------------------------------------------------
# Sensitive inference / profiling categories
# --------------------------------------------------------------------------

_INFERENCE_CONTEXT_RE = re.compile(
    r"(?i)infer|predict|propensity|audience[_ ]?segment|segment\s*[:=]|"
    r"lookalike|profil|scored|derived[_ ]?attribute")
_INFERENCE_CATEGORIES = (
    ("health", Severity.HIGH,
     r"pregnan|health(?![_ ]?(?:food|fitness|club))|diabetes|"
     r"disability|medical|fertility|depression|illness"),
    ("political opinions", Severity.HIGH,
     r"political|voter|party[_ ]?affiliation"),
    ("religious beliefs", Severity.HIGH,
     r"religion|religious|muslim|christian|jewish|hindu|atheist"),
    ("sexual orientation", Severity.HIGH,
     r"sexual[_ ]?orientation|lgbt|gay|lesbian|bisexual"),
    ("racial/ethnic origin", Severity.HIGH,
     r"\brace\b|ethnicity|ethnic"),
    ("financial vulnerability", Severity.MEDIUM,
     r"financial[_ ]?(?:distress|vulnerability)|bankruptcy|"
     r"payday|in[_ ]?debt|low[_ ]?income"),
    ("union membership", Severity.HIGH, r"union[_ ]?member"),
)
_PROTECTED_RE = (r"race|ethnic|age|gender|sex|religion|disability|"
                 r"sexual[_ ]?orientation|national[_ ]?origin")
_OPPORTUNITY_RE = r"housing|employment|credit|jobs?|insurance|lending"


def _sensitive_inference_lines(lines: List[Line]) -> List[Finding]:
    area = "rights"
    findings: List[Finding] = []
    seen_categories = set()
    for src, no, line in lines:
        negated = bool(re.search(
            r"(?i)do\s+not\s+infer|never\s+infer|not\s+infer|"
            r"no\s+inference|disabled|opted\s+out", line))

        def add(sev, kind, title, desc, **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, source=src,
                                     line_no=no, **meta))

        if not negated and _INFERENCE_CONTEXT_RE.search(line):
            for label, sev, pattern in _INFERENCE_CATEGORIES:
                if label not in seen_categories and \
                        re.search(rf"(?i){pattern}", line):
                    seen_categories.add(label)
                    add(sev, "privacy-sensitive-inference",
                        f"Inferred sensitive category: {label}",
                        f"The provided data infers or segments "
                        f"people by {label}; inferred special-"
                        "category data is still special-category "
                        "data and needs an explicit-consent-grade "
                        "lawful basis, transparency and objection "
                        "rights.", element=label)
        if not negated and re.search(
                r"(?i)emotion[_ ]?(?:recognition|detection)|"
                r"affect[_ ]?recognition|"
                r"biometric[_ ]?categori[sz]ation", line):
            add(Severity.HIGH, "privacy-emotion-recognition",
                "Emotion recognition / biometric categorisation",
                "Emotion recognition or biometric categorisation "
                "is present in the provided data; it is prohibited "
                "in workplace/education contexts under the EU AI "
                "Act and highly sensitive elsewhere.")
        if re.search(rf"(?i)(?:exclude|target|segment|filter)", line) \
                and re.search(rf"(?i){_OPPORTUNITY_RE}", line) \
                and re.search(rf"(?i){_PROTECTED_RE}", line):
            add(Severity.HIGH, "privacy-discriminatory-targeting",
                "Protected-class targeting in housing/employment/"
                "credit context",
                "Ad/audience targeting or exclusion by a "
                "protected characteristic is signalled for "
                "housing, employment, credit or similar "
                "opportunities in the provided data -- a classic "
                "discrimination pattern.")
        if not negated and re.search(
                r"(?i)inferred[_ ]?age[_ ]?under[_ ]?1[68]|"
                r"inferred[_ ]?minor|predicted[_ ]?age[^.\n]*under|"
                r"segment[^.\n]*(?:children|teens|minors)"
                r"[^.\n]*(?:ad|target)", line):
            add(Severity.HIGH, "privacy-inferred-minor-targeting",
                "Inferred minors targeted",
                "The provided data infers that users are minors "
                "and targets them; children's data needs "
                "parental consent and must not be profiled for "
                "advertising.")
    return _dedupe(findings)


def analyze_sensitive_inference(data: Any, *, source: str = "provided"
                                ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _sensitive_inference_lines(lines)



# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class PrivacyResult:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata}
                for f in self.findings],
        }

    def to_scan_result(self) -> ScanResult:
        return ScanResult(
            scanner_name="privacy",
            description="Privacy/compliance analysis of provided "
                        "datasets, pages, cookies/consent signals, "
                        "retention schedules, egress/data-flow, tracker "
                        "SDKs, DSAR exports, re-identification risk and "
                        "GDPR/CCPA surface (observed tier, offline, "
                        "PII masked); Wave 33 D4 corpus discovery "
                        "over processing-system snapshots + "
                        "data-activity aggregates and snapshot "
                        "differential in app.privacy_diff "
                        "(corpus-seeded offline, aggregates "
                        "provided data never VERIFIED, no "
                        "consent-flow crawl)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "discovery": self.summary.get(
                          "discovery", {}),
                      "differential": self.summary.get(
                          "differential", {})})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}

_AREA_MARKERS = {
    "pii": r"email|phone|ssn|aadhaar|passport|iban|card|date[_ ]of[_ ]birth",
    "cookies": r"cookie|consent|tracker|fingerprint",
    "retention": r"retention|retain|backup|soft[-_ ]delete",
    "rights": r"privacy|gdpr|ccpa|do not sell|data subject|opt[\s-]?out",
}


def _finalize(findings: List[Finding], lines: List[Line],
              sources: List[str], errors: List[str],
              consent_flow_summary: Optional[Dict[str, Any]] = None) -> PrivacyResult:
    unique = _dedupe(findings)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("area")),
                               str(f.metadata.get("kind"))))
    unique = unique[:MAX_FINDINGS]
    doc = _doc(lines).lower()
    summary = {
        "lines": len(lines),
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_kind": dict(Counter(str(f.metadata.get("kind"))
                                for f in unique)),
        "by_area": dict(Counter(str(f.metadata.get("area"))
                                for f in unique)),
        "areas_present": [a for a, pat in _AREA_MARKERS.items()
                          if re.search(pat, doc)],
        "sources": list(sources),
        "tier": TIER,
    }
    if consent_flow_summary:
        summary["consent_flow"] = consent_flow_summary
    return PrivacyResult(findings=unique, summary=summary,
                         errors=errors, sources=sources)


def _analyze_lines(lines: List[Line], sources: List[str],
                   errors: List[str],
                   extra_findings: Optional[List[Finding]] = None,
                   consent_flow_summary: Optional[Dict[str, Any]] = None) -> PrivacyResult:
    findings = (_pii_lines(lines) + _cookie_lines(lines) +
                _retention_lines(lines) + _rights_lines(lines) +
                _egress_lines(lines) + _consent_signal_lines(lines) +
                _tracker_sdk_lines(lines) +
                _retention_schedule_lines(lines) + _dsar_lines(lines) +
                _reidentification_lines(lines) +
                _sensitive_inference_lines(lines) +
                list(extra_findings or []))
    return _finalize(findings, lines, sources, errors,
                     consent_flow_summary=consent_flow_summary)


# ---------------------------------------------------------------------------
# Wave 33 D4 bundle routing (app.privacy_diff)
# ---------------------------------------------------------------------------

_CORPUS_KEYS = ("privacy_corpus", "processing_corpus",
                "system_snapshots", "processing_snapshots",
                "privacy_snapshots", "corpus")
_AGGREGATE_KEYS = ("privacy_activity_aggregates",
                   "data_activity_aggregates",
                   "activity_aggregates", "events")
_BASELINE_KEYS = ("privacy_baseline_snapshot",
                  "baseline_snapshot", "snapshot_baseline",
                  "baseline")
_CURRENT_KEYS = ("privacy_current_snapshot",
                 "current_snapshot", "snapshot_current",
                 "current")
_BUNDLE_KEYS = _CORPUS_KEYS + _AGGREGATE_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS
_SYSTEM_HINT_KEYS = {"system", "system_id", "system_name",
                     "processing_system", "environment", "owner",
                     "consent_default", "retention_days",
                     "subject_fingerprints", "policy_group"}


def discover_privacy_corpus(corpus, *, events=()):
    """Corpus discovery over processing-system snapshots +
    data-activity aggregates (app.privacy_diff, corpus-seeded
    offline, provided data only, PII masked, no consent-flow
    crawl)."""
    from .privacy_diff import discover_privacy_corpus as _d
    return _d(corpus, events=events)


def analyze_privacy_differential(baseline, current):
    """Snapshot differential between two processing-system
    corpora (app.privacy_diff)."""
    from .privacy_diff import \
        analyze_privacy_differential as _d
    return _d(baseline, current)


# Lane-name aliases.
discover_processing_corpus = discover_privacy_corpus
analyze_processing_differential = analyze_privacy_differential


def _looks_like_systems(value: Any) -> bool:
    if isinstance(value, dict):
        return any(value.get(k) for k in (
            "systems", "processing_systems", "privacy_corpus",
            "corpus", "system_snapshots"))
    if isinstance(value, (list, tuple)):
        dicts = [v for v in value if isinstance(v, dict)]
        return bool(dicts) and any(
            _SYSTEM_HINT_KEYS & set(d) for d in dicts)
    return False


def _has_bundle(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if any(k in data for k in _BUNDLE_KEYS[:5]
           + _AGGREGATE_KEYS[:3] + _BASELINE_KEYS[:3]
           + _CURRENT_KEYS[:3]):
        return True
    # Generic keys only route when the shape is recognisably a
    # system corpus / snapshot pair, so an ordinary capture
    # bundle carrying its own "events"/"current" keys is left
    # to the base analyzers untouched.
    return (_looks_like_systems(data.get("corpus"))
            or _looks_like_systems(data.get("baseline"))
            or _looks_like_systems(data.get("current")))


def _split_bundle(data):
    """Split a corpus/differential bundle dict.

    Returns (discovery, differential, extra_findings,
    remaining).  Bundle keys are consumed here only; base
    analysis of the surrounding payload is untouched, and the
    corpus itself is never flattened into base lines (which
    would re-report snapshot fields as surface findings).
    """
    bundle = dict(data) if isinstance(data, dict) else {}
    if not _has_bundle(bundle):
        return {}, {}, [], data
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
    aggregates = []
    for key in _AGGREGATE_KEYS:
        if bundle.get(key):
            aggregates = bundle.pop(key)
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
    if corpus:
        findings, discovery = discover_privacy_corpus(
            corpus, events=aggregates or ())
        extra.extend(findings)
    if baseline is not None and current is not None:
        findings, differential = \
            analyze_privacy_differential(baseline, current)
        extra.extend(findings)
    return discovery, differential, extra, bundle


def analyze_privacy(data: Any, *,
                    privacy_corpus: Any = None,
                    privacy_activity_aggregates: Any = None,
                    privacy_baseline_snapshot: Any = None,
                    privacy_current_snapshot: Any = None
                    ) -> PrivacyResult:
    """Analyse a provided bundle.

    Accepted shapes: raw text (dataset dump, saved HTML, policy text,
    config -- one or several sections), a JSON string, or a dict/list
    (nested keys are flattened to ``path.key = value`` lines; multiline
    string values are treated as document text).  Section keys such
    as ``records``, ``page``, ``cookies``, ``retention`` and
    ``policy`` are recognised but not required -- detectors key off
    content.  Multi-state capture bundles (``pre_consent``,
    ``post_reject``, ``post_accept``, ``withdrawn``, ``gpc``,
    ``revisit``, ``post_customize``) trigger pre-consent differential
    and consent-flow analysis.  Wave 33 bundle keys
    (``privacy_corpus``/``corpus``,
    ``privacy_activity_aggregates``/``events``,
    ``privacy_baseline_snapshot``/``baseline``,
    ``privacy_current_snapshot``/``current``, or the matching
    keyword arguments) route to corpus discovery/differential
    additively.  Raw personal data is never stored in the result.
    """
    discovery, differential, bundle_findings, remaining = \
        _split_bundle(data)
    kw_bundle: Dict[str, Any] = {}
    if privacy_corpus is not None:
        kw_bundle["privacy_corpus"] = privacy_corpus
    if privacy_activity_aggregates is not None:
        kw_bundle["privacy_activity_aggregates"] = \
            privacy_activity_aggregates
    if privacy_baseline_snapshot is not None:
        kw_bundle["privacy_baseline_snapshot"] = \
            privacy_baseline_snapshot
    if privacy_current_snapshot is not None:
        kw_bundle["privacy_current_snapshot"] = \
            privacy_current_snapshot
    if kw_bundle:
        d2, diff2, extra2, _ = _split_bundle(kw_bundle)
        discovery = d2 or discovery
        differential = diff2 or differential
        bundle_findings = bundle_findings + extra2
    lines, errors = _to_lines(remaining, "provided")
    cf_findings, cf_summary = analyze_consent_flow_with_summary(
        remaining, source="provided")
    result = _analyze_lines(
        lines, ["provided"], errors,
        extra_findings=list(cf_findings) + bundle_findings,
        consent_flow_summary=cf_summary)
    if discovery:
        result.summary["discovery"] = discovery
    if differential:
        result.summary["differential"] = differential
    return result


# --------------------------------------------------------------------------
# Path-mode input hygiene (dogfood 2026-12-31).
#
# Pointing the lane at a source tree used to walk .git/ pack files,
# __pycache__ bytecode and binaries, and match the lane's own
# detector strings (privacy.py / catalog titles / fingerprint data)
# as if they were user data: 472 findings, ~all self-reference.
# Directory walks now skip VCS/cache/binary content and
# test/fixture/benchmark trees (opt-in via include_test_fixtures),
# and detector-definition lines in source/catalog files are
# suppressed as self-reference.  Explicitly named files are still
# analysed (except binary content, which is never personal data in
# readable form), and real PII values on a line defeat the
# self-reference guard.
# --------------------------------------------------------------------------

_SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules",
              "vendor", "venv", ".venv", ".tox", ".mypy_cache",
              ".pytest_cache", "dist", "build", "target", ".next",
              ".nuxt", "coverage"}
_BINARY_EXTS = {
    ".pyc", ".pyo", ".so", ".dll", ".dylib", ".exe", ".bin", ".pack",
    ".idx", ".db", ".sqlite", ".sqlite3", ".png", ".jpg", ".jpeg",
    ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".xz",
    ".7z", ".rar", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4",
    ".wav", ".class", ".jar", ".o", ".a", ".obj", ".lib", ".ico",
}
_CODE_EXTS = {".py", ".pyw", ".js", ".jsx", ".ts", ".tsx", ".go",
              ".java", ".php", ".rb", ".rs", ".c", ".h", ".cpp",
              ".json", ".yaml", ".yml", ".toml"}
_DETECTOR_ASSIGN_RE = re.compile(
    r"^\s*_?[A-Za-z][\w.]*?(?:_RE|_PATTERN|_REGEX|_MARKERS|_KEYWORDS|"
    r"_TITLES|_CATALOG|_CHECKS|_SIGNATURES|_FINGERPRINTS|_REMEDIATION|"
    r"_AREAS|_AREAS_PRESENT)\b\s*[:=]")
_DETECTOR_PHRASE_RE = re.compile(
    r"(?i)fingerprint|personal[- ]data|privacy|tracker|consent|"
    r"retention|dsar|data[- ]subject|opt[- ]?out|do not sell|gdpr|"
    r"ccpa|\bpii\b|in provided data|bulk personal")
_QUOTED_LITERAL_LINE_RE = re.compile(
    r"""^\s*(?:[rubfRUBF]{0,2}["'][^"']*["']\s*[,)\]}:]?\s*)+$""")
_CATALOG_ROW_RE = re.compile(
    r"""^\s*\(\s*["'][a-z][\w.\-]*["']\s*,\s*["'][a-z_]+["']\s*,""")
_NUMERIC_CONSTANT_RE = re.compile(
    r"^\s*_?[A-Z][A-Z0-9_]*\s*[:=]\s*\d[\d_]*\s*,?\s*(?:#.*)?$")
_PII_VALUE_RE = re.compile(
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}|"
    r"\b(?:\d[ \-]?){12,18}\d\b")


def _is_binary_name(name: str) -> bool:
    return os.path.splitext(str(name).lower())[1] in _BINARY_EXTS


def _self_reference_lines(source: str,
                          raw_lines: List[str]) -> set:
    """Line numbers (1-based) that are detector definitions, not data."""
    ext = os.path.splitext(str(source).lower())[1]
    if ext not in _CODE_EXTS:
        return set()
    suppressed = set()
    block_depth = 0
    for idx, line in enumerate(raw_lines, start=1):
        if _PII_VALUE_RE.search(line) and not _NUMERIC_CONSTANT_RE.match(
                line):
            # A real-looking value on the line defeats the guard,
            # unless the line is a bare numeric code constant.
            if "@" in line:
                block_depth = 0
                continue
        if block_depth > 0:
            suppressed.add(idx)
            block_depth += (line.count("(") + line.count("[")
                            + line.count("{") - line.count(")")
                            - line.count("]") - line.count("}"))
            if block_depth <= 0:
                block_depth = 0
            continue
        is_detector = bool(
            _DETECTOR_ASSIGN_RE.match(line)
            or "re.compile(" in line
            or _CATALOG_ROW_RE.match(line)
            or _NUMERIC_CONSTANT_RE.match(line)
            or (_QUOTED_LITERAL_LINE_RE.match(line)
                and _DETECTOR_PHRASE_RE.search(line))
            # Quoted regex pattern in code: a detector definition,
            # not observed behaviour.
            or re.search(r"[rubfRUBF]?[\"'][^\"']*(?:\\b|\\s|"
                         r"\(\?i\)|[^|]\|[^|])[^\"']*[\"']", line)
            # Catalog-entry call (SDK/check inventory rows).
            or re.match(r"^\s*_\w+\(\s*[\"']", line)
            or re.search(r"\b(?:tracker|collects|coordinates|"
                         r"aliases|prefixes)\s*=", line))
        if is_detector:
            suppressed.add(idx)
            depth = (line.count("(") + line.count("[")
                     + line.count("{") - line.count(")")
                     - line.count("]") - line.count("}"))
            if depth > 0 and _DETECTOR_ASSIGN_RE.match(line):
                block_depth = depth
    return suppressed


def analyze_privacy_paths(paths: Sequence[str],
                          include_test_fixtures: bool = False
                          ) -> PrivacyResult:
    """Analyse provided files/directories (datasets, pages, policies).

    Bounded: at most MAX_FILES files, MAX_FILE_BYTES each.  Unreadable
    paths are recorded in ``errors`` rather than raising.  ``.json``
    files are parsed and flattened; everything else is read as text.
    Multi-state consent capture bundles and phase-named HAR/JSON files
    (e.g. ``pre_consent.har.json``, ``post_reject.har.json``,
    ``gpc.json``) trigger pre-consent differential and consent-flow
    analysis.

    Directory walks skip VCS/cache dirs (``.git``, ``__pycache__``),
    binary/bytecode files, dotfiles and -- by default --
    test/fixture/benchmark trees (``include_test_fixtures=True``
    scans those tagged ``fixture``); detector-definition lines in
    source/catalog files are suppressed as self-reference.  Finding
    ``file_path`` carries the path relative to the walked root.
    """
    # (full path, display path relative to its root / as given)
    files: List[Tuple[str, str]] = []
    errors: List[str] = []
    excluded_fixture_dirs: List[str] = []
    skipped_binary = 0
    explicit_files = 0
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                if not include_test_fixtures:
                    for d in dirs:
                        if is_fixture_dir_name(d):
                            excluded_fixture_dirs.append(
                                os.path.relpath(os.path.join(root, d),
                                                path))
                dirs[:] = sorted(
                    d for d in dirs
                    if d not in _SKIP_DIRS
                    and not d.startswith(".")
                    and (include_test_fixtures
                         or not is_fixture_dir_name(d)))
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    if name.startswith("."):
                        continue
                    full = os.path.join(root, name)
                    if _is_binary_name(name):
                        skipped_binary += 1
                        continue
                    files.append((full, os.path.relpath(full, path)))
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if _is_binary_name(path):
                skipped_binary += 1
                errors.append(
                    f"{path}: binary/bytecode file skipped")
            elif len(files) < MAX_FILES:
                files.append((path, path))
                explicit_files += 1
        else:
            errors.append(f"{path}: not found")
    # Source-tree gate (dogfood rerun): a directory that is plainly a
    # codebase -- executable source is a large share and no dataset /
    # page / consent-export surface is present -- is the wrong input
    # for this lane. Headlining detector-string self-reference and
    # absence findings ("no privacy policy") at HIGH/MEDIUM made the
    # lane unusable on repos (57 FPs on WebRipper itself). Report one
    # INFO no-suitable-input finding instead, like the cicd lane's
    # no-pipeline result. Explicitly named files always analyse, and
    # any real data surface (html/csv/har/consent-cookie export)
    # disables the gate.
    if files and not explicit_files:
        exec_exts = {".py", ".pyw", ".js", ".jsx", ".ts", ".tsx",
                     ".mjs", ".cjs", ".go", ".java", ".kt", ".php",
                     ".rb", ".rs", ".c", ".h", ".cpp", ".cs", ".swift",
                     ".scala", ".pl", ".bat", ".sh"}
        code_files = sum(
            1 for _full, disp in files
            if os.path.splitext(disp.lower())[1] in exec_exts)
        data_surface = any(
            os.path.splitext(disp.lower())[1] in {
                ".html", ".htm", ".csv", ".tsv", ".har"}
            or re.search(r"(?i)cookie|consent|privacy[-_]?policy|"
                         r"dsar|data[-_]?export",
                         os.path.basename(disp))
            for _full, disp in files)
        # A stray bundled data file inside a large codebase (e.g. an
        # intel CSV under app/.../data/) does not make the tree a
        # dataset surface; a small export folder with a script or
        # two alongside its CSV still analyses.
        if ((code_files >= 2 and not data_surface
                and code_files / len(files) >= 0.25)
                or (code_files >= 20
                    and code_files / len(files) >= 0.5)):
            finding = _finding(
                Severity.INFO, "rights", "privacy-source-tree-input",
                "Privacy input looks like a source tree, not a data "
                "surface",
                f"The provided directory holds {code_files} source "
                f"files out of {len(files)} walked and no dataset, "
                "saved page, cookie/consent export or privacy-policy "
                "surface. Privacy findings on code/docs would be "
                "detector-string self-reference and absence noise, "
                "so none are headlined. Point --privacy at datasets, "
                "saved pages, cookie/consent exports or policy text, "
                "or name individual files explicitly.",
                evidence=f"code_files={code_files} "
                         f"files_walked={len(files)}",
                confidence="LIKELY",
                source=files[0][1], line_no=0)
            result = PrivacyResult(
                findings=[finding],
                summary={
                    "lines": 0, "findings": 1,
                    "by_severity": {"INFO": 1},
                    "by_kind": {"privacy-source-tree-input": 1},
                    "by_area": {"rights": 1},
                    "areas_present": [], "tier": TIER,
                    "files": len(files),
                    "code_files": code_files,
                    "source_tree_input": True,
                    "include_test_fixtures": bool(
                        include_test_fixtures),
                    "excluded_test_fixture_dirs": sorted(
                        set(excluded_fixture_dirs)),
                    "skipped_binary_files": skipped_binary,
                    "self_reference_lines_suppressed": 0,
                    "headline_findings": 1,
                    "headline_by_severity": {"INFO": 1},
                    "fixture_findings": 0,
                    "truncated": len(files) >= MAX_FILES,
                    "input_warning": (
                        "input looks like a source tree, not a "
                        "dataset/page/policy export; no privacy "
                        "findings headlined -- point --privacy at "
                        "datasets, saved pages, cookie/consent "
                        "exports or policy text"),
                },
                errors=errors,
                sources=[disp for _full, disp in files])
            return result
    lines: List[Line] = []
    sources: List[str] = []
    json_docs: List[Tuple[str, str]] = []
    self_reference_suppressed = 0
    truncated = False
    bundle_findings: List[Finding] = []
    discovery_inv: Dict[str, Any] = {}
    differential_inv: Dict[str, Any] = {}
    for path, display in files[:MAX_FILES]:
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                errors.append(f"{display}: skipped, exceeds size cap")
                continue
            with open(path, "rb") as fh:
                raw_bytes = fh.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            errors.append(f"{display}: {exc.strerror or exc}")
            continue
        if b"\x00" in raw_bytes[:8192]:
            skipped_binary += 1
            continue
        text = raw_bytes.decode("utf-8", errors="ignore")
        sources.append(display)
        # Wave 33 bundle files: corpus/baseline/current keys
        # route to discovery/differential and are stripped
        # before base line analysis, exactly as in
        # analyze_privacy.
        bundle_doc = None
        if text.lstrip()[:1] == "{":
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                parsed = None
            if isinstance(parsed, dict) and _has_bundle(parsed):
                bundle_doc = parsed
        if bundle_doc is not None:
            d_inv, diff_inv, extra, remaining = _split_bundle(
                bundle_doc)
            bundle_findings.extend(extra)
            if d_inv:
                discovery_inv = d_inv
            if diff_inv:
                differential_inv = diff_inv
            if remaining:
                json_docs.append(
                    (display, json.dumps(remaining)))
                file_lines, _ = _to_lines(remaining, display)
            else:
                file_lines = []
            lines.extend(file_lines)
            if len(lines) > MAX_LINES:
                lines = lines[:MAX_LINES]
                truncated = True
                break
            continue
        if text.lstrip()[:1] == "{":
            json_docs.append((display, text))
        file_lines, _ = _to_lines(text, display)
        suppressed = _self_reference_lines(
            display, text.splitlines())
        if suppressed:
            kept = [ln for ln in file_lines if ln[1] not in suppressed]
            self_reference_suppressed += len(file_lines) - len(kept)
            file_lines = kept
        lines.extend(file_lines)
        if len(lines) > MAX_LINES:
            lines = lines[:MAX_LINES]
            truncated = True
            break
    cf_findings, cf_summary = analyze_consent_flow_from_files(json_docs)
    result = _analyze_lines(
        lines, sources, errors,
        extra_findings=list(cf_findings) + bundle_findings,
        consent_flow_summary=cf_summary)
    if discovery_inv:
        result.summary["discovery"] = discovery_inv
    if differential_inv:
        result.summary["differential"] = differential_inv
    for finding in result.findings:
        if is_fixture_path(finding.file_path):
            finding.metadata["fixture"] = True
            finding.metadata["scope"] = "test-fixture"
    headline = [f for f in result.findings
                if not f.metadata.get("fixture")]
    result.summary["files"] = len(sources)
    result.summary["include_test_fixtures"] = bool(
        include_test_fixtures)
    result.summary["excluded_test_fixture_dirs"] = sorted(
        set(excluded_fixture_dirs))
    result.summary["skipped_binary_files"] = skipped_binary
    result.summary["self_reference_lines_suppressed"] = (
        self_reference_suppressed)
    result.summary["headline_findings"] = len(headline)
    result.summary["headline_by_severity"] = dict(Counter(
        f.severity.value for f in headline))
    result.summary["fixture_findings"] = (
        len(result.findings) - len(headline))
    result.summary["truncated"] = truncated
    code_files = sum(1 for src in sources
                     if os.path.splitext(src.lower())[1]
                     in _CODE_EXTS)
    if sources and code_files / len(sources) > 0.5:
        result.summary["input_warning"] = (
            "input looks like a source tree, not a dataset/page/"
            "policy export; documentation and detector-string "
            "mentions may self-reference -- point --privacy at "
            "datasets, saved pages, cookie/consent exports or "
            "policy text for a headline result")
    return result


class PrivacyScanner:
    """Scanner wrapper (same shape as the physical/forensics lanes)."""

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "privacy"

    @property
    def description(self) -> str:
        return ("Privacy/compliance analysis of provided datasets, "
                "pages, cookies/consent signals, retention schedules, "
                "egress/data-flow, tracker SDKs, DSAR exports, "
                "re-identification risk and GDPR/CCPA surface "
                "(observed tier, offline, PII masked); "
                "Wave 33 D4 corpus discovery over "
                "processing-system snapshots + data-activity "
                "aggregates and snapshot differential in "
                "app.privacy_diff (corpus-seeded offline, "
                "aggregates provided data never VERIFIED, "
                "no consent-flow crawl)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "privacy_paths", []) or [])
        if not paths:
            result = ScanResult(scanner_name="privacy",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_privacy_paths(
            paths,
            include_test_fixtures=bool(getattr(
                self._settings, "include_test_fixtures", False)))
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
