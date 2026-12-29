"""Privacy / compliance lane over operator-provided data.

Everything here analyses artifacts the operator already has -- provided
datasets/records/exports, saved page HTML, cookie inventories and
``Set-Cookie`` headers, consent/CMP configuration, retention policy or
config text, privacy-policy text and endpoint/link inventories.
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
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .forensics import redact_text as _forensics_redact
from .models import Finding, ScanResult, Severity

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
    r"fingerprint[_ ]?template|face[_ ]?embedding|biometric[_ ]?template)"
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
        if re.search(r"(?i)fingerprint(?:js|ing)?|canvas[_ ]?fingerprint|"
                     r"audio[_ ]?fingerprint|device[_ ]?fingerprint|"
                     r"font[_ ]?enumeration", line) and \
                not re.search(r"(?i)anti[- ]?fingerprint|"
                              r"fingerprint[_ ]?protection|"
                              r"fingerprinting\s*[:=]\s*(?:disabled|off)",
                              line):
            add(Severity.MEDIUM, "privacy-browser-fingerprinting",
                "Browser fingerprinting in provided data",
                "The provided data indicates device/browser "
                "fingerprinting, a tracking technique that consent "
                "and cookie controls do not reach.")
        if re.search(r"(?i)session[_ ]?replay|record(?:ing)?\s+(?:all\s+)?"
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
                        "datasets, pages, cookies/consent, retention "
                        "and GDPR/CCPA surface (observed tier, offline, "
                        "PII masked)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors)})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}

_AREA_MARKERS = {
    "pii": r"email|phone|ssn|aadhaar|passport|iban|card|date[_ ]of[_ ]birth",
    "cookies": r"cookie|consent|tracker|fingerprint",
    "retention": r"retention|retain|backup|soft[-_ ]delete",
    "rights": r"privacy|gdpr|ccpa|do not sell|data subject|opt[\s-]?out",
}


def _finalize(findings: List[Finding], lines: List[Line],
              sources: List[str], errors: List[str]) -> PrivacyResult:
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
    return PrivacyResult(findings=unique, summary=summary,
                         errors=errors, sources=sources)


def _analyze_lines(lines: List[Line], sources: List[str],
                   errors: List[str]) -> PrivacyResult:
    findings = (_pii_lines(lines) + _cookie_lines(lines) +
                _retention_lines(lines) + _rights_lines(lines))
    return _finalize(findings, lines, sources, errors)


def analyze_privacy(data: Any) -> PrivacyResult:
    """Analyse a provided bundle.

    Accepted shapes: raw text (dataset dump, saved HTML, policy text,
    config -- one or several sections), a JSON string, or a dict/list
    (nested keys are flattened to ``path.key = value`` lines; multiline
    string values are treated as document text).  Section keys such
    as ``records``, ``page``, ``cookies``, ``retention`` and
    ``policy`` are recognised but not required -- detectors key off
    content.  Raw personal data is never stored in the result.
    """
    lines, errors = _to_lines(data, "provided")
    return _analyze_lines(lines, ["provided"], errors)


def analyze_privacy_paths(paths: Sequence[str]) -> PrivacyResult:
    """Analyse provided files/directories (datasets, pages, policies).

    Bounded: at most MAX_FILES files, MAX_FILE_BYTES each.  Unreadable
    paths are recorded in ``errors`` rather than raising.  ``.json``
    files are parsed and flattened; everything else is read as text.
    """
    files: List[str] = []
    errors: List[str] = []
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    files.append(os.path.join(root, name))
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append(path)
        else:
            errors.append(f"{path}: not found")
    lines: List[Line] = []
    sources: List[str] = []
    for path in files[:MAX_FILES]:
        name = os.path.basename(path)
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                errors.append(f"{name}: skipped, exceeds size cap")
                continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append(f"{name}: {exc.strerror or exc}")
            continue
        sources.append(name)
        file_lines, _ = _to_lines(text, name)
        lines.extend(file_lines)
        if len(lines) > MAX_LINES:
            lines = lines[:MAX_LINES]
            break
    result = _analyze_lines(lines, sources, errors)
    result.summary["files"] = len(files[:MAX_FILES])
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
                "pages, cookies/consent, retention and GDPR/CCPA "
                "surface (observed tier, offline, PII masked)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "privacy_paths", []) or [])
        if not paths:
            result = ScanResult(scanner_name="privacy",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_privacy_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
