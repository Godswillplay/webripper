"""Email / messaging security depth over operator-provided data.

Offline, provided-data only.  Everything here analyses artifacts the
operator already has -- a provided mail-server config export, provided
DNS records, provided raw headers/messages, provided chat-platform
config/exports.  Nothing is fetched, probed or sent; no mail is ever
sent and no third party is contacted.

Depth beyond the existing lanes: SPF/DKIM/DMARC/BIMI/MTA-STS/TLS-RPT
record analysis is *delegated* to ``app.osint_defense.analyze_email_auth``
(and rewrapped into this category) rather than duplicated; this lane
adds mail-server config posture (open-relay indicators, STARTTLS
off/weak, AUTH over cleartext, VRFY/EXPN, missing MTA-STS/TLS-RPT/BIMI
signals), header analysis (Authentication-Results failures, Reply-To /
Return-Path mismatch, display-name spoofing, lookalike sender domains
via the OSINT lookalike scorer, Message-ID/Date anomalies, Received
chain gaps), BEC heuristics over provided message data, and chat
platform config (public sensitive channels, external guests, exposed
webhooks/bot tokens, retention/discovery off).

Findings are tiered ``observed`` and never ``VERIFIED``.  Deterministic
provided-data facts cap at ``LIKELY``; heuristic findings (display-name
spoofing, lookalike senders, Received gaps, BEC) cap at ``POSSIBLE``
and BEC additionally caps at LOW severity -- a language pattern is a
prompt to verify out of band, not a verdict.  Evidence is redacted:
email local parts masked, webhook URLs and bot tokens never reproduced
(host/service and counts only), message bodies never quoted.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.header import decode_header
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .forensics import redact_text as _forensics_redact
from .models import Finding, ScanResult, Severity
from .osint_defense import analyze_email_auth, normalize_domain, score_lookalike

MAX_FILES = 200
MAX_FILE_BYTES = 5_000_000
MAX_FINDINGS = 1000
MAX_MESSAGES = 500
MAX_MESSAGE_CHARS = 1_000_000
MAX_CHANNELS = 2000
MAX_LINES = 200_000
MAX_LINE_CHARS = 8192
MAX_FLATTEN_NODES = 50_000
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "email_security"
AREAS = ("mail-server", "mail-auth", "headers", "bec", "chat")

_REMEDIATION = {
    "mail-server": "Harden the mail server: reject unauthenticated relay "
                   "to non-local domains, require STARTTLS (TLS 1.2+) "
                   "with strong ciphers, allow AUTH only over TLS, "
                   "disable VRFY/EXPN, and publish MTA-STS/TLS-RPT/BIMI.",
    "mail-auth": "Fix the published mail-authentication policy and "
                 "re-check with aggregate reports before tightening "
                 "further.",
    "headers": "Treat the message as untrusted until verified out of "
               "band; check the sending infrastructure and whether "
               "DMARC enforcement would have rejected it.",
    "bec": "Verify any payment/bank-detail/gift-card request through a "
           "known out-of-band channel before acting; never rely on "
           "reply-to addresses in the message itself.",
    "chat": "Restrict external/guest access, move sensitive discussion "
            "to private channels, rotate exposed webhooks/bot tokens, "
            "and enable retention, eDiscovery and audit logging.",
}

# --------------------------------------------------------------------------
# Redaction (forensics redactor + messaging secrets)
# --------------------------------------------------------------------------

_WEBHOOK_RE = re.compile(
    r"https?://(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/"
    r"webhooks|outlook\.office\.com/webhook|[^/\s]*\.webhook\.office\.com/"
    r"webhookb2|chat\.googleapis\.com/v1/spaces)/[^\s\"'<>)\]]+", re.I)
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_SLACK_APP_TOKEN_RE = re.compile(r"\bxapp-[A-Za-z0-9-]{10,}\b")
_TELEGRAM_TOKEN_RE = re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b")
_DISCORD_TOKEN_RE = re.compile(
    r"\b(?:mfa\.[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\."
    r"[A-Za-z0-9_-]{27,})\b")
_INVITE_RE = re.compile(
    r"https?://(?:discord\.gg|discord\.com/invite|t\.me|telegram\.me|"
    r"join\.slack\.com)/[^\s\"'<>)\]]+", re.I)
_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:password|passwd|pwd|passphrase|secret|"
    r"token|api[_-]?key)[\"']?)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Redact messaging secrets/PII from a snippet and bound its length."""
    text = str(value or "")[:65536]
    text = _WEBHOOK_RE.sub("[redacted-webhook-url]", text)
    text = _INVITE_RE.sub("[redacted-invite-link]", text)
    text = _SLACK_TOKEN_RE.sub("[redacted-slack-token]", text)
    text = _SLACK_APP_TOKEN_RE.sub("[redacted-slack-token]", text)
    text = _TELEGRAM_TOKEN_RE.sub("[redacted-telegram-token]", text)
    text = _DISCORD_TOKEN_RE.sub("[redacted-discord-token]", text)
    text = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]",
                             text)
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


def _finding(sev: Severity, area: str, kind: str, title: str,
             description: str, *, evidence: str = "",
             confidence: str = "LIKELY", source: str = "",
             heuristic: bool = False, **meta: Any) -> Finding:
    if confidence == "VERIFIED":      # provided data alone never verifies
        confidence = "LIKELY"
    if heuristic and confidence not in ("POSSIBLE", "INFO"):
        confidence = "POSSIBLE"       # heuristics cap low
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind, "area": area,
                                "source": source}
    metadata.update(_clean_meta(meta))
    return Finding(severity=sev, category=CATEGORY, title=title[:200],
                   description=description[:600],
                   evidence=redact_text(evidence), file_path=source[:300],
                   confidence=confidence, metadata=metadata, tier=TIER,
                   remediation=_REMEDIATION.get(area, ""))


# --------------------------------------------------------------------------
# Input normalisation: text / dict / list -> bounded key=value lines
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


def _to_lines(data: Any, source: str) -> List[Line]:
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
    lines: List[Line] = []
    for idx, line in enumerate(raw[:MAX_LINES], start=1):
        text = str(line)[:MAX_LINE_CHARS].rstrip()
        if text.strip() and not text.lstrip().startswith(("#", ";")):
            lines.append((source, idx, text))
    return lines


_OFF = r"(?:disabled|off|false|no|none|not set|unset|not configured|never|0)"
_ON = r"(?:enabled|on|true|yes|allowed|required|1)"


def _key_off(line: str, key_pattern: str) -> bool:
    return bool(re.search(
        rf"(?i){key_pattern}\s*(?:[:=]|is|was)?\s*{_OFF}\b", line))


def _key_on(line: str, key_pattern: str) -> bool:
    return bool(re.search(
        rf"(?i){key_pattern}\s*(?:[:=]|is|was)?\s*{_ON}\b", line))


def _value_after(line: str) -> str:
    m = re.search(r"[:=]\s*(.+)$", line)
    return m.group(1).strip().strip("\"'") if m else ""


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("kind"), f.file_path, f.title, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# 1. Mail-server config posture
# --------------------------------------------------------------------------

_WEAK_PROTOCOLS = ("sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1",
                   "tls1.0", "tls1.1")
_WEAK_CIPHERS = ("export", "null", "anull", "enull", "rc4", "des", "3des",
                 "md5", "adh", "aecdh", "low", "exp")
_PLACEHOLDERS = {"", "none", "redacted", "[redacted]", "***", "set",
                 "configured", "required", "policy", "true", "false",
                 "yes", "no", "on", "off", "example", "changeme"}


def _tokens(value: str) -> List[str]:
    return [t.strip().lower() for t in re.split(r"[\s,:;]+", value) if t.strip()]


def analyze_mail_server_config(data: Any, *, source: str = "provided"
                               ) -> List[Finding]:
    """Posture of a provided mail-server config (dict or config text).

    Absence signals (MTA-STS/TLS-RPT/BIMI) fire only when the provided
    config explicitly says they are off/absent -- a partial export that
    never mentions them makes no claim.
    """
    lines = _to_lines(data, source)
    area = "mail-server"
    findings: List[Finding] = []
    doc = "\n".join(t for _, _, t in lines)
    low = doc.lower()

    def add(sev, kind, title, desc, evidence="", **meta):
        findings.append(_finding(sev, area, kind, title, desc,
                                 evidence=evidence, source=source, **meta))

    # --- open relay indicators
    relay_reasons: List[str] = []
    for _, _, line in lines:
        ll = line.lower()
        if _key_on(line, r"open[_ -]?relay"):
            relay_reasons.append("open_relay explicitly enabled")
        if re.search(r"(?i)\bmynetworks\s*[:=]", line) and (
                "0.0.0.0/0" in line or "[::]/0" in line or
                re.search(r"[:=]\s*(\*|all|any|0\.0\.0\.0)\s*$", line)):
            relay_reasons.append("mynetworks covers the whole internet")
        if re.search(r"(?i)\brelay[_ -]?domains?\s*[:=]\s*(\*|all|any)\b",
                     line):
            relay_reasons.append("relay_domains allows all domains")
        if re.search(r"(?i)smtpd_(?:relay|recipient)_restrictions\s*[:=]",
                     line):
            toks = _tokens(_value_after(line))
            if "permit" in toks:
                relay_reasons.append(
                    "bare 'permit' in smtpd restrictions accepts any "
                    "recipient")
        if _key_on(line, r"allow[_ -]?(?:unauthenticated[_ -]?)?relay"):
            relay_reasons.append("unauthenticated relay allowed")
        if re.search(r"(?i)\baccept_unresolvable_domains\b", ll) and \
                not _key_off(line, r"accept_unresolvable_domains"):
            relay_reasons.append("accept_unresolvable_domains set")
    if relay_reasons:
        add(Severity.HIGH, "mail-open-relay",
            "Open-relay indicators in provided mail config",
            "Provided config indicates the server may relay mail for "
            "unauthenticated third parties (" +
            "; ".join(sorted(set(relay_reasons))) +
            "), enabling spam/phishing abuse and blocklisting. "
            "Confirm against the live server; nothing was probed.",
            evidence="; ".join(sorted(set(relay_reasons))),
            reasons=sorted(set(relay_reasons)))

    # --- STARTTLS off / weak
    starttls_off = any(
        _key_off(line, r"(?:starttls|smtpd_use_tls|smtp_use_tls|"
                       r"smtpd_tls_security_level|smtp_tls_security_level|"
                       r"tls[_ -]?enabled|require[_ -]?tls)")
        for _, _, line in lines)
    if starttls_off:
        add(Severity.HIGH, "mail-starttls-disabled",
            "STARTTLS disabled / TLS security level none in provided "
            "mail config",
            "Inbound/outbound mail can be forced to cleartext, exposing "
            "message content and credentials to network observers and "
            "downgrade attacks.",
            evidence="starttls/tls_security_level off in provided config")

    weak_protos: List[str] = []
    weak_ciphers: List[str] = []
    for _, _, line in lines:
        ll = line.lower()
        if "protocol" in ll or "ssl_version" in ll or "tls_version" in ll:
            for tok in _tokens(_value_after(line)):
                clean = tok.lstrip("!-+")
                negated = tok.startswith(("!", "-"))
                if not negated and clean in _WEAK_PROTOCOLS:
                    weak_protos.append(clean)
        if "cipher" in ll:
            for tok in _tokens(_value_after(line)):
                clean = tok.lstrip("!-+@")
                negated = tok.startswith(("!", "-"))
                if not negated and clean in _WEAK_CIPHERS:
                    weak_ciphers.append(clean)
    if weak_protos:
        add(Severity.MEDIUM, "mail-weak-tls-protocol",
            "Weak TLS protocol versions allowed in provided mail config",
            "Provided config permits obsolete protocol version(s) " +
            ", ".join(sorted(set(weak_protos))) +
            " for SMTP TLS; require TLS 1.2 or newer.",
            evidence="weak protocols: " +
                     ", ".join(sorted(set(weak_protos))),
            protocols=sorted(set(weak_protos)))
    if weak_ciphers:
        add(Severity.MEDIUM, "mail-weak-tls-cipher",
            "Weak TLS ciphers allowed in provided mail config",
            "Provided cipher list permits weak suite(s) " +
            ", ".join(sorted(set(weak_ciphers))) +
            " (export/null/RC4/DES/MD5-class); restrict to strong "
            "forward-secret suites.",
            evidence="weak ciphers: " +
                     ", ".join(sorted(set(weak_ciphers))),
            ciphers=sorted(set(weak_ciphers)))

    cert_expired = any(_key_on(line, r"(?:tls[_ -]?)?cert(?:ificate)?"
                                     r"[_ -]?expired")
                       for _, _, line in lines)
    cert_self_signed = any(_key_on(line, r"(?:tls[_ -]?)?cert(?:ificate)?"
                                         r"[_ -]?self[_ -]?signed")
                           for _, _, line in lines)
    if cert_expired:
        add(Severity.MEDIUM, "mail-tls-cert-expired",
            "Mail TLS certificate marked expired in provided config",
            "Senders enforcing MTA-STS/DANE will defer or reject mail; "
            "others may fall back to cleartext.",
            evidence="certificate_expired=true in provided config")
    if cert_self_signed:
        add(Severity.LOW, "mail-tls-cert-self-signed",
            "Mail TLS certificate self-signed in provided config",
            "Self-signed MX certificates cannot be validated by senders "
            "and break MTA-STS/DANE enforcement.",
            evidence="certificate_self_signed=true in provided config")

    # --- AUTH over cleartext
    auth_enabled = any(
        _key_on(line, r"(?:smtpd_sasl_auth_enable|sasl[_ -]?auth|"
                      r"smtp[_ -]?auth(?:entication)?|auth[_ -]?enabled)")
        for _, _, line in lines)
    plaintext_mechs = bool(re.search(
        r"(?i)(?:auth[_ -]?mechanisms?|smtpd_sasl.*mechanisms?|"
        r"mechanisms?)\s*[:=][^\n]*\b(PLAIN|LOGIN)\b", doc))
    tls_auth_only_off = any(
        _key_off(line, r"smtpd_tls_auth_only") for _, _, line in lines)
    plaintext_auth_allowed = any(
        _key_off(line, r"disable_plaintext_auth") or
        _key_on(line, r"(?:allow[_ -]?cleartext[_ -]?auth|"
                      r"(?<![\w-])plaintext[_ -]?auth|"
                      r"auth[_ -]?allow[_ -]?cleartext)")
        for _, _, line in lines)
    cleartext_ports = bool(re.search(
        r"(?i)\b(?:imap|pop3)[^\n]{0,60}\b(?:143|110)\b[^\n]{0,60}"
        r"(?:plaintext|cleartext|no[_ -]?ssl|ssl\s*[:=]\s*(?:no|false|off))",
        doc))
    if (auth_enabled or plaintext_mechs) and (
            tls_auth_only_off or plaintext_auth_allowed or starttls_off):
        reasons = []
        if tls_auth_only_off:
            reasons.append("smtpd_tls_auth_only=no")
        if plaintext_auth_allowed:
            reasons.append("plaintext auth allowed "
                           "(disable_plaintext_auth=no or equivalent)")
        if starttls_off:
            reasons.append("STARTTLS off while AUTH is enabled")
        if plaintext_mechs:
            reasons.append("PLAIN/LOGIN mechanisms offered")
        add(Severity.HIGH, "mail-auth-cleartext",
            "SMTP AUTH available over cleartext in provided config",
            "Credentials can be captured by a network observer or "
            "downgrade (" + "; ".join(reasons) +
            "). Offer AUTH only after STARTTLS (smtpd_tls_auth_only=yes, "
            "disable_plaintext_auth=yes).",
            evidence="; ".join(reasons), reasons=reasons)
    if cleartext_ports:
        add(Severity.MEDIUM, "mail-cleartext-mailbox-protocol",
            "Cleartext IMAP/POP3 with plaintext auth in provided config",
            "Mailbox access on 143/110 without TLS exposes credentials "
            "and mail content; require implicit TLS (993/995) or "
            "STARTTLS before AUTH.",
            evidence="imap/pop3 cleartext port with plaintext auth")

    # --- VRFY / EXPN user enumeration
    vrfy_on = any(
        _key_on(line, r"vrfy(?:[_ -]?enabled)?") or
        _key_off(line, r"disable_vrfy_command")
        for _, _, line in lines)
    expn_on = any(
        _key_on(line, r"expn(?:[_ -]?enabled)?") or
        _key_off(line, r"disable_expn_command")
        for _, _, line in lines)
    if vrfy_on or expn_on:
        which = [n for n, on in (("VRFY", vrfy_on), ("EXPN", expn_on)) if on]
        add(Severity.LOW, "mail-vrfy-expn-enabled",
            f"{'/'.join(which)} enabled in provided mail config",
            "VRFY/EXPN let unauthenticated senders enumerate valid "
            "mailboxes and list membership.",
            evidence="enabled: " + ", ".join(which), commands=which)

    # --- banner version disclosure
    if re.search(r"(?i)smtpd_banner\s*[:=][^\n]*(\$mail_version|\d+\.\d+)",
                 doc):
        add(Severity.LOW, "mail-banner-version-disclosure",
            "SMTP banner discloses server version in provided config",
            "Version banners help attackers match known vulnerabilities; "
            "use a generic banner.",
            evidence="smtpd_banner contains version token")

    # --- DKIM signing posture from config (record depth is delegated)
    for _, _, line in lines:
        m = re.search(r"(?i)dkim[_ -]?(?:key[_ -]?)?(?:bits|size|length)"
                      r"\s*[:=]\s*(\d{3,5})", line)
        if m and int(m.group(1)) < 2048:
            add(Severity.MEDIUM, "mail-dkim-weak-key-config",
                f"DKIM key size {m.group(1)} bits in provided config",
                "Short RSA DKIM keys can be factored, enabling forged "
                "signatures; rotate to at least 2048 bits.",
                evidence=f"dkim key_bits={m.group(1)}",
                key_bits=int(m.group(1)))
        if _key_off(line, r"dkim[_ -]?(?:signing|enabled)"):
            add(Severity.MEDIUM, "mail-dkim-signing-disabled",
                "DKIM signing disabled in provided mail config",
                "Outbound mail is not DKIM-signed, weakening DMARC "
                "alignment and deliverability.",
                evidence="dkim signing off in provided config")
        sel = re.search(r"(?i)dkim[_ -]?selector\s*[:=]\s*([A-Za-z0-9_-]+)",
                        line)
        if sel and sel.group(1).lower() in ("test", "testing", "default"):
            add(Severity.LOW, "mail-dkim-selector-weak",
                f"DKIM selector '{sel.group(1)}' in provided config",
                "Predictable/test selectors invite confusion and stale "
                "key reuse; use dated, rotatable selectors.",
                evidence=f"selector={sel.group(1)}",
                selector=sel.group(1))

    # --- explicit missing transport/brand signals
    for key, kind, label, desc in (
            (r"mta[_ -]?sts", "mail-mta-sts-missing-signal", "MTA-STS",
             "Senders get no policy requiring TLS to your MX, leaving "
             "inbound mail open to downgrade/MITM."),
            (r"tls[_ -]?rpt", "mail-tls-rpt-missing-signal", "TLS-RPT",
             "SMTP TLS failures stay invisible without a reporting "
             "address."),
            (r"bimi", "mail-bimi-missing-signal", "BIMI",
             "Mail clients cannot show a verified logo, weakening a "
             "visual anti-impersonation cue.")):
        if any(_key_off(line, key) for _, _, line in lines):
            add(Severity.LOW, kind,
                f"{label} explicitly absent/off in provided mail config",
                desc, evidence=f"{label} off/absent in provided config")
    return _dedupe(findings)


# --------------------------------------------------------------------------
# 2. Header analysis + BEC over provided messages
# --------------------------------------------------------------------------

_FREE_MAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
              "proton.me", "protonmail.com", "icloud.com", "aol.com",
              "gmx.com", "mail.com", "yandex.com", "freemail.example"}
_EXEC_TERMS = ("chief executive", "ceo", "chief financial", "cfo",
               "chief operating", "coo", "chief information", "cio",
               "president", "founder", "managing director", "director",
               "vice president", "head of finance", "finance director")
_SINGLETONS = ("from", "message-id", "date", "subject", "sender")


def _decode(value: str) -> str:
    try:
        parts = decode_header(str(value or ""))
        out = []
        for chunk, charset in parts:
            if isinstance(chunk, bytes):
                out.append(chunk.decode(charset or "utf-8",
                                        errors="replace"))
            else:
                out.append(str(chunk))
        return " ".join(out).strip()
    except Exception:
        return str(value or "").strip()


def _parse_message(data: Any) -> Dict[str, Any]:
    """Normalise a provided message -> {headers: {name: [values]}, body,
    subject, from, reply_to} (no network, bounded)."""
    headers: Dict[str, List[str]] = {}
    body = ""
    if isinstance(data, dict):
        raw_headers = data.get("headers") or {}
        if isinstance(raw_headers, dict):
            for name, value in list(raw_headers.items())[:200]:
                values = value if isinstance(value, (list, tuple)) \
                    else [value]
                headers[str(name).strip().lower()] = [
                    _decode(str(v))[:4000] for v in values[:20]]
        elif isinstance(raw_headers, str):
            parsed = _parse_message(raw_headers)
            headers, body = parsed["headers"], parsed["body"]
        for key, header in (("from", "from"), ("sender", "from"),
                            ("reply_to", "reply-to"),
                            ("subject", "subject"), ("date", "date"),
                            ("message_id", "message-id"),
                            ("return_path", "return-path")):
            if data.get(key) and header not in headers:
                headers[header] = [_decode(str(data[key]))[:4000]]
        body = str(data.get("body") or data.get("text") or
                   data.get("content") or body or "")
        if data.get("raw") or data.get("eml") or data.get("message"):
            parsed = _parse_message(str(data.get("raw") or data.get("eml")
                                        or data.get("message"))[:MAX_MESSAGE_CHARS])
            for name, values in parsed["headers"].items():
                headers.setdefault(name, values)
            body = body or parsed["body"]
    elif isinstance(data, str):
        text = data[:MAX_MESSAGE_CHARS]
        head, sep, rest = text.partition("\n\n")
        if not sep:
            head, sep, rest = text.partition("\r\n\r\n")
        if not re.search(r"(?im)^(from|subject|received|date|to)\s*:", head):
            body = text
        else:
            body = rest
            current: Optional[str] = None
            for raw_line in head.splitlines():
                if raw_line[:1] in (" ", "\t") and current:
                    headers[current][-1] += " " + raw_line.strip()
                    continue
                if ":" not in raw_line:
                    current = None
                    continue
                name, _, value = raw_line.partition(":")
                current = name.strip().lower()
                headers.setdefault(current, []).append(
                    _decode(value.strip())[:4000])
    return {"headers": headers, "body": body[:MAX_MESSAGE_CHARS]}


def _first(headers: Dict[str, List[str]], name: str) -> str:
    values = headers.get(name) or []
    return values[0] if values else ""


def _addr_domain(address: str) -> str:
    _, addr = parseaddr(address or "")
    if "@" not in addr:
        m = re.search(r"[\w.+-]+@([\w.-]+\.[A-Za-z]{2,})", address or "")
        return normalize_domain(m.group(1)) if m else ""
    return normalize_domain(addr.rsplit("@", 1)[1])


def _is_owned(domain: str, owned: Sequence[str]) -> bool:
    return bool(domain) and any(
        domain == d or domain.endswith("." + d) for d in owned if d)


def _related(a: str, b: str) -> bool:
    return bool(a and b) and (a == b or a.endswith("." + b)
                              or b.endswith("." + a))


def _parse_date(value: str) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def analyze_message_headers(data: Any, *,
                            owned_domains: Sequence[str] = (),
                            executives: Sequence[str] = (),
                            source: str = "provided") -> List[Finding]:
    msg = _parse_message(data)
    return _header_findings(msg, owned_domains, executives, source)


def _header_findings(msg: Dict[str, Any], owned_domains: Sequence[str],
                     executives: Sequence[str], source: str
                     ) -> List[Finding]:
    headers = msg["headers"]
    owned = [n for n in (normalize_domain(d)
             for d in list(owned_domains or [])[:100]) if n]
    area = "headers"
    findings: List[Finding] = []

    def add(sev, kind, title, desc, evidence="", confidence="LIKELY",
            heuristic=False, **meta):
        findings.append(_finding(sev, area, kind, title, desc,
                                 evidence=evidence, source=source,
                                 confidence=confidence,
                                 heuristic=heuristic, **meta))

    if not headers:
        return findings
    from_raw = _first(headers, "from")
    display, from_addr = parseaddr(from_raw)
    display = _decode(display)
    from_domain = _addr_domain(from_raw)

    # duplicate singleton headers
    dupes = [name for name in _SINGLETONS
             if len(headers.get(name) or []) > 1]
    if dupes:
        add(Severity.MEDIUM, "header-duplicate-singleton",
            "Duplicate singleton header(s): " + ", ".join(dupes),
            "Multiple From/Message-ID/Date/Subject headers confuse "
            "filters and clients about which identity to trust -- a "
            "classic spoofing/filter-evasion construction.",
            evidence="duplicated: " + ", ".join(dupes), headers=dupes)
    if len(getaddresses([from_raw])) > 1:
        add(Severity.MEDIUM, "header-duplicate-singleton",
            "Multiple addresses in From header",
            "A From header naming several senders breaks DMARC "
            "alignment assumptions and client display.",
            evidence=f"from-domain={from_domain}")

    # Authentication-Results
    auth_results = " ; ".join(headers.get("authentication-results") or [])
    if auth_results:
        failures = []
        for mech in ("spf", "dkim", "dmarc", "compauth"):
            for m in re.finditer(rf"(?i)\b{mech}\s*=\s*([a-z]+)",
                                 auth_results):
                if m.group(1).lower() in ("fail", "softfail", "none",
                                          "neutral", "permerror",
                                          "temperror"):
                    failures.append(f"{mech}={m.group(1).lower()}")
        if failures:
            hard = any(f.endswith("=fail") for f in failures)
            add(Severity.MEDIUM if hard else Severity.LOW,
                "header-auth-results-failure",
                "Authentication-Results failure(s): " +
                ", ".join(sorted(set(failures))),
                "The receiving system recorded authentication failures "
                "for this message; delivered anyway, it should be "
                "treated as untrusted.",
                evidence="auth-results: " +
                         ", ".join(sorted(set(failures))) +
                         f" from-domain={from_domain}",
                failures=sorted(set(failures)))
    elif not headers.get("dkim-signature"):
        add(Severity.LOW, "header-missing-auth-results",
            "No Authentication-Results or DKIM-Signature in provided "
            "headers",
            "Nothing in the provided headers shows SPF/DKIM/DMARC was "
            "checked; sender identity is unverified in this artifact "
            "(internal mail can legitimately look like this).",
            evidence=f"from-domain={from_domain}",
            confidence="POSSIBLE", heuristic=True)

    # Reply-To / Return-Path / Sender mismatch
    reply_domain = _addr_domain(_first(headers, "reply-to"))
    if reply_domain and from_domain and not _related(reply_domain,
                                                     from_domain):
        add(Severity.MEDIUM, "header-reply-to-mismatch",
            "Reply-To domain differs from From domain",
            f"Replies go to {reply_domain}, not the From domain "
            f"{from_domain} -- the standard BEC/phishing redirect. "
            "Legitimate list/helpdesk mail can do this; verify before "
            "replying with anything sensitive.",
            evidence=f"from-domain={from_domain} "
                     f"reply-to-domain={reply_domain}",
            confidence="POSSIBLE", heuristic=True,
            from_domain=from_domain, reply_to_domain=reply_domain)
    return_domain = _addr_domain(_first(headers, "return-path"))
    if return_domain and from_domain and not _related(return_domain,
                                                       from_domain):
        add(Severity.LOW, "header-return-path-mismatch",
            "Return-Path domain differs from From domain",
            f"Bounces go to {return_domain} while the message claims "
            f"to be from {from_domain}; common for bulk senders, but "
            "also for spoofed mail.",
            evidence=f"from-domain={from_domain} "
                     f"return-path-domain={return_domain}",
            confidence="POSSIBLE", heuristic=True,
            from_domain=from_domain, return_path_domain=return_domain)
    sender_domain = _addr_domain(_first(headers, "sender"))
    if sender_domain and from_domain and not _related(sender_domain,
                                                       from_domain):
        add(Severity.LOW, "header-sender-mismatch",
            "Sender domain differs from From domain",
            f"Sender is {sender_domain}, From is {from_domain}.",
            evidence=f"from-domain={from_domain} "
                     f"sender-domain={sender_domain}",
            confidence="POSSIBLE", heuristic=True)

    # display-name spoofing
    display_emails = re.findall(r"[\w.+-]+@([\w.-]+\.[A-Za-z]{2,})",
                                display)
    spoof_reasons = []
    for dom in display_emails:
        if not _related(normalize_domain(dom), from_domain):
            spoof_reasons.append(
                "display name embeds an address at " +
                normalize_domain(dom))
    display_low = display.lower()
    if owned and not _is_owned(from_domain, owned):
        for dom in owned:
            brand = dom.split(".")[0]
            if brand and (dom in display_low or
                          re.search(rf"\b{re.escape(brand)}\b", display_low)):
                spoof_reasons.append(
                    f"display name claims owned brand/domain {dom}")
                break
        exec_hit = next((t for t in _EXEC_TERMS if t in display_low), "")
        exec_name_hit = next((str(e) for e in executives
                              if str(e).strip().lower() in display_low
                              and str(e).strip()), "")
        if exec_hit:
            spoof_reasons.append(
                f"executive title '{exec_hit}' in display name from "
                "non-owned domain")
        if exec_name_hit:
            spoof_reasons.append(
                "display name matches a known executive from a "
                "non-owned domain")
    if spoof_reasons:
        add(Severity.MEDIUM, "header-display-name-spoofing",
            "Display-name spoofing indicators",
            "The visible sender name does not match the actual sending "
            "domain (" + "; ".join(spoof_reasons) +
            "); most clients show the name, not the address.",
            evidence=f"from-domain={from_domain} reasons=" +
                     "; ".join(spoof_reasons),
            confidence="POSSIBLE", heuristic=True,
            reasons=spoof_reasons, from_domain=from_domain)

    # lookalike sender domain (reuse OSINT scorer)
    if owned and from_domain and not _is_owned(from_domain, owned):
        best = None
        for dom in owned:
            hit = score_lookalike(dom, from_domain)
            if best is None or hit["score"] > best["score"]:
                best = hit
        if best and best["score"] >= 40:
            add(Severity.MEDIUM, "header-lookalike-sender-domain",
                f"Sender domain {from_domain} resembles owned "
                f"{best['owned']} (score {best['score']})",
                "Lookalike sender domain: " +
                "; ".join(best["reasons"]) +
                ". Registration/content not checked (offline).",
                evidence=f"from-domain={from_domain} "
                         f"owned={best['owned']} score={best['score']}",
                confidence="POSSIBLE", heuristic=True,
                score=best["score"], reasons=best["reasons"])

    # DKIM signing domain vs From
    dkim_sig = _first(headers, "dkim-signature")
    if dkim_sig:
        m = re.search(r"(?i)(?:^|;)\s*d\s*=\s*([^;\s]+)", dkim_sig)
        if m:
            d_domain = normalize_domain(m.group(1))
            if d_domain and from_domain and not _related(d_domain,
                                                          from_domain):
                add(Severity.LOW, "header-dkim-domain-mismatch",
                    "DKIM signing domain differs from From domain",
                    f"Signed by {d_domain}, From is {from_domain}; "
                    "third-party signing is legitimate for some "
                    "senders but gives no DMARC alignment for the "
                    "From domain by itself.",
                    evidence=f"dkim-d={d_domain} from-domain={from_domain}",
                    confidence="POSSIBLE", heuristic=True)

    # Message-ID
    message_ids = headers.get("message-id") or []
    if not message_ids:
        add(Severity.LOW, "header-missing-message-id",
            "No Message-ID header in provided message",
            "Legitimate MTAs add a Message-ID; its absence is common "
            "in hand-crafted/spoofed mail and breaks threading and "
            "deduplication.",
            evidence=f"from-domain={from_domain}",
            confidence="POSSIBLE", heuristic=True)
    else:
        for mid in message_ids[:5]:
            if not re.fullmatch(r"<[^<>\s]+@[^<>\s]+>", mid.strip()):
                add(Severity.LOW, "header-message-id-anomaly",
                    "Malformed Message-ID header",
                    "Message-ID is not of the form <unique@domain>; "
                    "hand-crafted mail often gets this wrong.",
                    evidence="message-id malformed (value withheld)",
                    confidence="POSSIBLE", heuristic=True)
                break

    # Date anomalies
    received_dates = []
    for received in list(headers.get("received") or [])[:100]:
        if ";" in received:
            dt = _parse_date(received.rsplit(";", 1)[1].strip())
            if dt:
                received_dates.append(dt)
    date_raw = _first(headers, "date")
    date_dt = _parse_date(date_raw)
    if not date_raw:
        add(Severity.LOW, "header-date-anomaly",
            "No Date header in provided message",
            "Missing Date is unusual for legitimate MTAs and common "
            "in crafted mail.",
            evidence=f"from-domain={from_domain}",
            confidence="POSSIBLE", heuristic=True)
    elif date_dt is None:
        add(Severity.LOW, "header-date-anomaly",
            "Unparseable Date header",
            "The Date header does not parse as an RFC 5322 date.",
            evidence="date header unparseable (value withheld)",
            confidence="POSSIBLE", heuristic=True)
    elif received_dates:
        latest = max(received_dates)
        skew_hours = abs((date_dt - latest).total_seconds()) / 3600
        if skew_hours > 48:
            add(Severity.LOW, "header-date-anomaly",
                "Date header far from Received timestamps",
                f"Date differs from the newest Received hop by "
                f"~{int(skew_hours)} hours; clock skew explains "
                "minutes, not days -- crafted/backdated mail is a "
                "common cause.",
                evidence=f"skew-hours={int(skew_hours)}",
                confidence="POSSIBLE", heuristic=True,
                skew_hours=int(skew_hours))

    # Received chain gaps
    received = headers.get("received") or []
    gap_reasons = []
    if not received and from_domain and owned and \
            not _is_owned(from_domain, owned):
        gap_reasons.append("no Received headers for an external sender")
    if len(received_dates) >= 2:
        # headers are newest-first: timestamps should not increase
        # as we walk down the chain (beyond small clock skew)
        for newer, older in zip(received_dates, received_dates[1:]):
            if (older - newer).total_seconds() > 3600:
                gap_reasons.append(
                    "Received timestamps out of order (older hop dated "
                    "after newer hop)")
                break
        span_hours = (max(received_dates) -
                      min(received_dates)).total_seconds() / 3600
        if span_hours > 72:
            gap_reasons.append(
                f"Received chain spans ~{int(span_hours)} hours")
    if any(re.search(r"(?i)\bfrom\s+unknown\b", r) for r in received):
        gap_reasons.append("Received hop from 'unknown' host")
    if gap_reasons:
        add(Severity.LOW, "header-received-chain-gap",
            "Received chain anomalies",
            "; ".join(gap_reasons) +
            ". Forged or stripped Received headers are common in "
            "spoofed mail; legitimate forwarding can also distort "
            "the chain.",
            evidence="; ".join(gap_reasons) +
                     f" hops={len(received)}",
            confidence="POSSIBLE", heuristic=True,
            reasons=gap_reasons, hops=len(received))
    return _dedupe(findings)


# --- BEC heuristics ---------------------------------------------------------

_BEC_SIGNALS: Dict[str, Tuple[str, ...]] = {
    "urgency": ("urgent", "urgently", "asap", "right away",
                "immediately", "as soon as possible", "time-sensitive",
                "time sensitive", "end of day", "today only",
                "before close of business", "quickly please"),
    "payment": ("wire transfer", "bank account", "gift card",
                "gift cards", "direct deposit", "payroll", "invoice",
                "routing number", "account number", "payment details",
                "bank details", "transfer the funds", "send payment",
                "process a payment", "process the payment", "bitcoin",
                "crypto", "vendor payment", "new account details",
                "change of bank", "updated bank"),
    "secrecy": ("confidential", "do not tell", "don't tell",
                "keep this between us", "keep it between us",
                "between you and me", "discreet", "do not call",
                "don't call", "only email", "secret", "do not discuss",
                "don't discuss", "off the record"),
    "channel-shift": ("are you available", "i am in a meeting",
                      "i'm in a meeting", "in a meeting",
                      "can't talk", "cannot talk", "text me",
                      "whatsapp", "personal email", "reply to this email",
                      "email me back"),
}
_BEC_ACTIONS = ("gift card", "gift cards", "wire transfer",
                "direct deposit", "bank account", "bank details",
                "routing number", "bitcoin", "crypto")


def analyze_bec(data: Any, *, owned_domains: Sequence[str] = (),
                executives: Sequence[str] = (),
                source: str = "provided") -> List[Finding]:
    """BEC language/impersonation heuristics over one provided message.

    Fires only on combinations: a payment/bank/gift-card ask plus
    urgency or secrecy plus a sender/impersonation anomaly.  Capped at
    LOW severity / POSSIBLE confidence; body text is never quoted.
    """
    msg = _parse_message(data)
    return _bec_findings(msg, owned_domains, executives, source)


def _bec_findings(msg: Dict[str, Any], owned_domains: Sequence[str],
                  executives: Sequence[str], source: str
                  ) -> List[Finding]:
    headers = msg["headers"]
    owned = [n for n in (normalize_domain(d)
             for d in list(owned_domains or [])[:100]) if n]
    subject = _first(headers, "subject")
    body = msg["body"]
    text = f"{subject}\n{body}".lower()[:200_000]
    if not text.strip():
        return []
    from_raw = _first(headers, "from")
    display, _ = parseaddr(from_raw)
    display = _decode(display)
    from_domain = _addr_domain(from_raw)
    reply_domain = _addr_domain(_first(headers, "reply-to"))

    groups: Dict[str, List[str]] = {}
    for group, phrases in _BEC_SIGNALS.items():
        hits = [p for p in phrases if p in text]
        if hits:
            groups[group] = hits[:4]

    impersonation = []
    sender_external = bool(from_domain) and bool(owned) and \
        not _is_owned(from_domain, owned)
    if sender_external:
        impersonation.append(f"sender outside owned domains "
                             f"({from_domain})")
    if from_domain in _FREE_MAIL:
        impersonation.append("free-mail sender domain")
    if reply_domain and from_domain and not _related(reply_domain,
                                                      from_domain):
        impersonation.append("Reply-To redirects to another domain")
    display_low = display.lower()
    exec_hit = next((t for t in _EXEC_TERMS if t in display_low or
                     t in text[-2000:]), "")
    if exec_hit and (sender_external or from_domain in _FREE_MAIL):
        impersonation.append(f"executive claim ('{exec_hit}') from "
                             "non-owned sender")
    for name in list(executives or [])[:1000]:
        if str(name).strip() and str(name).strip().lower() in display_low \
                and sender_external:
            impersonation.append("display name matches known executive "
                                 "from non-owned domain")
            break
    if impersonation:
        groups["impersonation"] = impersonation[:4]

    payment = "payment" in groups
    pressure = "urgency" in groups or "secrecy" in groups
    if not (payment and pressure and len(groups) >= 3):
        return []
    strong_action = any(a in text for a in _BEC_ACTIONS)
    signal_names = sorted(groups)
    return [_finding(
        Severity.LOW, "bec", "bec-indicators",
        "BEC indicators in provided message (" +
        ", ".join(signal_names) + ")",
        "Provided message combines a payment/bank/gift-card ask with "
        + ", ".join(signal_names) +
        " signals. Heuristic only -- legitimate urgent payments exist; "
        "verify out of band before acting. Body text withheld.",
        evidence="signals=" + ",".join(signal_names) +
                 f" from-domain={from_domain or '(unknown)'} "
                 f"strong-action={strong_action}",
        source=source, confidence="POSSIBLE", heuristic=True,
        signals=signal_names, from_domain=from_domain,
        strong_action=strong_action)]


def analyze_message(data: Any, *, owned_domains: Sequence[str] = (),
                    executives: Sequence[str] = (),
                    source: str = "provided") -> List[Finding]:
    """Header analysis + BEC heuristics for one provided message."""
    msg = _parse_message(data)
    return _dedupe(
        _header_findings(msg, owned_domains, executives, source) +
        _bec_findings(msg, owned_domains, executives, source))


# --------------------------------------------------------------------------
# 3. Chat platform config
# --------------------------------------------------------------------------

_SENSITIVE_CHANNEL_WORDS = (
    "password", "credential", "secret", "token", "finance", "payroll",
    "bank", "legal", "contract", "hr-", "human-resources", "salary",
    "incident", "customer-data", "pii", "security", "admin", "vault",
    "keys", "confidential", "internal-only", "exec", "board")
_WEBHOOK_HOSTS = ("hooks.slack.com", "discord.com/api/webhooks",
                  "discordapp.com/api/webhooks", "outlook.office.com",
                  "webhook.office.com", "chat.googleapis.com")


def _iter_dicts(data: Any, budget: List[int]) -> List[Dict[str, Any]]:
    """All dicts in a nested structure (iterative, budgeted, depth-capped)."""
    out: List[Dict[str, Any]] = []
    stack: List[Tuple[Any, int]] = [(data, 0)]
    while stack and budget[0] > 0:
        node, depth = stack.pop()
        budget[0] -= 1
        if depth > 64:
            continue
        if isinstance(node, dict):
            out.append(node)
            stack.extend((v, depth + 1)
                         for v in reversed(list(node.values())[:2000]))
        elif isinstance(node, (list, tuple)):
            stack.extend((v, depth + 1)
                         for v in reversed(list(node)[:2000]))
    return out


def analyze_chat_config(data: Any, *, source: str = "provided"
                        ) -> List[Finding]:
    """Slack/Teams/Discord/Telegram config posture from provided data."""
    area = "chat"
    findings: List[Finding] = []
    lines = _to_lines(data, source)
    doc = "\n".join(t for _, _, t in lines)

    def add(sev, kind, title, desc, evidence="", confidence="LIKELY",
            heuristic=False, **meta):
        findings.append(_finding(sev, area, kind, title, desc,
                                 evidence=evidence, source=source,
                                 confidence=confidence,
                                 heuristic=heuristic, **meta))

    # --- public channels with sensitive names/topics, external members
    public_sensitive: List[str] = []
    external_member_channels = 0
    channels_seen = 0
    for entry in _iter_dicts(data, [MAX_FLATTEN_NODES]):
        name = str(entry.get("name") or entry.get("channel") or
                   entry.get("group") or "")
        visibility = str(entry.get("visibility") or entry.get("type") or
                         entry.get("privacy") or "").lower()
        is_public = visibility in ("public", "open", "anyone") or \
            entry.get("public") is True or entry.get("is_private") is False
        if not name or not (visibility or "public" in entry or
                            "is_private" in entry):
            continue
        channels_seen += 1
        if channels_seen > MAX_CHANNELS:
            break
        topic = str(entry.get("topic") or entry.get("description") or
                    entry.get("purpose") or "")
        haystack = f"{name} {topic}".lower()
        try:
            external_members = int(entry.get("external_members") or
                                   entry.get("guest_members") or 0)
        except (TypeError, ValueError):
            external_members = 0
        if external_members > 0:
            external_member_channels += 1
        if is_public and any(w in haystack
                             for w in _SENSITIVE_CHANNEL_WORDS):
            public_sensitive.append(name[:80])
    if public_sensitive:
        add(Severity.MEDIUM, "chat-public-sensitive-channel",
            f"Public channel(s) with sensitive names/topics "
            f"({len(public_sensitive)})",
            "Provided config shows public channel(s) whose name/topic "
            "signals sensitive content (" +
            ", ".join(public_sensitive[:5]) +
            "); anyone in (or joining) the workspace can read them.",
            evidence="channels=" + ",".join(public_sensitive[:5]),
            channels=public_sensitive[:20],
            count=len(public_sensitive))

    # --- external guest access
    guest_reasons = []
    for _, _, line in lines:
        if _key_on(line, r"(?:external[_ -]?guest[_ -]?access|"
                         r"guest[_ -]?access|allow[_ -]?external[_ -]?"
                         r"(?:users|access|guests)|external[_ -]?access|"
                         r"shared[_ -]?channels?|slack[_ -]?connect)"):
            guest_reasons.append(redact_text(line, 120))
    if guest_reasons or external_member_channels:
        add(Severity.MEDIUM, "chat-external-guest-access",
            "External/guest access enabled in provided chat config",
            "Guests or external users can join channels in the provided "
            "config"
            + (f"; {external_member_channels} channel(s) already list "
               "external members" if external_member_channels else "")
            + ". External access widens the audience for everything "
            "posted and is a common data-leak path.",
            evidence="; ".join(guest_reasons[:3]) or
                     f"channels-with-external-members="
                     f"{external_member_channels}",
            external_member_channels=external_member_channels)

    # --- exposed webhooks / bot tokens / invite links (redacted)
    webhook_hosts = sorted({h for h in _WEBHOOK_HOSTS if h in doc.lower()})
    webhook_count = len(_WEBHOOK_RE.findall(doc))
    if webhook_count or webhook_hosts:
        add(Severity.HIGH, "chat-webhook-exposed",
            "Chat webhook URL(s) present in provided data",
            "Webhook URLs are bearer secrets: anyone holding one can "
            "post as the integration. Rotate them and keep them in a "
            "secret store. URLs redacted here.",
            evidence=f"webhooks={max(webhook_count, len(webhook_hosts))} "
                     f"hosts={','.join(webhook_hosts)}",
            count=max(webhook_count, len(webhook_hosts)),
            hosts=webhook_hosts)
    token_kinds = []
    if _SLACK_TOKEN_RE.search(doc) or _SLACK_APP_TOKEN_RE.search(doc):
        token_kinds.append("slack-token")
    if _TELEGRAM_TOKEN_RE.search(doc):
        token_kinds.append("telegram-bot-token")
    if _DISCORD_TOKEN_RE.search(doc):
        token_kinds.append("discord-token")
    for _, _, line in lines:
        m = re.search(r"(?i)(bot[_ -]?token|api[_ -]?token|access[_ -]?"
                      r"token)\s*[:=]\s*(\S+)", line)
        if m and m.group(2).strip("\"'").lower() not in _PLACEHOLDERS \
                and len(m.group(2)) >= 8:
            token_kinds.append("bot-token-field")
            break
    if token_kinds:
        add(Severity.HIGH, "chat-bot-token-exposed",
            "Bot/API token(s) present in provided chat data",
            "Bot tokens grant API access as the bot (read/post, "
            "sometimes admin). Rotate and move to a secret store. "
            "Values redacted here.",
            evidence="token-types=" + ",".join(sorted(set(token_kinds))),
            token_types=sorted(set(token_kinds)))
    invite_count = len(_INVITE_RE.findall(doc))
    if invite_count:
        add(Severity.LOW, "chat-public-invite-link",
            "Public invite link(s) in provided chat data",
            "Anyone with the invite link can join; treat shared invite "
            "links as public. Links redacted here.",
            evidence=f"invite-links={invite_count}", count=invite_count,
            confidence="POSSIBLE", heuristic=True)
    if re.search(r"(?i)@everyone[^\n]{0,40}(?:true|enabled|allowed|yes)",
                 doc):
        add(Severity.LOW, "chat-everyone-mention",
            "@everyone mention allowed in provided chat config",
            "Unrestricted @everyone mentions enable spam/phishing "
            "broadcasts to the whole server/workspace.",
            evidence="@everyone mention enabled")

    # --- retention / discovery / audit off
    off_controls = []
    for _, _, line in lines:
        for key, label in (
                (r"retention(?:[_ -]?(?:enabled|policy))?", "retention"),
                (r"e[_ -]?discovery(?:[_ -]?enabled)?", "eDiscovery"),
                (r"(?:legal[_ -]?hold|discovery)(?:[_ -]?enabled)?",
                 "legal-hold/discovery"),
                (r"audit[_ -]?log(?:[_ -]?enabled)?", "audit log"),
                (r"dlp(?:[_ -]?enabled)?", "DLP")):
            if _key_off(line, key) and label not in off_controls:
                # retention_days=0 / policy=none also count via _OFF
                off_controls.append(label)
        m = re.search(r"(?i)retention[_ -]?days\s*[:=]\s*(\d+)", line)
        if m and int(m.group(1)) == 0 and "retention" not in off_controls:
            off_controls.append("retention")
    if off_controls:
        add(Severity.MEDIUM, "chat-retention-discovery-off",
            "Retention/discovery controls off in provided chat config: "
            + ", ".join(off_controls),
            "With retention/eDiscovery/audit controls off, messages "
            "cannot be preserved, searched or investigated -- a "
            "compliance and incident-response gap.",
            evidence="off: " + ", ".join(off_controls),
            controls=off_controls)

    # --- sensitive data in provided messages
    secret_messages = 0
    for entry in _iter_dicts(data, [MAX_FLATTEN_NODES]):
        text = str(entry.get("text") or entry.get("message") or
                   entry.get("content") or "")
        if text and re.search(
                r"(?i)\b(password|passwd|api[_-]?key|secret)\s*[:=]\s*\S+",
                text):
            secret_messages += 1
    if secret_messages:
        add(Severity.MEDIUM, "chat-sensitive-data-in-messages",
            f"Credential-style data in provided chat messages "
            f"({secret_messages})",
            "Provided messages contain password/secret assignments; "
            "chat history is widely readable and retained. Rotate and "
            "move to a secret store. Values withheld.",
            evidence=f"messages-with-secrets={secret_messages}",
            count=secret_messages)
    return _dedupe(findings)


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class EmailSecurityResult:
    findings: List[Finding] = field(default_factory=list)
    mail_auth: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary, "sources": list(self.sources),
            "errors": list(self.errors),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata} for f in self.findings],
            "mail_auth": self.mail_auth,
        }

    def to_scan_result(self) -> ScanResult:
        return ScanResult(
            scanner_name="email_security",
            description="Email/messaging security analysis of provided "
                        "config, DNS records, headers/messages and chat "
                        "config (observed tier, offline, nothing sent)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "mail_auth": self.mail_auth,
                      "sources": list(self.sources),
                      "errors": list(self.errors)})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _rewrap_mail_auth(findings: List[Finding]) -> List[Finding]:
    """Delegated OSINT email-auth findings, rewrapped in this category."""
    out = []
    for f in findings:
        meta = dict(f.metadata or {})
        meta.update({"tier": TIER, "mode_lane": CATEGORY,
                     "area": "mail-auth"})
        out.append(Finding(
            severity=f.severity, category=CATEGORY, title=f.title,
            description=f.description, evidence=redact_text(f.evidence),
            file_path=f.file_path, confidence=f.confidence,
            metadata=_clean_meta(meta), tier=TIER,
            remediation=f.remediation or _REMEDIATION["mail-auth"]))
    return out


def _str_list(value: Any, cap: int) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = re.split(r"[\s,;]+", value)
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = [value]
    out: List[str] = []
    for item in items:
        text = str(item or "").strip()
        if text and text not in out:
            out.append(text)
        if len(out) >= cap:
            break
    return out


def analyze_email_security(data: Any, *,
                           owned_domains: Sequence[str] = ()
                           ) -> EmailSecurityResult:
    """Analyse a provided bundle.

    Dict keys: ``owned_domains``, ``executives``,
    ``mail_server``/``mail_config``/``smtp``/``postfix``/``dovecot``
    (config dict or text), ``dns``/``dns_records``/``mail_auth``/
    ``records`` (provided DNS records, delegated to the OSINT lane),
    ``messages``/``emails``/``headers``/``raw_message``/``eml``,
    ``chat``/``chat_platforms``/``slack``/``teams``/``discord``/
    ``telegram``.  A bare string with headers is one message; other
    bare strings are sniffed as mail config vs chat config.
    """
    findings: List[Finding] = []
    sources: List[str] = []
    errors: List[str] = []
    areas: List[str] = []
    mail_auth: Dict[str, Dict[str, Any]] = {}
    messages_examined = 0

    if isinstance(data, str):
        text = data[:MAX_FILE_BYTES].strip()
        if text[:1] in ("{", "["):
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                parsed = None
            if isinstance(parsed, dict):
                data = parsed
        if isinstance(data, str):
            if re.search(r"(?im)^(from|received|authentication-results|"
                         r"message-id)\s*:", data):
                data = {"messages": [data]}
            elif re.search(r"(?i)smtpd_|mynetworks|starttls|relay",
                           data):
                data = {"mail_server": data}
            else:
                data = {"chat": data}
    if not isinstance(data, dict):
        return EmailSecurityResult(
            errors=[f"unsupported email-security input: "
                    f"{type(data).__name__}"],
            summary={"findings": 0, "tier": TIER, "areas_present": [],
                     "messages_examined": 0})

    owned = _str_list(list(owned_domains), 100) or _str_list(
        data.get("owned_domains") or data.get("owned") or
        data.get("domains"), 100)
    if owned_domains and data.get("owned_domains"):
        owned = _str_list(list(owned_domains) +
                          _str_list(data.get("owned_domains"), 100), 100)
    owned = [n for n in (normalize_domain(d)
             for d in list(owned or [])[:100]) if n]
    executives = _str_list(data.get("executives") or
                           data.get("known_executives"), 100)

    mail_config = None
    for key in ("mail_server", "mail_config", "smtp", "postfix",
                "dovecot", "exim", "sendmail", "mta"):
        if data.get(key):
            mail_config = data[key]
            break
    if mail_config is not None:
        sources.append("mail_server")
        areas.append("mail-server")
        findings.extend(analyze_mail_server_config(mail_config))
        # shorthand SPF/DMARC/DKIM strings inside a config dict go
        # through the same delegated record analysis
        if isinstance(mail_config, dict) and any(
                mail_config.get(k) for k in
                ("spf", "spf_record", "dmarc", "dmarc_record", "dkim",
                 "dkim_selectors")):
            dns_bundle = dict(mail_config)
            dns_bundle.setdefault("domain", owned[0] if owned else "")
            found, posture = analyze_email_auth(
                dns_bundle, domain=owned[0] if len(owned) == 1 else "")
            findings.extend(_rewrap_mail_auth(found))
            mail_auth.update(posture)
            if "mail-auth" not in areas:
                areas.append("mail-auth")

    dns = None
    for key in ("dns", "dns_records", "mail_auth", "records",
                "email_auth"):
        if data.get(key):
            dns = data[key]
            break
    if dns is not None:
        sources.append("dns")
        if "mail-auth" not in areas:
            areas.append("mail-auth")
        found, posture = analyze_email_auth(
            dns, domain=owned[0] if len(owned) == 1 else "")
        findings.extend(_rewrap_mail_auth(found))
        mail_auth.update(posture)

    messages: List[Any] = []
    for key in ("messages", "emails", "headers", "raw_messages"):
        value = data.get(key)
        if value:
            messages.extend(value if isinstance(value, list) else [value])
    for key in ("message", "raw_message", "eml", "raw_headers"):
        if data.get(key):
            messages.append(data[key])
    if messages:
        sources.append("messages")
        areas.append("headers")
        examined = messages[:MAX_MESSAGES]
        messages_examined = len(examined)
        bec_seen = False
        for message in examined:
            found = analyze_message(message, owned_domains=owned,
                                    executives=executives)
            if any(f.metadata.get("area") == "bec" for f in found):
                bec_seen = True
            findings.extend(found)
        if bec_seen:
            areas.append("bec")

    chat = None
    for key in ("chat", "chat_platforms", "messaging", "slack", "teams",
                "discord", "telegram"):
        if data.get(key):
            chat = data[key]
            break
    if chat is not None:
        sources.append("chat")
        areas.append("chat")
        findings.extend(analyze_chat_config(chat))

    unique = _dedupe(findings)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("kind"))))
    unique = unique[:MAX_FINDINGS]
    summary = {
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_kind": dict(Counter(str(f.metadata.get("kind"))
                                for f in unique)),
        "areas_present": [a for a in AREAS if a in areas],
        "owned_domains": owned,
        "messages_examined": messages_examined,
        "sources": list(sources),
        "tier": TIER,
    }
    return EmailSecurityResult(findings=unique, mail_auth=mail_auth,
                               summary=summary, errors=errors,
                               sources=sources)


def _merge_bundle(dst: Dict[str, Any], src: Dict[str, Any]) -> None:
    for key in ("owned_domains", "executives", "messages", "emails",
                "headers"):
        if src.get(key):
            dst.setdefault(key, [])
            value = src[key]
            dst[key].extend(value if isinstance(value, list) else [value])
    for key in ("mail_server", "mail_config", "dns", "dns_records",
                "mail_auth", "records", "chat", "chat_platforms",
                "slack", "teams", "discord", "telegram"):
        if src.get(key) and not dst.get(key):
            dst[key] = src[key]


def analyze_email_security_paths(paths: Sequence[str], *,
                                 owned_domains: Sequence[str] = ()
                                 ) -> EmailSecurityResult:
    """Analyse provided files/directories (bounded, offline).

    JSON bundles merge by key; ``.eml``/header-looking files are
    messages; mail-config-named files (main.cf, postfix, dovecot,
    smtp) are mail-server config; everything else is chat config text.
    Unreadable paths land in ``errors``.
    """
    errors: List[str] = []
    bundle: Dict[str, Any] = {}
    files: List[Tuple[str, str]] = []
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    full = os.path.join(root, name)
                    files.append((full, os.path.relpath(full, path)))
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append((path, os.path.basename(path)))
        else:
            errors.append(f"{path}: not found")

    for full, name in files[:MAX_FILES]:
        try:
            if os.path.getsize(full) > MAX_FILE_BYTES:
                errors.append(f"{name}: skipped, exceeds size cap")
                continue
            with open(full, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append(f"{name}: {exc.strerror or exc}")
            continue
        lower = name.lower()
        base = os.path.basename(lower)
        if lower.endswith(".json"):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, dict):
                _merge_bundle(bundle, doc)
            elif isinstance(doc, list):
                bundle.setdefault("chat", doc)
            else:
                bundle.setdefault("chat", text)
        elif lower.endswith((".eml", ".msg", ".headers")) or \
                re.search(r"(?im)^(from|received|authentication-results|"
                          r"message-id)\s*:", text[:4000]):
            bundle.setdefault("messages", []).append(text)
        elif any(k in base for k in ("main.cf", "postfix", "dovecot",
                                     "exim", "sendmail", "smtp", "mail")) \
                or lower.endswith((".cf", ".conf")):
            if bundle.get("mail_server"):
                bundle["mail_server"] = str(bundle["mail_server"]) + \
                    "\n" + text
            else:
                bundle["mail_server"] = text
        else:
            if bundle.get("chat"):
                bundle["chat"] = str(bundle["chat"]) + "\n" + text
            else:
                bundle["chat"] = text

    result = analyze_email_security(bundle, owned_domains=owned_domains)
    result.errors = errors + result.errors
    result.summary["files"] = len(files[:MAX_FILES])
    return result


class EmailSecurityScanner:
    """Scanner wrapper (same shape as the osint/physical lanes)."""

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "email_security"

    @property
    def description(self) -> str:
        return ("Email/messaging security analysis of provided config, "
                "DNS records, headers/messages and chat config "
                "(observed tier, offline, nothing sent)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "email_security_paths", [])
                     or [])
        if not paths:
            result = ScanResult(scanner_name="email_security",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        owned = list(getattr(self._settings, "osint_owned_domains", [])
                     or [])
        analysis = analyze_email_security_paths(paths, owned_domains=owned)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
