"""Forensics / incident-response lane over operator-provided artifacts.

Everything here analyses data the operator already has -- log files,
exported events, file listings, autorun inventories.  Nothing is fetched,
probed, or executed; no third party is contacted.  Findings are tiered
``observed`` (proof is a feature, not a limiter: these are observations
from provided evidence, reported as what they are, never dressed up as
verified compromise).  Evidence snippets are redacted (secrets, tokens,
email local parts, card-like numbers) and length-bounded.

Lanes:
* log analysis -- auth (failure bursts, success-after-failures, password
  spraying / invalid-user probing, impossible travel from *provided* geo
  fields, root/sudo use), web (scanner paths, traversal/injection
  patterns as observations, 404 scans, 5xx bursts, UA anomalies),
  generic syslog / JSON-lines / key=value events;
* IOC extraction -- IPs, domains, URLs, hashes, emails (masked),
  file paths, registry keys, mutex-like strings; defanged indicators are
  refanged, duplicates merged with counts and context, private/example/
  allowlisted values suppressed;
* timeline -- multi-format timestamps normalised to UTC, sorting, gap
  and burst detection, first/last seen per actor/source, correlation
  windows (download->exec, scanner->auth-success);
* artifact inventory -- suspicious/double extensions, masquerade names,
  timestomping indicators, ADS-like names, unicode-spoof names, autorun
  entries pointing at user-writable locations.

Wave 27 adds offline corpus discovery + snapshot differential over
evidence-source snapshots and event aggregates
(``app.forensics_diff``); aggregates are provided data, never
VERIFIED, discovery is corpus-seeded offline and nothing is
collected, fetched or probed.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import bisect
import math
import os
import re
import time
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .models import Finding, ScanResult, Severity

MAX_LINES = 200_000
MAX_LINE_CHARS = 8192
MAX_FINDINGS = 1000
MAX_FILE_BYTES = 5_000_000
MAX_FILES = 200
EVIDENCE_CHARS = 240

TIER = "observed"
CATEGORY = "forensics"


# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------

# Optional quote around the key: JSON log lines ("password": "...") must
# redact too.  The bounded [\w-]{0,32}? prefix covers db_password /
# client_secret style keys without quadratic backtracking on long
# word-character runs.
_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:password|passwd|pwd|passphrase|token|secret|"
    r"api[_-]?key|apikey|access[_-]?key|auth|authorization|cookie|"
    r"session(?:id)?|credential|private[_-]?key)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
_AWS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GH_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b")
_URL_USERINFO_RE = re.compile(r"(://[^:/@\s]+):([^@/\s]+)@")
_URL_SECRET_QS_RE = re.compile(
    r"(?i)([?&](?:token|api[_-]?key|secret|password|auth|sig|signature|key)=)"
    r"[^&\s\"']+")
_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def _mask_email(match: "re.Match[str]") -> str:
    local, domain = match.group(1), match.group(2)
    return f"{local[:1]}***@{domain}"


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Redact secrets/PII from a snippet and bound its length."""
    text = str(value or "")[:65536]
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)} [redacted]", text)
    text = _JWT_RE.sub("[redacted-jwt]", text)
    text = _AWS_RE.sub("[redacted-aws-key]", text)
    text = _GH_RE.sub("[redacted-token]", text)
    text = _URL_USERINFO_RE.sub(r"\1:[redacted]@", text)
    text = _URL_SECRET_QS_RE.sub(r"\1[redacted]", text)
    text = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _EMAIL_RE.sub(_mask_email, text)
    text = _CARD_RE.sub("[redacted-number]", text)
    text = " ".join(text.split())
    if len(text) > max_chars:
        text = text[: max_chars - 1].rstrip() + "…"
    return text


def _is_secret_key(key: str) -> bool:
    return bool(re.search(
        r"(?i)password|passwd|secret|token|api[_-]?key|credential|cookie|"
        r"authorization|private[_-]?key|session", str(key)))


# --------------------------------------------------------------------------
# Timestamps
# --------------------------------------------------------------------------

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
_SYSLOG_TS_RE = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+"
    r"(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\b")
_APACHE_TS_RE = re.compile(
    r"\[(\d{1,2})/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/(\d{4})"
    r":(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})?\]")
_ISO_TS_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:\s*(?:Z|[+-]\d{2}:?\d{2}))?")
_EPOCH_RE = re.compile(r"^\d{10}(?:\.\d+)?$|^\d{13}$")


def _aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_timestamp(value: Any, *, default_year: Optional[int] = None
                    ) -> Optional[datetime]:
    """Parse a timestamp in common log formats; return aware UTC or None.

    Naive timestamps are treated as UTC (documented assumption: the
    operator's export timezone is unknown, and relative ordering within
    one source is what the detectors rely on).  Syslog timestamps carry
    no year, so ``default_year`` (else the current year) is used.
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return _aware(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _from_epoch(float(value))
    text = str(value).strip().strip("[]\"'")
    if not text:
        return None
    if _EPOCH_RE.match(text):
        return _from_epoch(float(text))
    m = _APACHE_TS_RE.search("[" + text + "]") if "/" in text else None
    if m:
        day, mon, year, hh, mm, ss, off = m.groups()
        dt = datetime(int(year), _MONTHS[mon], int(day),
                      int(hh), int(mm), int(ss), tzinfo=timezone.utc)
        if off:
            sign = 1 if off[0] == "+" else -1
            delta = timedelta(hours=int(off[1:3]), minutes=int(off[3:5]))
            dt = dt - sign * delta
        return dt
    m = _SYSLOG_TS_RE.match(text)
    if m:
        mon, day, hh, mm, ss = m.groups()
        year = default_year or datetime.now(timezone.utc).year
        try:
            return datetime(year, _MONTHS[mon], int(day), int(hh), int(mm),
                            int(ss), tzinfo=timezone.utc)
        except ValueError:
            return None
    iso = text.replace("Z", "+00:00") if text.endswith("Z") else text
    try:
        return _aware(datetime.fromisoformat(iso))
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S",
                "%d/%b/%Y:%H:%M:%S", "%m/%d/%Y %I:%M:%S %p",
                "%m/%d/%Y %H:%M:%S", "%Y-%m-%d"):
        try:
            return _aware(datetime.strptime(text, fmt))
        except ValueError:
            continue
    try:
        parsed = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        parsed = None
    if parsed is not None:
        return _aware(parsed)
    return None


def _from_epoch(number: float) -> Optional[datetime]:
    if number > 1e12:          # milliseconds
        number /= 1000.0
    if not (0 < number < 4102444800):   # 1970..2100 sanity
        return None
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _iso(dt: Optional[datetime]) -> str:
    if dt is None:
        return ""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_line_timestamp(line: str, default_year: Optional[int]
                            ) -> Optional[datetime]:
    head = line[:64]
    m = _ISO_TS_RE.search(head)
    if m:
        return parse_timestamp(m.group(0))
    m = _SYSLOG_TS_RE.match(line)
    if m:
        return parse_timestamp(m.group(0), default_year=default_year)
    m = _APACHE_TS_RE.search(line)
    if m:
        return parse_timestamp(m.group(0))
    first = line.split(None, 1)[0] if line.split() else ""
    if _EPOCH_RE.match(first):
        return parse_timestamp(first)
    return None


# --------------------------------------------------------------------------
# Events
# --------------------------------------------------------------------------

@dataclass
class ForensicEvent:
    kind: str = "generic"
    ts: Optional[datetime] = None
    source: str = ""
    line_no: int = 0
    actor: str = ""
    src_ip: str = ""
    host: str = ""
    message: str = ""
    fields: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ts": _iso(self.ts), "kind": self.kind, "source": self.source,
            "line": self.line_no, "actor": self.actor,
            "src_ip": self.src_ip, "host": self.host,
            "message": redact_text(self.message),
            "fields": {k: (redact_text(v) if isinstance(v, str) else v)
                       for k, v in list(self.fields.items())[:24]},
        }


def _finding(sev: Severity, kind: str, title: str, description: str, *,
             evidence: str = "", confidence: str = "LIKELY",
             file_path: str = "", **meta: Any) -> Finding:
    safe_conf = confidence if confidence != "VERIFIED" else "LIKELY"
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind, "check_id": kind}
    metadata.update(meta)
    return Finding(severity=sev, category=CATEGORY, title=title,
                   description=description, evidence=redact_text(evidence, 400),
                   file_path=file_path, confidence=safe_conf,
                   metadata=metadata, tier=TIER,
                   remediation="Correlate with the full provided evidence "
                               "set and the asset owner before treating "
                               "this observation as compromise.")


# --- line classification ---------------------------------------------------

_COMBINED_RE = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[[^\]]+\]\s+"(\S+)\s+([^"\s]+)(?:\s+HTTP/[\d.]+)?"'
    r'\s+(\d{3}|-)\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?')
_FAILED_PW_RE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive\S*) for "
    r"(invalid user )?(\S+) from (\S+)")
_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive\S*) for (\S+) "
    r"from (\S+)")
_INVALID_USER_RE = re.compile(r"Invalid user (\S+) from (\S+)")
_SUDO_RE = re.compile(
    r"sudo(?:\[\d+\])?:\s+(\S+)\s*:.*?(?:USER=(\S+))?\s*;?\s*"
    r"(?:COMMAND=(.+))?$")
_SUDO_FAIL_RE = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+)\s*:.*"
                           r"(?:incorrect password|authentication failure|"
                           r"NOT in sudoers|user NOT allowed)", re.I)
_SESSION_OPEN_RE = re.compile(r"session opened for user (\S+)(?: by (\S+))?")
_SYSLOG_HEAD_RE = re.compile(
    r"^(?:\S+\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\S+)\s+(\S+)\s+"
    r"([\w./-]+)(?:\[\d+\])?:\s+(.*)$")
_KV_RE = re.compile(r"(\w[\w.-]*)=(\"[^\"]*\"|'[^']*'|\S+)")
_GEO_KV_RE = re.compile(
    r"(?i)\b(country|city|lat|latitude|lon|lng|longitude)\s*[:=]\s*"
    r"([A-Za-z]{2,}|-?\d+\.\d+)")
_EVENT_ID_RE = re.compile(r"(?i)event(?:id|_id)?\s*[:=]?\s*(\d{4})\b")

_EVENT_ID_KINDS = {
    "4624": "auth_success", "4625": "auth_failure",
    "4648": "explicit_creds", "4672": "privilege_use",
    "4688": "exec", "4697": "service_install", "4698": "scheduled_task",
    "4720": "account_created", "4726": "account_deleted",
    "4728": "group_change", "4732": "group_change", "4756": "group_change",
    "4768": "kerberos", "4769": "kerberos", "4771": "kerberos",
    "4776": "ntlm_auth", "1102": "log_cleared", "104": "log_cleared",
    "7045": "service_install", "4103": "powershell_module",
    "4104": "script_block",
    "1": "exec", "3": "network_connect", "8": "remote_thread",
    "10": "process_access", "11": "file_create",
    "12": "registry_event", "13": "registry_event", "14": "registry_event",
}

_KIND_KEYWORDS: List[Tuple[str, Tuple[str, ...]]] = [
    ("auth_failure", ("login_failed", "login failure", "failed login",
                      "authentication failed", "auth_failure",
                      "failed password", "logon failure")),
    ("auth_success", ("login_success", "login succeeded", "auth_success",
                      "successful login", "accepted password",
                      "accepted publickey")),
    ("download", ("download", "curl ", "wget ", "bitsadmin",
                  "certutil -urlcache", "invoke-webrequest")),
    ("exec", ("process_start", "process start", "execve", "command executed",
              "started process", "process created", "exec:")),
    ("privilege_use", ("privilege", "special logon", "elevated")),
]


def _classify_text(text: str) -> str:
    low = text.lower()
    for kind, needles in _KIND_KEYWORDS:
        if any(n in low for n in needles):
            return kind
    return "generic"


def _geo_fields(text: str, fields: Dict[str, Any]) -> None:
    for key, val in _GEO_KV_RE.findall(text):
        key = key.lower()
        if key in ("lat", "latitude"):
            try:
                fields.setdefault("lat", float(val))
            except ValueError:
                pass
        elif key in ("lon", "lng", "longitude"):
            try:
                fields.setdefault("lon", float(val))
            except ValueError:
                pass
        else:
            fields.setdefault(key, val)


def _event_from_dict(data: Dict[str, Any], *, source: str, line_no: int,
                     default_year: Optional[int]) -> ForensicEvent:
    fields: Dict[str, Any] = {}
    ts = None
    for key in ("ts", "timestamp", "@timestamp", "time", "date",
                "event_time", "created_at"):
        if key in data:
            ts = parse_timestamp(data[key], default_year=default_year)
            if ts:
                break
    actor = ""
    for key in ("user", "username", "actor", "account", "principal",
                "target_user", "SubjectUserName", "TargetUserName"):
        if data.get(key):
            actor = str(data[key])
            break
    src_ip = ""
    for key in ("src_ip", "source_ip", "ip", "remote_addr", "client_ip",
                "source_address", "IpAddress", "SourceIp"):
        if data.get(key):
            src_ip = str(data[key])
            break
    host = str(data.get("host") or data.get("hostname") or
               data.get("computer") or data.get("Computer") or "")
    message = str(data.get("message") or data.get("msg") or
                  data.get("event") or data.get("action") or
                  data.get("CommandLine") or data.get("ScriptBlockText") or
                  data.get("ImagePath") or "")
    kind_hint = str(data.get("event") or data.get("action") or
                    data.get("kind") or data.get("type") or "")
    event_id = str(data.get("event_id") or data.get("EventID") or "")
    kind = _EVENT_ID_KINDS.get(event_id, "")
    if not kind:
        kind = _classify_text(kind_hint + " " + message)
    if kind == "generic" and (data.get("path") or data.get("url")) and \
            (data.get("status") or data.get("method")):
        kind = "web_request"
    for key, val in data.items():
        if _is_secret_key(str(key)):
            continue
        if isinstance(val, (str, int, float, bool)) and key not in (
                "ts", "timestamp", "@timestamp", "time", "message", "msg"):
            fields[str(key)] = redact_text(val) if isinstance(val, str) else val
    if event_id:
        fields["EventID"] = event_id
    if "NewProcessName" in fields and "Image" not in fields:
        fields["Image"] = fields["NewProcessName"]
    # normalise geo / web field names
    for src, dst in (("latitude", "lat"), ("longitude", "lon"),
                     ("lng", "lon"), ("ua", "user_agent"),
                     ("url", "path")):
        if src in fields and dst not in fields:
            fields[dst] = fields[src]
    for geo in ("lat", "lon"):
        if geo in fields:
            try:
                fields[geo] = float(fields[geo])
            except (TypeError, ValueError):
                fields.pop(geo, None)
    if "status" in fields:
        try:
            fields["status"] = int(fields["status"])
        except (TypeError, ValueError):
            fields.pop("status", None)
    return ForensicEvent(kind=kind, ts=ts, source=source, line_no=line_no,
                         actor=actor, src_ip=src_ip, host=host,
                         message=message or kind_hint, fields=fields)


def parse_log_lines(lines: Iterable[Any], *, source: str = "log",
                    default_year: Optional[int] = None
                    ) -> List[ForensicEvent]:
    """Parse provided log lines (auth / web / syslog / JSON / kv)."""
    events: List[ForensicEvent] = []
    for idx, raw in enumerate(lines, start=1):
        if idx > MAX_LINES:
            break
        if isinstance(raw, dict):
            events.append(_event_from_dict(raw, source=source, line_no=idx,
                                           default_year=default_year))
            continue
        line = str(raw or "")[:MAX_LINE_CHARS].rstrip("\n")
        if not line.strip():
            continue
        stripped = line.strip()
        if stripped.startswith("{"):
            try:
                doc = json.loads(stripped)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, dict):
                events.append(_event_from_dict(
                    doc, source=source, line_no=idx,
                    default_year=default_year))
                continue
        events.append(_parse_text_line(line, source=source, line_no=idx,
                                       default_year=default_year))
    return events


def _parse_text_line(line: str, *, source: str, line_no: int,
                     default_year: Optional[int]) -> ForensicEvent:
    ts = _extract_line_timestamp(line, default_year)
    fields: Dict[str, Any] = {}
    _geo_fields(line, fields)

    m = _COMBINED_RE.match(line.strip())
    if m:
        ip, user, method, path, status, _size, referer, ua = m.groups()
        fields.update({"method": method, "path": path,
                       "status": int(status) if status.isdigit() else 0,
                       "user_agent": ua, "referer": referer or ""})
        return ForensicEvent(
            kind="web_request", ts=ts, source=source, line_no=line_no,
            actor="" if user == "-" else user, src_ip=ip,
            message=f"{method} {path} {status}", fields=fields)

    host = ""
    message = line
    head = _SYSLOG_HEAD_RE.match(line)
    if head and ts is not None:
        host, _proc, message = head.group(1), head.group(2), head.group(3)
        fields["process"] = _proc

    m = _FAILED_PW_RE.search(line)
    if m:
        if m.group(1):
            fields["invalid_user"] = True
        return ForensicEvent("auth_failure", ts, source, line_no,
                             m.group(2), m.group(3), host, message, fields)
    m = _ACCEPTED_RE.search(line)
    if m:
        return ForensicEvent("auth_success", ts, source, line_no,
                             m.group(1), m.group(2), host, message, fields)
    m = _INVALID_USER_RE.search(line)
    if m:
        fields["invalid_user"] = True
        return ForensicEvent("auth_failure", ts, source, line_no,
                             m.group(1), m.group(2), host, message, fields)
    m = _SUDO_FAIL_RE.search(line)
    if m:
        fields["sudo_failure"] = True
        return ForensicEvent("auth_failure", ts, source, line_no,
                             m.group(1), "", host, message, fields)
    m = _SUDO_RE.search(line)
    if m and ("COMMAND=" in line or "USER=" in line):
        if m.group(2):
            fields["target_user"] = m.group(2)
        if m.group(3):
            fields["command"] = redact_text(m.group(3))
        return ForensicEvent("sudo", ts, source, line_no, m.group(1), "",
                             host, message, fields)
    m = _SESSION_OPEN_RE.search(line)
    if m:
        fields["target_user"] = m.group(1)
        actor = (m.group(2) or "").split("(")[0]
        kind = "privilege_use" if m.group(1) == "root" else "session_open"
        return ForensicEvent(kind, ts, source, line_no, actor, "", host,
                             message, fields)
    if "authentication failure" in line:
        rhost = re.search(r"rhost=(\S+)", line)
        user = re.search(r"\buser=(\S+)", line)
        actor = user.group(1) if user else ""
        ip = rhost.group(1) if rhost else ""
        return ForensicEvent("auth_failure", ts, source, line_no, actor, ip,
                             host, message, fields)
    m = _EVENT_ID_RE.search(line)
    if m and m.group(1) in _EVENT_ID_KINDS:
        kv = dict(_KV_RE.findall(line))
        return ForensicEvent(
            _EVENT_ID_KINDS[m.group(1)], ts, source, line_no,
            kv.get("user", kv.get("account", "")),
            kv.get("src_ip", kv.get("ip", "")), host, message, fields)

    kv = {k.lower(): v.strip("\"'") for k, v in _KV_RE.findall(line)}
    kind = _classify_text(kv.get("event", "") + " " + kv.get("msg", "")
                          + " " + message)
    if kind == "generic" and ts is not None and host:
        kind = "syslog"
    for key in ("user", "username", "actor", "src_ip", "ip", "file",
                "path", "command", "status", "country", "city"):
        if key in kv and key not in fields:
            fields[key] = redact_text(kv[key])
    if "status" in fields:
        try:
            fields["status"] = int(str(fields["status"]))
        except ValueError:
            fields.pop("status", None)
    return ForensicEvent(kind, ts, source, line_no,
                         kv.get("user", kv.get("username", "")),
                         kv.get("src_ip", kv.get("ip", "")),
                         host or kv.get("host", ""), message, fields)


# --------------------------------------------------------------------------
# IOC extraction
# --------------------------------------------------------------------------

@dataclass
class IOC:
    type: str
    value: str
    count: int = 1
    confidence: str = "medium"      # high / medium / low
    defanged: bool = False
    first_line: int = 0
    contexts: List[str] = field(default_factory=list)
    fingerprint: str = ""           # sha256 of original (masked emails)

    def to_dict(self) -> Dict[str, Any]:
        return {"type": self.type, "value": self.value, "count": self.count,
                "confidence": self.confidence, "defanged": self.defanged,
                "first_line": self.first_line,
                "contexts": list(self.contexts),
                "fingerprint": self.fingerprint}


_DEFANG_SUBS = [
    (re.compile(r"(?i)hxxps"), "https"),
    (re.compile(r"(?i)hxxp"), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[@\]|\(at\)|\[at\]", re.I), "@"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
]


def refang(text: str) -> str:
    """Turn defanged indicators (hxxp, [.], [@], [dot]) back into plain."""
    out = str(text or "")
    for pattern, repl in _DEFANG_SUBS:
        out = pattern.sub(repl, out)
    return out


def _was_defanged(text: str) -> bool:
    return bool(re.search(r"(?i)hxxp|\[\.\]|\(\.\)|\[dot\]|\[@\]|\[at\]", text))


_SUPPRESSED_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "0.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")]
_SUPPRESSED_DOMAINS = ("example.com", "example.org", "example.net",
                       "example.invalid", "localhost", "invalid",
                       "test", "localdomain")
_FILE_EXT_TLDS = {
    "pdf", "css", "js", "json", "txt", "log", "exe", "dll", "sh", "py",
    "html", "htm", "png", "jpg", "jpeg", "gif", "svg", "zip", "tar",
    "gz", "doc", "docx", "xls", "xlsx", "csv", "xml", "yml", "yaml",
    "ini", "cfg", "conf", "bat", "ps1", "vbs", "jar", "msi", "scr",
    "com.exe", "md", "db", "sqlite", "bak", "tmp", "dat", "bin",
}
_KNOWN_TLDS = {
    "com", "net", "org", "io", "info", "biz", "xyz", "top", "club",
    "online", "site", "tech", "dev", "app", "co", "me", "tv", "cc",
    "ru", "cn", "su", "tk", "ml", "ga", "cf", "gq", "pw", "ws", "name",
    "pro", "mobi", "asia", "eu", "de", "uk", "us", "in", "br", "jp",
    "kr", "fr", "nl", "se", "no", "fi", "es", "it", "pl", "cz", "au",
    "ca", "ch", "at", "be", "dk", "nz", "za", "mx", "ar", "cl", "pe",
    "ve", "id", "my", "sg", "hk", "tw", "th", "vn", "ph", "pk", "bd",
    "ng", "ke", "eg", "tr", "ir", "iq", "sa", "ae", "il", "ua", "by",
    "kz", "uz", "onion", "gov", "edu", "mil", "int", "cloud", "live",
    "world", "today", "network", "systems", "solutions", "company",
    "agency", "digital", "global", "host", "website", "space", "fun",
    "icu", "buzz", "click", "link", "store", "shop", "blog", "news",
}

_URL_RE = re.compile(r"https?://[^\s\"'<>\]\)}]+", re.I)
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})"
                      r"(?![0-9A-Fa-f:])")
_DOMAIN_RE = re.compile(
    r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})"
    r"(?![\w-])", re.I)
_HASH_RES = [("sha256", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")),
             ("sha1", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")),
             ("md5", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])"))]
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\s\\/:*?\"<>|]+\\)*[^\s\\/:*?\"<>|]+")
_UNIX_PATH_RE = re.compile(
    r"(?<![\w./-])(/(?:tmp|home|Users|etc|var|opt|usr|root|dev/shm|srv|mnt)"
    r"(?:/[^\s\"'<>:|]+)+)")
_REGISTRY_RE = re.compile(
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|"
    r"HKEY_CLASSES_ROOT|HKEY_USERS)(?:\\[^\s\"'<>|]+)+", re.I)
_MUTEX_RE = re.compile(
    r"(?:\b(?:Global|Local|Session)\\\\?[\w.-]{3,}|\bmutex\s*[:=]\s*[\w.-]{3,}|"
    r"\\BaseNamedObjects\\[\w.-]{3,})", re.I)


def _ip_suppressed(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return True
    return any(addr in net for net in _SUPPRESSED_NETS
               if addr.version == net.version)


def _domain_suppressed(domain: str, allow: set) -> bool:
    domain = domain.lower().rstrip(".")
    if domain in allow:
        return True
    return any(domain == s or domain.endswith("." + s)
               for s in _SUPPRESSED_DOMAINS)


def extract_iocs(text: Any, *, allowlist: Optional[Iterable[str]] = None,
                 include_private: bool = False) -> List[IOC]:
    """Extract indicators from provided text (or iterable of lines).

    Defanged forms are refanged and flagged.  Private/loopback IPs,
    example/localhost domains and allowlisted values are suppressed
    (private IPs return with ``include_private=True``).  Email local
    parts are masked; a sha256 fingerprint keeps dedupe/correlation
    possible without retaining the address.
    """
    if isinstance(text, (list, tuple)):
        lines = [str(x) for x in text[:MAX_LINES]]
    else:
        lines = str(text or "")[:MAX_FILE_BYTES].splitlines()
    allow = {str(a).strip().lower() for a in (allowlist or []) if str(a).strip()}
    found: Dict[Tuple[str, str], IOC] = {}

    def add(type_: str, value: str, confidence: str, line_no: int,
            context: str, defanged: bool = False, fingerprint: str = ""):
        value = value.strip().rstrip(".,;")
        if not value or value.lower() in allow:
            return
        key = (type_, value.lower())
        existing = found.get(key)
        if existing:
            existing.count += 1
            existing.defanged = existing.defanged or defanged
            if len(existing.contexts) < 3:
                ctx = redact_text(context, 160)
                if ctx not in existing.contexts:
                    existing.contexts.append(ctx)
            return
        if len(found) >= 10000:
            return
        found[key] = IOC(type=type_, value=value, confidence=confidence,
                         defanged=defanged, first_line=line_no,
                         contexts=[redact_text(context, 160)],
                         fingerprint=fingerprint)

    for line_no, raw_line in enumerate(lines[:MAX_LINES], start=1):
        line = raw_line[:MAX_LINE_CHARS]
        defanged_line = _was_defanged(line)
        plain = refang(line)
        masked = list(plain)

        def blank(span: Tuple[int, int]) -> None:
            for i in range(span[0], min(span[1], len(masked))):
                masked[i] = " "

        # hashes first (longest wins; shorter substrings must not re-fire)
        for type_, pattern in _HASH_RES:
            for m in pattern.finditer("".join(masked)):
                add(type_, m.group(0).lower(), "high", line_no, line)
                blank(m.span())
        work = "".join(masked)
        for m in _URL_RE.finditer(work):
            url = m.group(0).rstrip(".,;)")
            host = urllib.parse.urlsplit(url).hostname or ""
            if host and _domain_suppressed(host, allow) and \
                    not _is_ip(host):
                continue
            if _is_ip(host) and _ip_suppressed(host) and not include_private:
                continue
            add("url", redact_text(url, 300), "high", line_no, line,
                defanged=defanged_line)
        for m in _EMAIL_RE.finditer(work):
            domain = m.group(2).lower()
            if _domain_suppressed(domain, allow):
                continue
            original = m.group(0).lower()
            masked_addr = f"{m.group(1)[:1]}***@{domain}"
            add("email", masked_addr, "medium", line_no, line,
                defanged=defanged_line,
                fingerprint=hashlib.sha256(original.encode()).hexdigest())
        for m in _REGISTRY_RE.finditer(work):
            add("registry_key", m.group(0), "medium", line_no, line)
        for m in _MUTEX_RE.finditer(work):
            add("mutex", m.group(0), "low", line_no, line)
        for m in _WIN_PATH_RE.finditer(work):
            add("filepath", m.group(0), "medium", line_no, line)
        for m in _UNIX_PATH_RE.finditer(work):
            add("filepath", m.group(0).rstrip(".,;)"), "medium", line_no, line)
        for m in _IPV4_RE.finditer(work):
            ip = m.group(1)
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            if _ip_suppressed(ip) and not include_private:
                continue
            before = work[max(0, m.start() - 12):m.start()].lower()
            conf = "low" if "version" in before or "ver " in before else "high"
            add("ipv4", ip, conf, line_no, line, defanged=defanged_line)
        for m in _IPV6_RE.finditer(work):
            candidate = m.group(1)
            if candidate.count(":") < 2 or "::" not in candidate and \
                    candidate.count(":") < 7:
                continue
            try:
                addr = ipaddress.IPv6Address(candidate)
            except ValueError:
                continue
            if _ip_suppressed(str(addr)) and not include_private:
                continue
            add("ipv6", str(addr), "high", line_no, line,
                defanged=defanged_line)
        for m in _DOMAIN_RE.finditer(work):
            domain = m.group(1).lower().rstrip(".")
            tld = domain.rsplit(".", 1)[-1]
            if tld in _FILE_EXT_TLDS or tld not in _KNOWN_TLDS:
                continue
            if _domain_suppressed(domain, allow):
                continue
            if _is_ip(domain):
                continue
            add("domain", domain, "medium", line_no, line,
                defanged=defanged_line)
    order = {"url": 0, "ipv4": 1, "ipv6": 2, "domain": 3, "sha256": 4,
             "sha1": 5, "md5": 6, "email": 7, "registry_key": 8,
             "filepath": 9, "mutex": 10}
    return sorted(found.values(),
                  key=lambda i: (order.get(i.type, 99), -i.count, i.value))


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Auth analysis
# --------------------------------------------------------------------------

def _window_clusters(events: List[ForensicEvent], window_seconds: int,
                     minimum: int) -> List[List[ForensicEvent]]:
    """Non-overlapping clusters of >=minimum timestamped events in window."""
    timed = sorted([e for e in events if e.ts], key=lambda e: e.ts)
    clusters: List[List[ForensicEvent]] = []
    # Two pointers: j (first event outside i's window) never moves back,
    # so this is O(n) instead of rescanning the window for every i.
    i = j = 0
    while i < len(timed):
        j = max(j, i)
        while j < len(timed) and \
                (timed[j].ts - timed[i].ts).total_seconds() <= window_seconds:
            j += 1
        if j - i >= minimum:
            clusters.append(timed[i:j])
            i = j
        else:
            i += 1
    if not timed and len(events) >= minimum:
        clusters.append(list(events))
    return clusters


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


_SHELL_COMMANDS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "su",
                   "powershell", "pwsh", "cmd", "cmd.exe", "python",
                   "python3", "perl", "ruby", "nc", "ncat", "socat"}


def analyze_auth(events: Sequence[ForensicEvent], *,
                 burst_count: int = 5, burst_window_seconds: int = 600,
                 success_after_count: int = 3,
                 success_window_seconds: int = 1800,
                 max_speed_kmh: float = 900.0) -> List[Finding]:
    """Auth-log detectors over parsed events (observed tier)."""
    findings: List[Finding] = []
    failures = [e for e in events if e.kind == "auth_failure"]
    successes = [e for e in events if e.kind == "auth_success"]

    by_actor: Dict[str, List[ForensicEvent]] = defaultdict(list)
    by_ip: Dict[str, List[ForensicEvent]] = defaultdict(list)
    for e in failures:
        if e.actor:
            by_actor[e.actor].append(e)
        if e.src_ip:
            by_ip[e.src_ip].append(e)

    for actor, evs in sorted(by_actor.items()):
        for cluster in _window_clusters(evs, burst_window_seconds, burst_count):
            sev = (Severity.HIGH if len(cluster) >= 20 or len(evs) >= 20
                   else Severity.MEDIUM)
            ips = sorted({e.src_ip for e in cluster if e.src_ip})
            findings.append(_finding(
                sev, "auth-failure-burst",
                f"Failed-login burst for {actor}",
                f"{len(cluster)} failed logins for {actor} within "
                f"{burst_window_seconds // 60} minutes"
                + (f" from {', '.join(ips[:4])}" if ips else "")
                + " in the provided auth log.",
                evidence=cluster[0].message, actor=actor,
                count=len(cluster), src_ips=ips,
                first_seen=_iso(cluster[0].ts), last_seen=_iso(cluster[-1].ts)))
    for ip, evs in sorted(by_ip.items()):
        actors = {e.actor for e in evs if e.actor}
        if len(actors) < 3:
            continue    # single-actor bursts already reported per actor
        for cluster in _window_clusters(evs, burst_window_seconds, burst_count):
            findings.append(_finding(
                Severity.HIGH, "auth-password-spray",
                f"Password-spray pattern from {ip}",
                f"{len(cluster)} failed logins across "
                f"{len({e.actor for e in cluster if e.actor})} accounts "
                f"from {ip} within {burst_window_seconds // 60} minutes.",
                evidence=cluster[0].message, src_ip=ip,
                count=len(cluster), actors=sorted(actors)[:20]))
    for ip, evs in sorted(by_ip.items()):
        invalid = {e.actor for e in evs if e.fields.get("invalid_user")}
        if len(invalid) >= 5:
            findings.append(_finding(
                Severity.MEDIUM, "invalid-user-probing",
                f"Invalid-user probing from {ip}",
                f"{len(invalid)} distinct non-existent usernames tried "
                f"from {ip} in the provided log.",
                evidence=evs[0].message, src_ip=ip,
                invalid_users=sorted(invalid)[:20]))

    for success in successes:
        prior = [e for e in by_actor.get(success.actor, [])
                 if (success.ts is None and e.ts is None) or
                 (success.ts is not None and e.ts is not None and
                  0 <= (success.ts - e.ts).total_seconds()
                  <= success_window_seconds)]
        if len(prior) >= success_after_count:
            findings.append(_finding(
                Severity.HIGH, "auth-success-after-failures",
                f"Successful login for {success.actor} after failures",
                f"{success.actor} authenticated successfully after "
                f"{len(prior)} failures in the preceding "
                f"{success_window_seconds // 60} minutes"
                + (f" (success from {success.src_ip})" if success.src_ip
                   else "") + ". Verify this was the account owner.",
                evidence=success.message, actor=success.actor,
                src_ip=success.src_ip, failure_count=len(prior),
                at=_iso(success.ts)))
        if success.actor == "root" and success.src_ip and \
                not _ip_suppressed(success.src_ip):
            findings.append(_finding(
                Severity.HIGH, "root-remote-login",
                "Direct remote root login",
                f"Root authenticated directly from {success.src_ip} in "
                "the provided log; direct root remote login bypasses "
                "per-user accountability.",
                evidence=success.message, src_ip=success.src_ip,
                at=_iso(success.ts)))

    # impossible travel / rapid country change from provided geo fields
    succ_by_actor: Dict[str, List[ForensicEvent]] = defaultdict(list)
    for e in successes:
        if e.actor and e.ts:
            succ_by_actor[e.actor].append(e)
    for actor, evs in sorted(succ_by_actor.items()):
        evs.sort(key=lambda e: e.ts)
        for prev, cur in zip(evs, evs[1:]):
            hours = (cur.ts - prev.ts).total_seconds() / 3600.0
            if hours < 0:
                continue
            p_lat, p_lon = prev.fields.get("lat"), prev.fields.get("lon")
            c_lat, c_lon = cur.fields.get("lat"), cur.fields.get("lon")
            if None not in (p_lat, p_lon, c_lat, c_lon):
                dist = _haversine_km(p_lat, p_lon, c_lat, c_lon)
                speed = dist / hours if hours > 0 else float("inf")
                if dist > 500 and speed > max_speed_kmh:
                    findings.append(_finding(
                        Severity.HIGH, "impossible-travel",
                        f"Impossible travel for {actor}",
                        f"Successful logins for {actor} are {dist:.0f} km "
                        f"apart {hours * 60:.0f} minutes apart "
                        f"({prev.fields.get('city', prev.fields.get('country', '?'))}"
                        f" -> {cur.fields.get('city', cur.fields.get('country', '?'))})"
                        " based on geo fields in the provided events.",
                        evidence=cur.message, actor=actor,
                        distance_km=round(dist), minutes=round(hours * 60)))
                    continue
            p_country = str(prev.fields.get("country") or "")
            c_country = str(cur.fields.get("country") or "")
            if p_country and c_country and p_country != c_country and \
                    hours <= 1.0:
                findings.append(_finding(
                    Severity.MEDIUM, "rapid-country-change",
                    f"Rapid country change for {actor}",
                    f"Successful logins for {actor} moved "
                    f"{p_country} -> {c_country} within "
                    f"{hours * 60:.0f} minutes (provided geo fields).",
                    evidence=cur.message, actor=actor,
                    from_country=p_country, to_country=c_country))

    for e in events:
        if e.kind == "sudo":
            command = str(e.fields.get("command") or "")
            base = os.path.basename(command.split()[0]) if command.split() else ""
            if base.lower() in _SHELL_COMMANDS or \
                    re.search(r"\bsudo\s+-[is]\b", e.message):
                findings.append(_finding(
                    Severity.MEDIUM, "sudo-shell",
                    f"Sudo to shell by {e.actor or 'unknown'}",
                    f"{e.actor or 'A user'} used sudo to run a shell"
                    + (f" ({command})" if command else "")
                    + " in the provided log.",
                    evidence=e.message, actor=e.actor, at=_iso(e.ts)))
        elif e.kind == "privilege_use" and \
                e.fields.get("target_user") == "root":
            findings.append(_finding(
                Severity.LOW, "root-session-opened",
                "Root session opened",
                "A session was opened for root"
                + (f" by {e.actor}" if e.actor else "")
                + " in the provided log.",
                evidence=e.message, actor=e.actor, at=_iso(e.ts),
                confidence="POSSIBLE"))
        elif e.kind == "log_cleared":
            findings.append(_finding(
                Severity.HIGH, "log-cleared",
                "Audit log cleared event",
                "The provided events contain a log-cleared record "
                "(e.g. Windows EventID 1102).",
                evidence=e.message, at=_iso(e.ts)))
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Web analysis
# --------------------------------------------------------------------------

_SCANNER_PATHS = (
    "/.env", "/.git/", "/.git/config", "/.aws/", "/wp-admin", "/wp-login",
    "/phpmyadmin", "/actuator", "/.svn/", "/backup.sql", "/db.sql",
    "/config.php.bak", "/.ds_store", "/server-status", "/.well-known/security.txt.bak",
    "/adminer", "/.ssh/", "/id_rsa", "/web.config",
    "/.docker/", "/vendor/phpunit", "/solr/", "/manager/html",
    "/.terraform", "/.npmrc", "/.pypirc",
)
_SCANNER_UAS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei",
                "dirbuster", "gobuster", "hydra", "wpscan", "acunetix",
                "nessus", "openvas", "libwww-perl")
_INJECTION_PATTERNS: List[Tuple[str, str]] = [
    (r"union\s+(all\s+)?select", "SQL UNION SELECT"),
    (r"'\s*or\s+'?\d+'?\s*=\s*'?\d+", "SQL tautology"),
    (r"\bor\s+1\s*=\s*1\b", "SQL tautology"),
    (r"<script\b", "script tag"),
    (r"javascript\s*:", "javascript: URI"),
    (r"\$\{jndi\s*:", "JNDI lookup string"),
    (r"(?:;|\||&&|`)\s*(cat|id|whoami|uname|curl|wget|bash|sh)\b",
     "shell command chaining"),
    (r"\$\([^)]+\)", "shell command substitution"),
    (r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(", "time-delay function"),
    (r"xp_cmdshell", "xp_cmdshell"),
    (r"\x00|%00", "null byte"),
    (r"onerror\s*=|onload\s*=", "inline event handler"),
]
_TRAVERSAL_RE = re.compile(
    r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self|win\.ini|"
    r"boot\.ini|\.\.;/)", re.I)


def _decoded_path(path: str) -> str:
    out = str(path or "")
    for _ in range(2):
        decoded = urllib.parse.unquote(out)
        if decoded == out:
            break
        out = decoded
    return out


def _web_signals(event: ForensicEvent) -> List[str]:
    """Signal labels for a web event (shared by web + correlation)."""
    path = _decoded_path(str(event.fields.get("path") or ""))
    low = path.lower()
    signals: List[str] = []
    if any(p in low for p in _SCANNER_PATHS):
        signals.append("scanner-path")
    if _TRAVERSAL_RE.search(path):
        signals.append("traversal")
    for pattern, _label in _INJECTION_PATTERNS:
        if re.search(pattern, path, re.I):
            signals.append("injection")
            break
    ua = str(event.fields.get("user_agent") or "").lower()
    if any(s in ua for s in _SCANNER_UAS):
        signals.append("scanner-ua")
    return signals


def analyze_web(events: Sequence[ForensicEvent], *,
                not_found_count: int = 20,
                server_error_count: int = 10,
                server_error_window_seconds: int = 900) -> List[Finding]:
    """Web access-log detectors; patterns are observations, not proof
    that any request succeeded or exploited anything."""
    findings: List[Finding] = []
    web = [e for e in events if e.kind == "web_request"]
    by_ip: Dict[str, List[ForensicEvent]] = defaultdict(list)
    for e in web:
        by_ip[e.src_ip or "unknown"].append(e)

    for ip, evs in sorted(by_ip.items()):
        scanner_paths = [e for e in evs if "scanner-path" in _web_signals(e)]
        if scanner_paths:
            paths = sorted({str(e.fields.get("path")) for e in scanner_paths})
            ok = any(int(e.fields.get("status") or 0) == 200
                     for e in scanner_paths)
            findings.append(_finding(
                Severity.HIGH if ok else Severity.MEDIUM,
                "web-scanner-path",
                f"Sensitive-path probing from {ip}",
                f"{len(scanner_paths)} request(s) from {ip} hit "
                f"sensitive/scanner paths ({', '.join(paths[:5])})"
                + ("; at least one returned 200." if ok else "."),
                evidence=scanner_paths[0].message, src_ip=ip,
                paths=paths[:10], count=len(scanner_paths)))
        traversal = [e for e in evs if "traversal" in _web_signals(e)]
        if traversal:
            findings.append(_finding(
                Severity.MEDIUM, "web-traversal-pattern",
                f"Path-traversal pattern from {ip}",
                f"{len(traversal)} request(s) from {ip} contain "
                "traversal sequences or OS file paths (observation "
                "only; success is not established).",
                evidence=traversal[0].message, src_ip=ip,
                count=len(traversal)))
        injection: List[Tuple[ForensicEvent, str]] = []
        for e in evs:
            path = _decoded_path(str(e.fields.get("path") or ""))
            for pattern, label in _INJECTION_PATTERNS:
                if re.search(pattern, path, re.I):
                    injection.append((e, label))
                    break
        if injection:
            labels = sorted({label for _e, label in injection})
            findings.append(_finding(
                Severity.MEDIUM, "web-injection-pattern",
                f"Injection pattern from {ip}",
                f"{len(injection)} request(s) from {ip} contain "
                f"injection-like patterns ({', '.join(labels)}). "
                "Observation only; exploitation is not established.",
                evidence=injection[0][0].message, src_ip=ip,
                patterns=labels, count=len(injection)))
        scanner_ua = [e for e in evs if "scanner-ua" in _web_signals(e)]
        if scanner_ua:
            uas = sorted({str(e.fields.get("user_agent"))
                          for e in scanner_ua})
            findings.append(_finding(
                Severity.MEDIUM, "web-scanner-user-agent",
                f"Scanner user-agent from {ip}",
                f"Requests from {ip} carry scanner-like user agents "
                f"({'; '.join(uas[:3])}).",
                evidence=scanner_ua[0].message, src_ip=ip,
                user_agents=uas[:5], count=len(scanner_ua)))
        empty_ua = [e for e in evs
                    if e.fields.get("user_agent") is not None
                    and str(e.fields.get("user_agent")).strip() in ("", "-")]
        if empty_ua:
            findings.append(_finding(
                Severity.LOW, "web-empty-user-agent",
                f"Empty user-agent from {ip}",
                f"{len(empty_ua)} request(s) from {ip} have an empty "
                "user agent.",
                evidence=empty_ua[0].message, src_ip=ip,
                count=len(empty_ua), confidence="POSSIBLE"))
        not_found = [e for e in evs
                     if int(e.fields.get("status") or 0) == 404]
        distinct = {str(e.fields.get("path")) for e in not_found}
        if len(distinct) >= not_found_count:
            findings.append(_finding(
                Severity.MEDIUM, "web-404-scan",
                f"404 path scan from {ip}",
                f"{ip} requested {len(distinct)} distinct paths that "
                "returned 404, consistent with path enumeration.",
                evidence=not_found[0].message, src_ip=ip,
                distinct_paths=len(distinct)))
        server_errors = [e for e in evs
                         if 500 <= int(e.fields.get("status") or 0) < 600]
        for cluster in _window_clusters(server_errors,
                                        server_error_window_seconds,
                                        server_error_count):
            findings.append(_finding(
                Severity.MEDIUM, "web-5xx-burst",
                f"5xx burst involving {ip}",
                f"{len(cluster)} server-error responses to {ip} within "
                f"{server_error_window_seconds // 60} minutes; check "
                "whether probing is erroring the application.",
                evidence=cluster[0].message, src_ip=ip,
                count=len(cluster)))
        uas = {str(e.fields.get("user_agent") or "") for e in evs}
        uas.discard("")
        if len(uas) >= 5:
            findings.append(_finding(
                Severity.LOW, "web-ua-churn",
                f"User-agent churn from {ip}",
                f"{ip} presented {len(uas)} distinct user agents in "
                "the provided log (possible UA rotation or shared NAT).",
                evidence=evs[0].message, src_ip=ip,
                distinct_user_agents=len(uas), confidence="POSSIBLE"))
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Timeline + correlation
# --------------------------------------------------------------------------

def build_timeline(events: Sequence[ForensicEvent], *,
                   gap_seconds: int = 21600, burst_count: int = 20,
                   burst_window_seconds: int = 300,
                   max_events: int = 1000) -> Dict[str, Any]:
    """Sorted UTC timeline with gaps, bursts, first/last seen."""
    ordered = sorted(events, key=lambda e: (e.ts is None, e.ts))
    timed = [e for e in ordered if e.ts]
    gaps = []
    for prev, cur in zip(timed, timed[1:]):
        seconds = int((cur.ts - prev.ts).total_seconds())
        if seconds >= gap_seconds:
            gaps.append({"from": _iso(prev.ts), "to": _iso(cur.ts),
                         "seconds": seconds})
    bursts = []
    for cluster in _window_clusters(timed, burst_window_seconds, burst_count):
        bursts.append({"start": _iso(cluster[0].ts),
                       "end": _iso(cluster[-1].ts),
                       "count": len(cluster),
                       "kinds": dict(Counter(e.kind for e in cluster))})

    def _first_last(key_fn) -> Dict[str, Dict[str, Any]]:
        buckets: Dict[str, List[ForensicEvent]] = defaultdict(list)
        for e in timed:
            key = key_fn(e)
            if key:
                buckets[key].append(e)
        return {k: {"first_seen": _iso(v[0].ts), "last_seen": _iso(v[-1].ts),
                    "count": len(v)}
                for k, v in sorted(buckets.items())}

    return {
        "events": [e.to_dict() for e in ordered[:max_events]],
        "truncated": len(ordered) > max_events,
        "total_events": len(ordered),
        "timed_events": len(timed),
        "start": _iso(timed[0].ts) if timed else "",
        "end": _iso(timed[-1].ts) if timed else "",
        "kinds": dict(Counter(e.kind for e in ordered)),
        "gaps": gaps[:50],
        "bursts": bursts[:50],
        "actors": _first_last(lambda e: e.actor),
        "sources": _first_last(lambda e: e.src_ip),
    }


def correlate_events(events: Sequence[ForensicEvent], *,
                     window_seconds: int = 1800) -> List[Finding]:
    """Cross-event correlation windows over provided events."""
    findings: List[Finding] = []
    timed = sorted([e for e in events if e.ts], key=lambda e: e.ts)

    downloads = [e for e in timed if e.kind == "download"]
    execs = [e for e in timed if e.kind == "exec"]
    # Index execs by actor and by host (time-sorted) so each download
    # bisects to its earliest in-window match instead of scanning every
    # exec: O((D+E) log E) rather than O(D*E).  The (ts, index) key keeps
    # the original "first exec in time order" tie-break exact.
    exec_by_actor: Dict[str, list] = defaultdict(list)
    exec_by_host: Dict[str, list] = defaultdict(list)
    for idx, ex in enumerate(execs):
        if ex.actor:
            exec_by_actor[ex.actor].append((ex.ts, idx, ex))
        if ex.host:
            exec_by_host[ex.host].append((ex.ts, idx, ex))

    def _earliest_exec(dl):
        best = None
        deadline = dl.ts + timedelta(seconds=window_seconds)
        for index, key in ((exec_by_actor, dl.actor),
                           (exec_by_host, dl.host)):
            if not key:
                continue
            entries = index.get(key) or []
            pos = bisect.bisect_left(entries, (dl.ts, -1))
            if pos < len(entries) and entries[pos][0] <= deadline:
                if best is None or entries[pos][:2] < best[:2]:
                    best = entries[pos]
        return best[2] if best else None

    for dl in downloads:
        dl_file = str(dl.fields.get("file") or dl.fields.get("path") or "")
        dl_base = os.path.basename(dl_file) if dl_file else ""
        ex = _earliest_exec(dl)
        if ex is None:
            continue
        delta = (ex.ts - dl.ts).total_seconds()
        ex_text = str(ex.fields.get("command") or ex.message)
        file_match = bool(dl_base and dl_base in ex_text)
        findings.append(_finding(
            Severity.HIGH if file_match else Severity.MEDIUM,
            "download-then-exec",
            "Download followed by execution",
            f"A download by {dl.actor or 'unknown'}"
            + (f" on {dl.host}" if dl.host else "")
            + f" was followed {int(delta // 60)} minute(s) later by "
            "a process execution"
            + (f" referencing {dl_base}" if file_match else "")
            + " in the provided events.",
            evidence=ex.message, actor=dl.actor, host=dl.host,
            file=dl_base, minutes=round(delta / 60, 1)))

    scanner_ips: Dict[str, ForensicEvent] = {}
    for e in timed:
        if e.kind == "web_request" and e.src_ip and _web_signals(e):
            scanner_ips.setdefault(e.src_ip, e)
    for e in timed:
        if e.kind != "auth_success" or not e.src_ip:
            continue
        probe = scanner_ips.get(e.src_ip)
        if probe and 0 <= (e.ts - probe.ts).total_seconds() <= 3600:
            findings.append(_finding(
                Severity.HIGH, "scanner-then-auth-success",
                f"Auth success from probing source {e.src_ip}",
                f"{e.src_ip} sent scanner-like web requests and then "
                f"authenticated successfully as {e.actor or 'unknown'} "
                "within an hour in the provided events.",
                evidence=e.message, src_ip=e.src_ip, actor=e.actor,
                at=_iso(e.ts)))
    return findings[:MAX_FINDINGS]


def correlate_cross_source(
    events: Sequence[ForensicEvent],
    *,
    allowlist: Optional[Iterable[str]] = None,
    sigma_findings: Optional[Sequence[Finding]] = None,
    window_seconds: int = 1800,
    extended_window_seconds: int = 3600,
) -> List[Finding]:
    """Wave 5 cross-source correlation over normalized events and Sigma hits."""
    from .forensics_evtx import _PRIVILEGED_GROUPS, _SUSPICIOUS_CMD_RE, _SUSPICIOUS_PS_RE

    findings: List[Finding] = []
    timed = sorted([e for e in events if e.ts], key=lambda e: e.ts)

    # 1. Auth failures -> privilege escalation (same actor or host)
    fails_by_actor: Dict[str, List[ForensicEvent]] = defaultdict(list)
    priv_events: List[ForensicEvent] = []
    for e in timed:
        if e.kind == "auth_failure" and e.actor:
            fails_by_actor[e.actor].append(e)
        elif e.kind in ("privilege_use", "sudo", "group_change"):
            priv_events.append(e)
    for priv in priv_events:
        if not priv.actor:
            continue
        prior = [
            f for f in fails_by_actor.get(priv.actor, [])
            if 0 <= (priv.ts - f.ts).total_seconds() <= window_seconds
        ]
        if len(prior) >= 3:
            findings.append(_finding(
                Severity.HIGH, "corr-auth-fail-then-priv-esc",
                f"Auth failures followed by privilege activity for {priv.actor}",
                f"{priv.actor} had {len(prior)} failed logins within "
                f"{window_seconds // 60} minutes before {priv.kind}"
                + (f" on {priv.host}" if priv.host else "") + ".",
                evidence=priv.message, actor=priv.actor, host=priv.host,
                failure_count=len(prior), at=_iso(priv.ts),
            ))

    # 2. Account created -> privileged group membership or auth success
    created = [e for e in timed if e.kind == "account_created"]
    for acct_ev in created:
        new_user = str(acct_ev.fields.get("TargetUserName") or acct_ev.actor or "").strip()
        if not new_user:
            continue
        low_user = new_user.lower()
        for ev in timed:
            delta = (ev.ts - acct_ev.ts).total_seconds()
            if delta < 0 or delta > extended_window_seconds:
                continue
            if ev.kind == "group_change":
                grp = str(ev.fields.get("TargetUserName") or "").strip().lower()
                member = str(ev.fields.get("MemberName") or ev.message).lower()
                if low_user in member and (grp in _PRIVILEGED_GROUPS or not grp):
                    findings.append(_finding(
                        Severity.HIGH, "corr-account-created-then-priv",
                        f"Newly created account added to privileged group: {new_user}",
                        f"Account {new_user} was created and added to "
                        f"{ev.fields.get('TargetUserName') or 'a group'} within "
                        f"{int(delta // 60)} minute(s).",
                        evidence=ev.message, actor=new_user, host=ev.host,
                        group=str(ev.fields.get("TargetUserName") or ""),
                        minutes=round(delta / 60, 1),
                    ))
                    break

    # 3. Suspicious exec / script -> persistence (service / task / Run key)
    def _is_suspicious_exec(ev: ForensicEvent) -> bool:
        if ev.kind == "exec":
            cmd = str(ev.fields.get("CommandLine") or ev.message)
            return bool(_SUSPICIOUS_CMD_RE.search(cmd))
        if ev.kind == "script_block":
            sb = str(ev.fields.get("ScriptBlockText") or ev.message)
            return bool(_SUSPICIOUS_PS_RE.search(sb))
        return False

    susp_by_host: Dict[str, List[ForensicEvent]] = defaultdict(list)
    persist_by_host: Dict[str, List[ForensicEvent]] = defaultdict(list)
    for e in timed:
        if not e.host:
            continue
        if _is_suspicious_exec(e):
            susp_by_host[e.host].append(e)
        if e.kind in ("service_install", "scheduled_task"):
            persist_by_host[e.host].append(e)
        elif e.kind == "registry_event":
            tgt = str(e.fields.get("TargetObject") or e.message).lower()
            if "\\currentversion\\run" in tgt:
                persist_by_host[e.host].append(e)
    for host, p_evs in sorted(persist_by_host.items()):
        s_evs = susp_by_host.get(host) or []
        if not s_evs:
            continue
        for p in p_evs:
            prior = [s for s in s_evs if 0 <= (p.ts - s.ts).total_seconds() <= window_seconds]
            if prior:
                delta = (p.ts - prior[-1].ts).total_seconds()
                findings.append(_finding(
                    Severity.HIGH, "corr-exec-then-persistence",
                    f"Suspicious execution followed by persistence on {host}",
                    f"Suspicious execution on {host} was followed "
                    f"{int(delta // 60)} minute(s) later by {p.kind}.",
                    evidence=p.message, host=host, actor=p.actor,
                    persistence_kind=p.kind, minutes=round(delta / 60, 1),
                ))
                break

    # 4. Suspicious activity -> audit log cleared (anti-forensics)
    susp_kinds = {
        "account_created", "group_change", "service_install",
        "scheduled_task", "remote_thread", "process_access",
    }
    clears = [e for e in timed if e.kind == "log_cleared" and e.host]
    for clr in clears:
        prior = [
            e for e in timed
            if e.host == clr.host
            and e is not clr
            and 0 <= (clr.ts - e.ts).total_seconds() <= extended_window_seconds
            and (e.kind in susp_kinds or _is_suspicious_exec(e))
        ]
        if prior:
            findings.append(_finding(
                Severity.CRITICAL, "corr-log-cleared-after-activity",
                f"Audit log cleared after suspicious activity on {clr.host}",
                f"Audit log clearing on {clr.host} followed "
                f"{len(prior)} suspicious event(s) within "
                f"{extended_window_seconds // 60} minutes.",
                evidence=clr.message, host=clr.host, actor=clr.actor,
                prior_count=len(prior), at=_iso(clr.ts),
            ))

    # 5. Public IOC shared across >= 2 distinct input sources
    ioc_sources: Dict[Tuple[str, str], set] = defaultdict(set)
    allow = {str(a).strip().lower() for a in (allowlist or []) if str(a).strip()}
    for e in events:
        if not e.source:
            continue
        blob_parts = [e.src_ip, e.message]
        for k in ("IpAddress", "SourceIp", "CommandLine", "ScriptBlockText", "url", "path"):
            v = e.fields.get(k)
            if v:
                blob_parts.append(str(v))
        for ioc in extract_iocs(" ".join(blob_parts), allowlist=allow):
            if ioc.type in ("ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"):
                ioc_sources[(ioc.type, ioc.value.lower())].add(e.source)
    for (itype, ival), srcs in sorted(ioc_sources.items()):
        if len(srcs) >= 2:
            findings.append(_finding(
                Severity.MEDIUM, "corr-ioc-shared-across-sources",
                f"IOC {ival} observed across {len(srcs)} sources",
                f"Public indicator ({itype}) {ival} appeared across multiple "
                f"independent evidence sources: {', '.join(sorted(srcs)[:6])}.",
                evidence=f"{itype}={ival} sources={', '.join(sorted(srcs)[:6])}",
                ioc_type=itype, ioc_value=ival, sources=sorted(srcs)[:10],
                confidence="LIKELY",
            ))

    # 6. Sigma multi-rule chain sharing host or actor
    if sigma_findings:
        by_entity: Dict[Tuple[str, str], Dict[str, Finding]] = defaultdict(dict)
        for sf in sigma_findings:
            sid = str(sf.metadata.get("sigma_id") or "")
            if not sid:
                continue
            for host in sf.metadata.get("hosts") or []:
                if host:
                    by_entity[("host", host)][sid] = sf
            for actor in sf.metadata.get("actors") or []:
                if actor:
                    by_entity[("actor", actor)][sid] = sf
        for (etype, eval_), rule_map in sorted(by_entity.items()):
            if len(rule_map) >= 2:
                ids = sorted(rule_map.keys())
                titles = [str(rule_map[i].metadata.get("sigma_title") or i) for i in ids[:5]]
                findings.append(_finding(
                    Severity.HIGH, "corr-sigma-chain",
                    f"Multi-stage Sigma alert chain on {etype} {eval_}",
                    f"{len(ids)} distinct Sigma rules matched {etype} '{eval_}': "
                    f"{', '.join(titles)}.",
                    evidence=", ".join(titles),
                    entity_type=etype, entity=eval_, sigma_ids=ids[:20],
                    confidence="LIKELY",
                ))
    return findings[:MAX_FINDINGS]
# --------------------------------------------------------------------------

_EXEC_EXTS = {".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1",
              ".vbs", ".js", ".jse", ".wsf", ".wsh", ".hta", ".jar",
              ".msi", ".elf", ".sh", ".bash", ".py", ".pl", ".rb",
              ".lnk", ".reg", ".cpl", ".ocx", ".sys", ".so", ".dylib",
              ".app", ".dmg", ".pkg", ".deb", ".rpm"}
_DOC_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
             ".jpg", ".jpeg", ".png", ".gif", ".txt", ".zip", ".rar",
             ".7z", ".tar", ".gz", ".mp3", ".mp4", ".csv", ".rtf"}
_USER_WRITABLE_MARKERS = (
    "\\appdata\\", "\\temp\\", "\\tmp\\", "\\users\\public\\",
    "\\downloads\\", "/tmp/", "/dev/shm/", "/var/tmp/", "\\programdata\\",
    "/home/", "\\users\\",
)
_MASQUERADE = {
    "svchost.exe": ("\\windows\\system32\\", "\\windows\\syswow64\\"),
    "lsass.exe": ("\\windows\\system32\\",),
    "csrss.exe": ("\\windows\\system32\\",),
    "smss.exe": ("\\windows\\system32\\",),
    "winlogon.exe": ("\\windows\\system32\\",),
    "services.exe": ("\\windows\\system32\\",),
    "spoolsv.exe": ("\\windows\\system32\\",),
    "rundll32.exe": ("\\windows\\system32\\", "\\windows\\syswow64\\"),
    "dllhost.exe": ("\\windows\\system32\\", "\\windows\\syswow64\\"),
    "conhost.exe": ("\\windows\\system32\\",),
    "explorer.exe": ("\\windows\\",),
    "systemd": ("/usr/lib/systemd/", "/lib/systemd/"),
    "sshd": ("/usr/sbin/", "/usr/bin/"),
    "cron": ("/usr/sbin/", "/usr/bin/"),
}
_BIDI_CONTROLS = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
                  "\u2066", "\u2067", "\u2068", "\u2069", "\u200b",
                  "\u200e", "\u200f", "\ufeff"}
_LS_LINE_RE = re.compile(
    r"^[bcdlps-][rwxstST-]{9}\s+\d+\s+\S+\s+\S+\s+(\d+)\s+"
    r"(?:\w{3}\s+\d{1,2}\s+[\d:]{4,5}|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})\s+(.+)$")


def _artifact_entries(listing: Any) -> Tuple[List[Dict[str, Any]],
                                             List[Dict[str, Any]]]:
    """Normalise a provided listing into (files, autoruns)."""
    files: List[Dict[str, Any]] = []
    autoruns: List[Dict[str, Any]] = []
    if isinstance(listing, dict):
        files = list(listing.get("files") or listing.get("artifacts") or [])
        autoruns = list(listing.get("autoruns") or
                        listing.get("autorun") or [])
        return files, autoruns
    if isinstance(listing, str):
        text = listing.strip()
        if text.startswith(("{", "[")):
            try:
                return _artifact_entries(json.loads(text))
            except (ValueError, RecursionError):
                pass
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            m = _LS_LINE_RE.match(line)
            if m:
                files.append({"path": m.group(2).strip(),
                              "size": int(m.group(1))})
            elif "/" in line or "\\" in line:
                files.append({"path": line})
        return files, autoruns
    if isinstance(listing, (list, tuple)):
        for item in listing:
            if isinstance(item, dict):
                if item.get("command") and (item.get("location") or
                                            item.get("name")) and \
                        not item.get("path"):
                    autoruns.append(item)
                else:
                    files.append(item)
            elif isinstance(item, str):
                sub_files, sub_auto = _artifact_entries(item)
                files.extend(sub_files)
                autoruns.extend(sub_auto)
    return files, autoruns


def _entry_path(entry: Dict[str, Any]) -> str:
    return str(entry.get("path") or entry.get("name") or
               entry.get("file") or entry.get("filename") or "")


def _entry_time(entry: Dict[str, Any], *keys: str) -> Optional[datetime]:
    for key in keys:
        if entry.get(key) is not None:
            parsed = parse_timestamp(entry[key])
            if parsed:
                return parsed
    return None


def _is_user_writable(path: str) -> bool:
    low = path.lower().replace("/", "\\") if "\\" in path else path.lower()
    markers = _USER_WRITABLE_MARKERS
    if "\\" in path:
        return any(m.replace("/", "\\") in low for m in markers)
    return any(m in path.lower() for m in markers if m.startswith("/"))


def analyze_artifacts(listing: Any, *,
                      autoruns: Optional[Sequence[Dict[str, Any]]] = None
                      ) -> List[Finding]:
    """Artifact-inventory detectors over a provided file listing."""
    files, found_autoruns = _artifact_entries(listing)
    all_autoruns = list(found_autoruns) + list(autoruns or [])
    findings: List[Finding] = []
    now = datetime.now(timezone.utc)

    for entry in files[:MAX_LINES]:
        if not isinstance(entry, dict):
            continue
        path = _entry_path(entry)
        if not path:
            continue
        name = re.split(r"[\\/]", path)[-1]
        low_name = name.lower()
        low_path = path.lower()
        exts = ["." + part.lower() for part in name.split(".")[1:]]
        ext = exts[-1] if exts else ""
        size = entry.get("size")
        mtime = _entry_time(entry, "mtime", "modified", "modified_at")
        ctime = _entry_time(entry, "ctime", "created", "created_at",
                            "birthtime", "creation_time")

        if any(c in name for c in _BIDI_CONTROLS):
            findings.append(_finding(
                Severity.HIGH, "artifact-unicode-spoof-name",
                "Unicode-spoofed file name",
                f"{path!r} contains bidirectional/zero-width control "
                "characters that can disguise its real extension.",
                evidence=path, file_path=path))
        if re.search(r"^[^:]+:[^\\/]+$", name) or \
                re.search(r"[\\/][^\\/:]+:[^\\/]+$", path):
            findings.append(_finding(
                Severity.MEDIUM, "artifact-ads-name",
                "Alternate-data-stream-like name",
                f"{path} has a colon stream suffix (ADS-like name) in "
                "the provided listing.",
                evidence=path, file_path=path))
        if len(exts) >= 2 and exts[-2] in _DOC_EXTS and ext in _EXEC_EXTS:
            findings.append(_finding(
                Severity.HIGH, "artifact-double-extension",
                "Double-extension executable",
                f"{path} disguises an executable extension ({ext}) "
                f"behind a document/archive extension ({exts[-2]}).",
                evidence=path, file_path=path))
        expected = _MASQUERADE.get(low_name)
        if expected and not any(marker in low_path.replace("/", "\\")
                                if "\\" in path else
                                marker in low_path
                                for marker in expected):
            findings.append(_finding(
                Severity.HIGH, "artifact-masquerade-name",
                f"System-binary name outside system directory: {name}",
                f"{path} uses the name of a Windows/system binary but "
                "is not in its expected directory.",
                evidence=path, file_path=path))
        elif ext in _EXEC_EXTS and _is_user_writable(path):
            hidden = "/." in path or "\\." in path or name.startswith(".")
            findings.append(_finding(
                Severity.MEDIUM, "artifact-suspicious-location",
                "Executable/script in user-writable location",
                f"{path} is an executable or script in a user-writable"
                + (" hidden" if hidden else "")
                + " location in the provided listing.",
                evidence=path, file_path=path,
                confidence="POSSIBLE"))
        if mtime and ctime and (ctime - mtime).total_seconds() >= 86400:
            findings.append(_finding(
                Severity.MEDIUM, "artifact-timestomp-indicator",
                "Timestomping indicator (mtime well before ctime)",
                f"{path} has mtime {_iso(mtime)} but ctime "
                f"{_iso(ctime)}. A large gap is a weak timestomping "
                "indicator (ctime semantics differ by OS; corroborate "
                "before concluding).",
                evidence=path, file_path=path, confidence="POSSIBLE",
                mtime=_iso(mtime), ctime=_iso(ctime)))
        if mtime and mtime > now + timedelta(days=7):
            findings.append(_finding(
                Severity.LOW, "artifact-future-timestamp",
                "Future file timestamp",
                f"{path} has a modification time in the future "
                f"({_iso(mtime)}).",
                evidence=path, file_path=path, confidence="POSSIBLE"))
        if ext in _EXEC_EXTS and size == 0:
            findings.append(_finding(
                Severity.LOW, "artifact-zero-byte-executable",
                "Zero-byte executable",
                f"{path} is a zero-byte executable/script in the "
                "provided listing.",
                evidence=path, file_path=path, confidence="POSSIBLE"))

    for entry in all_autoruns[:MAX_LINES]:
        if not isinstance(entry, dict):
            continue
        command = str(entry.get("command") or entry.get("value") or
                      entry.get("target") or "")
        name = str(entry.get("name") or "")
        location = str(entry.get("location") or entry.get("key") or "")
        if not command:
            continue
        target_match = re.search(r"[A-Za-z]:\\[^\"]+|/(?:[\w.-]+/)+[\w.-]+",
                                 command)
        target = target_match.group(0).strip() if target_match else command
        ext = os.path.splitext(target.strip("\"' "))[1].lower()
        script = ext in {".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta",
                         ".sh", ".py"}
        suspicious_cmd = bool(re.search(
            r"(?i)-encodedcommand|\s-enc\s|mshta\b|regsvr32\b.*/i:\s*https?|"
            r"rundll32\b.*javascript|certutil\b.*-urlcache|bitsadmin\b|"
            r"powershell\b.*(-w\s+hidden|-windowstyle\s+hidden|"
            r"downloadstring|invoke-expression|iex\s*\()|"
            r"\b(wscript|cscript)\b.*\.(vbs|js)", command))
        if suspicious_cmd and not (_is_user_writable(target) or script):
            findings.append(_finding(
                Severity.HIGH, "autorun-suspicious-command",
                f"Autorun entry with suspicious command: {name or target}",
                f"Autorun {name or '(unnamed)'}"
                + (f" at {location}" if location else "")
                + f" runs {redact_text(command, 160)}, which uses an "
                "encoded/download-cradle style command line.",
                evidence=command, file_path=target, autorun=name,
                location=location))
        elif _is_user_writable(target) or script:
            findings.append(_finding(
                Severity.HIGH if script and _is_user_writable(target)
                else Severity.MEDIUM,
                "autorun-user-writable",
                f"Autorun entry points at user-writable target: {name or target}",
                f"Autorun {name or '(unnamed)'}"
                + (f" at {location}" if location else "")
                + f" runs {redact_text(command, 160)}, a "
                + ("script" if script else "user-writable location")
                + " target.",
                evidence=command, file_path=target, autorun=name,
                location=location))
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class ForensicsResult:
    findings: List[Finding] = field(default_factory=list)
    iocs: List[IOC] = field(default_factory=list)
    events: List[ForensicEvent] = field(default_factory=list)
    timeline: Dict[str, Any] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "discovery": self.discovery,
            "differential": self.differential,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata}
                for f in self.findings],
            "iocs": [i.to_dict() for i in self.iocs],
            "timeline": self.timeline,
        }

    def to_scan_result(self) -> ScanResult:
        return ScanResult(
            scanner_name="forensics",
            description="Forensics/IR analysis of provided logs, events "
                        "and artifact listings (observed tier)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "discovery": self.discovery,
                      "differential": self.differential,
                      "iocs": [i.to_dict() for i in self.iocs],
                      "timeline": self.timeline,
                      "sources": list(self.sources),
                      "errors": list(self.errors)})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _finalize(findings: List[Finding], iocs: List[IOC],
              events: List[ForensicEvent], sources: List[str],
              errors: List[str], *,
              evtx_records: int = 0,
              binary_artifacts: Optional[List[Dict[str, Any]]] = None,
              sigma_rule_count: int = 0,
              sigma_match_count: int = 0,
              discovery: Optional[Dict[str, Any]] = None,
              differential: Optional[Dict[str, Any]] = None
              ) -> ForensicsResult:
    seen = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("kind"), f.title, f.file_path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("kind"))))
    unique = unique[:MAX_FINDINGS]
    timeline = build_timeline(events)
    bin_list = list(binary_artifacts or [])
    summary = {
        "events": len(events),
        "evtx_records": evtx_records,
        "binary_artifacts": len(bin_list),
        "sigma_rules": sigma_rule_count,
        "sigma_matches": sigma_match_count,
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_kind": dict(Counter(str(f.metadata.get("kind"))
                                for f in unique)),
        "event_kinds": dict(Counter(e.kind for e in events)),
        "iocs": len(iocs),
        "iocs_by_type": dict(Counter(i.type for i in iocs)),
        "sources": list(sources),
        "tier": TIER,
        "checks_total": _catalog_total(),
    }
    res = ForensicsResult(findings=unique, iocs=iocs, events=events,
                          timeline=timeline, summary=summary,
                          errors=errors, sources=sources,
                          discovery=discovery or {},
                          differential=differential or {})
    res.binary_artifact_details = bin_list  # type: ignore[attr-defined]
    return res


def _catalog_total() -> int:
    from .check_catalog import list_checks
    return len(list_checks("forensics"))


def discover_forensics_corpus(corpus, *, events=()):
    """Corpus discovery over evidence-source snapshots + event
    aggregates (app.forensics_diff, corpus-seeded offline,
    provided data only, nothing collected or probed)."""
    from .forensics_diff import discover_forensics_corpus as _discover
    return _discover(corpus, events=events)


def analyze_forensics_differential(baseline, current):
    """Snapshot differential between two evidence-source corpora
    (app.forensics_diff)."""
    from .forensics_diff import analyze_forensics_differential as _diff
    return _diff(baseline, current)


_CORPUS_KEYS = ("forensics_corpus", "source_snapshots",
                "evidence_sources")
_AGGREGATE_KEYS = ("event_aggregates", "source_events",
                   "forensic_event_aggregates")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _AGGREGATE_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def _split_bundle(data):
    """Split a corpus/differential bundle dict from evidence data.

    Returns (discovery, differential, extra_findings, rest).
    """
    bundle = dict(data)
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
    if corpus is not None or aggregates:
        found, discovery = discover_forensics_corpus(
            corpus if corpus is not None else [],
            events=aggregates if isinstance(aggregates, list)
            else [aggregates])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_forensics_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra, bundle


def analyze_forensics(data: Any, *, default_year: Optional[int] = None,
                      allowlist: Optional[Iterable[str]] = None,
                      sigma_rules: Optional[Any] = None,
                      use_builtin_sigma: bool = True
                      ) -> ForensicsResult:
    """Analyse a provided bundle.

    Accepted shapes: raw log text; a list of log lines / event dicts /
    artifact dicts; or a dict with ``logs`` ({name: text|lines} or list),
    ``events``, ``artifacts``/``files``, ``autoruns``, ``evtx_files``,
    ``binary_artifacts``, ``sigma_rules``, ``text`` (extra IOC source text)
    and ``allowlist``.  A dict may instead/additionally carry the
    Wave 27 bundle keys (``forensics_corpus``/``source_snapshots``
    + ``event_aggregates``, ``baseline_snapshot`` +
    ``current_snapshot``), analysed by app.forensics_diff and
    excluded from the evidence analysis.
    """
    from .forensics_evtx import (
        analyze_evtx_events,
        parse_binary_artifact_bytes,
        parse_evtx_bytes,
        parse_evtx_xml,
    )
    from .forensics_sigma import (
        BUILTIN_SIGMA_RULES,
        evaluate_sigma_rules,
        load_sigma_rules,
    )

    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    bundle_findings: List[Finding] = []
    if isinstance(data, dict) and any(k in data for k in _BUNDLE_KEYS):
        discovery, differential, bundle_findings, data = \
            _split_bundle(data)
    events: List[ForensicEvent] = []
    artifact_findings: List[Finding] = []
    binary_details: List[Dict[str, Any]] = []
    ioc_lines: List[str] = []
    sources: List[str] = []
    errors: List[str] = []
    allow = list(allowlist or [])
    evtx_records = 0
    extra_sigma_sources: List[Any] = []
    if sigma_rules is not None:
        extra_sigma_sources.append(sigma_rules)

    def add_logs(name: str, payload: Any) -> None:
        sources.append(name)
        if isinstance(payload, str):
            lines = payload.splitlines()
        elif isinstance(payload, (list, tuple)):
            lines = list(payload)
        else:
            errors.append(f"{name}: unsupported log payload")
            return
        ioc_lines.extend(str(x) for x in lines
                         if isinstance(x, str))
        events.extend(parse_log_lines(lines, source=name,
                                      default_year=default_year))

    if isinstance(data, str):
        add_logs("log", data)
    elif isinstance(data, (list, tuple)):
        dicts = [d for d in data if isinstance(d, dict)]
        if dicts and all(_entry_path(d) and not (
                d.get("event") or d.get("ts") or d.get("timestamp"))
                for d in dicts) and len(dicts) == len(data):
            sources.append("artifacts")
            artifact_findings.extend(analyze_artifacts(list(data)))
        else:
            add_logs("log", list(data))
    elif isinstance(data, dict):
        allow.extend(str(a) for a in data.get("allowlist") or [])
        logs = data.get("logs") or {}
        if isinstance(logs, dict):
            for name, payload in logs.items():
                add_logs(str(name), payload)
        elif isinstance(logs, (list, tuple)):
            add_logs("logs", list(logs))
        if data.get("events"):
            sources.append("events")
            ev_list = list(data["events"])
            # Preserve already-parsed ForensicEvent objects.
            raw_ev = []
            for item in ev_list:
                if isinstance(item, ForensicEvent):
                    events.append(item)
                    if item.message:
                        ioc_lines.append(item.message)
                else:
                    raw_ev.append(item)
            if raw_ev:
                events.extend(parse_log_lines(raw_ev,
                                              source="events",
                                              default_year=default_year))
                ioc_lines.extend(json.dumps(e, default=str)
                                 for e in raw_ev
                                 if isinstance(e, dict))
        evtx_records += int(data.get("evtx_records") or 0)
        for item in data.get("evtx_files") or []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "evtx")
            sources.append(name)
            if item.get("bytes") is not None:
                parsed = parse_evtx_bytes(item["bytes"], source=name)
            elif item.get("xml") is not None:
                parsed = parse_evtx_xml(str(item["xml"]), source=name)
            else:
                continue
            events.extend(parsed.events)
            evtx_records += parsed.records
            errors.extend(parsed.errors)
        for item in data.get("binary_artifacts") or []:
            if not isinstance(item, dict):
                continue
            if item.get("bytes") is not None or item.get("data") is not None:
                name = str(item.get("name") or item.get("path") or "artifact")
                raw = item["bytes"] if item.get("bytes") is not None else item["data"]
                info = parse_binary_artifact_bytes(raw, name=name)
                artifact_findings.extend(info.findings)
                binary_details.append(info.to_dict())
                errors.extend(info.errors)
            elif item.get("type"):
                binary_details.append(dict(item))
        if data.get("binary_findings"):
            artifact_findings.extend(data["binary_findings"])
        if data.get("sigma_rules"):
            extra_sigma_sources.append(data["sigma_rules"])
        artifacts = data.get("artifacts", data.get("files"))
        if artifacts is not None or data.get("autoruns"):
            sources.append("artifacts")
            artifact_findings.extend(analyze_artifacts(
                artifacts if artifacts is not None else [],
                autoruns=data.get("autoruns") or []))
        if data.get("text"):
            sources.append("text")
            ioc_lines.extend(str(data["text"]).splitlines())
    else:
        errors.append(f"unsupported forensics input: {type(data).__name__}")

    compiled_rules = list(BUILTIN_SIGMA_RULES) if use_builtin_sigma else []
    for src in extra_sigma_sources:
        loaded, s_errs = load_sigma_rules(src)
        compiled_rules.extend(loaded)
        errors.extend(s_errs)
    sigma_findings = evaluate_sigma_rules(events, compiled_rules) if compiled_rules and events else []

    evtx_findings = analyze_evtx_events(events)
    iocs = extract_iocs(ioc_lines, allowlist=allow)
    corr_findings = (
        correlate_events(events)
        + correlate_cross_source(events, allowlist=allow, sigma_findings=sigma_findings)
    )
    findings = (
        bundle_findings
        + analyze_auth(events)
        + analyze_web(events)
        + evtx_findings
        + sigma_findings
        + corr_findings
        + artifact_findings
    )
    return _finalize(
        findings, iocs, events, sources, errors,
        evtx_records=evtx_records,
        binary_artifacts=binary_details,
        sigma_rule_count=len(compiled_rules),
        sigma_match_count=len(sigma_findings),
        discovery=discovery,
        differential=differential,
    )


def analyze_forensics_paths(paths: Sequence[str], *,
                            default_year: Optional[int] = None,
                            allowlist: Optional[Iterable[str]] = None
                            ) -> ForensicsResult:
    """Analyse provided files/directories (logs, EVTX, PE/ELF/LNK/Prefetch,
    Sigma YAML, JSON bundles, listings).

    Bounded: at most MAX_FILES files, MAX_FILE_BYTES each (32 MB for EVTX).
    Unreadable paths are recorded in ``errors`` rather than raising.
    """
    from .forensics_evtx import (
        MAX_EVTX_BYTES,
        detect_binary_artifact_type,
        parse_binary_artifact_bytes,
        parse_evtx_bytes,
        parse_evtx_xml,
    )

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
    merged_logs: Dict[str, Any] = {}
    bundle: Dict[str, Any] = {
        "logs": merged_logs,
        "events": [],
        "artifacts": [],
        "autoruns": [],
        "binary_artifacts": [],
        "binary_findings": [],
        "sigma_rules": [],
        "evtx_records": 0,
    }
    for path in files[:MAX_FILES]:
        name = os.path.basename(path)
        lower = name.lower()
        try:
            cap = MAX_EVTX_BYTES if lower.endswith(".evtx") else MAX_FILE_BYTES
            if os.path.getsize(path) > cap:
                errors.append(f"{name}: skipped, exceeds size cap")
                continue
            with open(path, "rb") as fh:
                raw_bytes = fh.read()
        except OSError as exc:
            errors.append(f"{name}: {exc.strerror or exc}")
            continue
        btype = detect_binary_artifact_type(raw_bytes)
        if btype == "evtx" or lower.endswith(".evtx"):
            parsed = parse_evtx_bytes(raw_bytes, source=name)
            bundle["events"].extend(parsed.events)
            bundle["evtx_records"] += parsed.records
            errors.extend(parsed.errors)
            continue
        if btype in ("pe", "elf", "lnk", "prefetch", "prefetch_compressed"):
            info = parse_binary_artifact_bytes(raw_bytes, name=name)
            bundle["binary_artifacts"].append(info.to_dict())
            bundle["binary_findings"].extend(info.findings)
            errors.extend(info.errors)
            continue
        text = raw_bytes.decode("utf-8", errors="ignore")
        if lower.endswith((".yml", ".yaml")):
            if ".sigma." in lower or ("detection:" in text and "condition:" in text):
                from .forensics_sigma import load_sigma_rules
                loaded_docs_text = text
                # Parse immediately to validate and collect rules as dicts/raw
                _r, _e = load_sigma_rules(loaded_docs_text)
                if _e:
                    errors.extend(f"{name}: {e}" for e in _e)
                elif _r:
                    from .ingest import parse_yaml_bounded
                    pv = parse_yaml_bounded(loaded_docs_text).value
                    if isinstance(pv, list):
                        bundle["sigma_rules"].extend(pv)
                    elif isinstance(pv, dict):
                        bundle["sigma_rules"].append(pv)
                continue
        if lower.endswith(".xml") and ("<Events" in text or "<Event " in text or "<Event>" in text):
            parsed = parse_evtx_xml(text, source=name)
            bundle["events"].extend(parsed.events)
            bundle["evtx_records"] += parsed.records
            errors.extend(parsed.errors)
            continue
        if lower.endswith(".json"):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                merged_logs[name] = text
                continue
            if isinstance(doc, dict) and any(
                    k in doc for k in ("logs", "events", "artifacts",
                                       "files", "autoruns", "allowlist",
                                       "sigma_rules") + _BUNDLE_KEYS):
                sub_logs = doc.get("logs") or {}
                if isinstance(sub_logs, dict):
                    merged_logs.update(sub_logs)
                elif isinstance(sub_logs, list):
                    merged_logs[name] = sub_logs
                bundle["events"].extend(doc.get("events") or [])
                bundle["artifacts"].extend(
                    doc.get("artifacts") or doc.get("files") or [])
                bundle["autoruns"].extend(doc.get("autoruns") or [])
                if doc.get("sigma_rules"):
                    sr = doc["sigma_rules"]
                    bundle["sigma_rules"].extend(sr if isinstance(sr, list) else [sr])
                for key in _BUNDLE_KEYS:
                    if doc.get(key) is not None:
                        bundle[key] = doc[key]
            elif isinstance(doc, list) and doc and all(
                    isinstance(d, dict) and _entry_path(d) and not (
                        d.get("event") or d.get("ts"))
                    for d in doc):
                bundle["artifacts"].extend(doc)
            elif isinstance(doc, list):
                bundle["events"].extend(doc)
            elif isinstance(doc, dict):
                bundle["events"].append(doc)
        elif lower.endswith((".jsonl", ".ndjson")):
            merged_logs[name] = text.splitlines()
        else:
            merged_logs[name] = text
    if not bundle["events"]:
        bundle.pop("events")
    if not bundle["artifacts"] and not bundle["autoruns"]:
        bundle.pop("artifacts")
        bundle.pop("autoruns")
    if not bundle["sigma_rules"]:
        bundle.pop("sigma_rules")
    if not bundle["binary_artifacts"]:
        bundle.pop("binary_artifacts")
    if not bundle["binary_findings"]:
        bundle.pop("binary_findings")
    result = analyze_forensics(bundle, default_year=default_year,
                               allowlist=allowlist)
    result.errors = errors + result.errors
    result.summary["files"] = len(files[:MAX_FILES])
    return result


class ForensicsScanner:
    """Scanner wrapper (same shape as the mobile/supply-chain lanes)."""

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "forensics"

    @property
    def description(self) -> str:
        return ("Forensics/IR analysis of provided logs, events and "
                "artifact listings (observed tier, offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "forensics_paths", []) or [])
        if not paths:
            result = ScanResult(scanner_name="forensics",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_forensics_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
