"""Authorized live DNS/SMTP/CT check rails for email_security + osint_defense.

Reuses the existing :mod:`app.live_specialists` rail primitives
(:class:`LiveCheckContext`, :class:`LiveChecker`, :class:`LiveResponse`,
:func:`normalize_live_target`, :func:`live_denied_metadata`) for
non-mutating, bounded, allowlisted, dry-run-by-default protocol checks:

* **DNS** (RFC 1035 wire query over UDP, stdlib only, no subprocess):
  resolves MX, TXT, A, AAAA, CNAME, CAA records. Follow-up targets
  (SPF ``include:``/``redirect=``, DMARC external ``_report._dmarc``,
  MX hosts, CNAME targets) are only queried when they pass the allowlist;
  out-of-scope targets are recorded in ``skipped_out_of_scope``.
* **SMTP** (read-only banner + ``EHLO`` + optional ``STARTTLS`` handshake):
  inspects greeting, advertised capabilities, pre-TLS ``AUTH``, and TLS
  protocol/certificate health, then sends ``QUIT``. Never sends
  ``MAIL FROM``, ``RCPT TO``, ``DATA``, or ``AUTH`` credentials.
* **CT** (read-only HTTP JSON GET via :class:`LiveChecker`):
  queries an operator-configured, allowlisted CT endpoint (no query
  string on operator input; domain is appended as a path segment).

All rails fail closed in both dry-run and execute modes.
"""

from __future__ import annotations

import ipaddress
import json
import os
import random
import re
import socket
import ssl
import struct
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .live_specialists import (
    LiveCheckContext,
    LiveChecker,
    LiveResponse,
    _METADATA_HOSTS,
    _redact,
    normalize_live_target,
)
from .models import Finding, Severity

MAX_DNS_PACKET = 4096
MAX_DNS_JUMPS = 16
MAX_SMTP_BANNER_BYTES = 4096
MAX_SMTP_LINES = 64
MAX_CT_ENTRIES = 500
MAX_CT_NAMES = 1000

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_DNS_TYPES: Dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "CAA": 257,
}

DEFAULT_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1")


def _reject_metadata_or_link_local(host: str) -> None:
    if host in _METADATA_HOSTS:
        raise ValueError(
            f"live target {host} is a cloud metadata endpoint; refused")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return
    if ip.is_link_local:
        raise ValueError(f"live target {host} is link-local; refused")


def normalize_live_domain(raw: Any) -> str:
    """Validate one bare domain/hostname for live DNS/CT checks."""
    text = str(raw or "").strip()
    if not text:
        raise ValueError("live domain target must not be empty")
    if "://" in text:
        raise ValueError(
            f"live domain must be a bare hostname, not a URL: {_redact(text)}")
    if any(ch in text for ch in ("/", "?", "#", "@", " ", "\t", "\r", "\n")):
        raise ValueError(f"invalid live domain target: {_redact(text)}")
    if ":" in text:
        raise ValueError(
            f"live domain must not include a port: {_redact(text)}")
    host = text.lower().rstrip(".")
    if not host or len(host) > 253:
        raise ValueError(f"invalid live domain length: {_redact(text)}")
    _reject_metadata_or_link_local(host)
    # Allow IPv4 literals only if not link-local/metadata (already checked);
    # otherwise enforce RFC 1035 label syntax (underscores allowed for
    # service/verification labels like _dmarc / _spf).
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    for label in labels:
        if not label or len(label) > 63:
            raise ValueError(f"invalid DNS label in target: {_redact(text)}")
        core = label.lstrip("_")
        if not core or not _DOMAIN_LABEL_RE.match(core):
            if label != "*":
                raise ValueError(
                    f"invalid DNS label in target: {_redact(text)}")
    return host


def normalize_live_smtp_target(raw: Any) -> Tuple[str, int]:
    """Validate one live SMTP target -> ``(host, port)``.

    Accepts ``host``, ``host:port``, ``[ipv6]:port``, or ``smtp://host[:port]``.
    Rejects non-smtp schemes, userinfo, paths, query strings, fragments,
    invalid ports, metadata endpoints, and link-local addresses.
    """
    text = str(raw or "").strip()
    if not text:
        raise ValueError("live SMTP target must not be empty")
    if "://" in text:
        parsed = urllib.parse.urlparse(text)
        if parsed.scheme.lower() not in ("smtp", "smtps"):
            raise ValueError(
                f"live SMTP target scheme must be smtp(s): {_redact(text)}")
        if parsed.username or parsed.password:
            raise ValueError(
                "live SMTP target must not embed credentials (userinfo)")
        if parsed.query or parsed.fragment or (parsed.path and parsed.path != "/"):
            raise ValueError(
                f"live SMTP target must not carry path/query: {_redact(text)}")
        host = (parsed.hostname or "").lower().rstrip(".")
        try:
            port = parsed.port
        except ValueError:
            raise ValueError(
                f"live SMTP target has an invalid port: {_redact(text)}")
        if port is None:
            port = 465 if parsed.scheme.lower() == "smtps" else 25
    else:
        if any(ch in text for ch in ("/", "?", "#", "@", " ", "\t", "\r", "\n")):
            raise ValueError(f"invalid live SMTP target: {_redact(text)}")
        parsed = urllib.parse.urlparse(f"smtp://{text}")
        host = (parsed.hostname or "").lower().rstrip(".")
        try:
            port = parsed.port
        except ValueError:
            raise ValueError(
                f"live SMTP target has an invalid port: {_redact(text)}")
        if port is None:
            port = 25
    if not host:
        raise ValueError(f"live SMTP target has no host: {_redact(text)}")
    if not (1 <= int(port) <= 65535):
        raise ValueError(
            f"live SMTP target port out of range (1-65535): {port}")
    _reject_metadata_or_link_local(host)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        normalize_live_domain(host)
    return host, int(port)


def build_ct_query_url(ct_endpoint: str, domain: str) -> str:
    """Validate CT base endpoint (no query string) and append domain segment."""
    base = normalize_live_target(ct_endpoint)
    dom = normalize_live_domain(domain)
    return urllib.parse.urljoin(
        base.rstrip("/") + "/", urllib.parse.quote(dom, safe=""))


# --------------------------------------------------------------------------
# Minimal stdlib RFC 1035 DNS UDP client (no subprocess, bounded)
# --------------------------------------------------------------------------

def _encode_qname(name: str) -> bytes:
    clean = name.strip().rstrip(".")
    out = bytearray()
    for label in clean.split("."):
        encoded = label.encode("idna")
        if not encoded or len(encoded) > 63:
            raise ValueError(f"invalid DNS label: {label!r}")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _decode_name(packet: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    pos = offset
    next_offset: Optional[int] = None
    jumps = 0
    size = len(packet)
    while pos < size:
        length = packet[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= size:
                break
            jumps += 1
            if jumps > MAX_DNS_JUMPS:
                raise ValueError("DNS compression pointer loop")
            pointer = ((length & 0x3F) << 8) | packet[pos + 1]
            if next_offset is None:
                next_offset = pos + 2
            pos = pointer
            continue
        pos += 1
        if pos + length > size:
            break
        labels.append(packet[pos:pos + length].decode("ascii", errors="replace"))
        pos += length
    return ".".join(labels), (next_offset if next_offset is not None else pos)


def _default_dns_servers() -> List[Tuple[str, int]]:
    servers: List[Tuple[str, int]] = []
    resolv = "/etc/resolv.conf"
    if os.path.isfile(resolv):
        try:
            with open(resolv, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    line = line.split("#", 1)[0].strip()
                    if line.lower().startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2:
                            servers.append((parts[1], 53))
        except OSError:
            pass
    return servers


def query_dns_udp(name: str, rtype: str,
                  server: Optional[Tuple[str, int]] = None,
                  timeout: float = 3.0) -> List[str]:
    """Perform a single RFC 1035 UDP DNS query (stdlib only, bounded)."""
    rt = str(rtype or "TXT").upper()
    qtype = _DNS_TYPES.get(rt)
    if qtype is None:
        raise ValueError(f"unsupported DNS record type: {rt}")
    servers = [server] if server else _default_dns_servers()
    if not servers:
        raise OSError("no system DNS resolver configured")

    txid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_qname(name) + struct.pack("!HH", qtype, 1)
    packet = header + question

    last_err: Optional[Exception] = None
    for host, port in servers[:2]:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.settimeout(min(max(float(timeout), 0.1), 10.0))
            sock.sendto(packet, (host, int(port)))
            data, _ = sock.recvfrom(MAX_DNS_PACKET)
        except OSError as exc:
            last_err = exc
            continue
        finally:
            sock.close()
        if len(data) < 12:
            continue
        resp_id, flags, qdcount, ancount, _, _ = struct.unpack(
            "!HHHHHH", data[:12])
        if resp_id != txid:
            continue
        rcode = flags & 0x0F
        if rcode == 3:  # NXDOMAIN
            return []
        if rcode != 0:
            return []
        offset = 12
        for _ in range(qdcount):
            _, offset = _decode_name(data, offset)
            offset += 4
        results: List[str] = []
        for _ in range(ancount):
            if offset >= len(data):
                break
            _, offset = _decode_name(data, offset)
            if offset + 10 > len(data):
                break
            atype, _, _, rdlen = struct.unpack(
                "!HHIH", data[offset:offset + 10])
            offset += 10
            if offset + rdlen > len(data):
                break
            rdata_start = offset
            rdata_end = offset + rdlen
            offset = rdata_end
            if atype != qtype:
                continue
            if rt == "TXT":
                pos = rdata_start
                chunks: List[str] = []
                while pos < rdata_end:
                    slen = data[pos]
                    pos += 1
                    chunks.append(
                        data[pos:min(pos + slen, rdata_end)].decode(
                            "utf-8", errors="replace"))
                    pos += slen
                results.append("".join(chunks))
            elif rt == "MX" and rdlen >= 3:
                pref = struct.unpack("!H", data[rdata_start:rdata_start + 2])[0]
                exchange, _ = _decode_name(data, rdata_start + 2)
                results.append(f"{pref} {exchange or '.'}")
            elif rt in ("CNAME", "NS"):
                target, _ = _decode_name(data, rdata_start)
                if target:
                    results.append(target)
            elif rt == "A" and rdlen == 4:
                results.append(socket.inet_ntop(socket.AF_INET,
                                                data[rdata_start:rdata_end]))
            elif rt == "AAAA" and rdlen == 16:
                results.append(socket.inet_ntop(socket.AF_INET6,
                                                data[rdata_start:rdata_end]))
            elif rt == "CAA" and rdlen >= 2:
                cflags = data[rdata_start]
                tag_len = data[rdata_start + 1]
                tag_end = min(rdata_start + 2 + tag_len, rdata_end)
                tag = data[rdata_start + 2:tag_end].decode(
                    "ascii", errors="replace")
                val = data[tag_end:rdata_end].decode(
                    "utf-8", errors="replace")
                results.append(f'{cflags} {tag} "{val}"')
        return results
    if last_err is not None:
        raise last_err
    return []


# --------------------------------------------------------------------------
# Safe read-only SMTP banner + EHLO + STARTTLS probe
# --------------------------------------------------------------------------

def _read_smtp_reply(sock: socket.socket) -> Tuple[int, List[str]]:
    buf = b""
    lines: List[str] = []
    while len(lines) < MAX_SMTP_LINES and len(buf) < MAX_SMTP_BANNER_BYTES:
        while b"\n" not in buf:
            chunk = sock.recv(1024)
            if not chunk:
                return (0, lines)
            buf += chunk
            if len(buf) >= MAX_SMTP_BANNER_BYTES:
                break
        raw, _, buf = buf.partition(b"\n")
        line = raw.decode("utf-8", errors="replace").rstrip("\r")
        lines.append(line[:512])
        if len(line) >= 4 and line[:3].isdigit() and line[3] == " ":
            return int(line[:3]), lines
        if len(line) == 3 and line.isdigit():
            return int(line), lines
    code = int(lines[-1][:3]) if lines and lines[-1][:3].isdigit() else 0
    return code, lines


def probe_smtp_banner(host: str, port: int = 25,
                      timeout: float = 5.0) -> Dict[str, Any]:
    """Read-only SMTP banner/EHLO/STARTTLS probe.

    Sends only ``EHLO webripper.local`` and ``QUIT`` (plus a ``STARTTLS``
    TLS handshake inspection when advertised). Never sends ``MAIL FROM``,
    ``RCPT TO``, ``DATA``, or authentication credentials.
    """
    tout = min(max(float(timeout), 0.1), 10.0)
    result: Dict[str, Any] = {
        "banner": "",
        "ehlo_caps": [],
        "starttls_supported": False,
        "tls_version": "",
        "cert_error": "",
        "tls_error": "",
    }
    sock = socket.create_connection((host, int(port)), timeout=tout)
    try:
        sock.settimeout(tout)
        _, greeting = _read_smtp_reply(sock)
        result["banner"] = " | ".join(greeting)[:512]
        sock.sendall(b"EHLO webripper.local\r\n")
        code, ehlo_lines = _read_smtp_reply(sock)
        caps: List[str] = []
        if 200 <= code < 300:
            for line in ehlo_lines[1:]:
                cap = line[4:].strip() if len(line) > 4 else ""
                if cap:
                    caps.append(cap)
        result["ehlo_caps"] = caps
        starttls = any(c.upper().startswith("STARTTLS") for c in caps)
        result["starttls_supported"] = starttls
        if starttls:
            try:
                sock.sendall(b"STARTTLS\r\n")
                st_code, _ = _read_smtp_reply(sock)
                if 200 <= st_code < 300:
                    tls_ctx = ssl.create_default_context()
                    try:
                        with tls_ctx.wrap_socket(
                                sock, server_hostname=host) as tls_sock:
                            result["tls_version"] = tls_sock.version() or ""
                            try:
                                tls_sock.sendall(b"QUIT\r\n")
                            except OSError:
                                pass
                            return result
                    except ssl.SSLCertVerificationError as exc:
                        result["cert_error"] = _redact(str(exc), 200)
                        return result
                    except (ssl.SSLError, OSError) as exc:
                        result["tls_error"] = _redact(str(exc), 200)
                        return result
                else:
                    result["tls_error"] = f"STARTTLS rejected (code {st_code})"
            except OSError as exc:
                result["tls_error"] = _redact(str(exc), 200)
        try:
            sock.sendall(b"QUIT\r\n")
        except OSError:
            pass
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return result


# --------------------------------------------------------------------------
# Shared rail wrapper for DNS / SMTP / HTTP-CT checks
# --------------------------------------------------------------------------

class LiveProtocolChecker:
    """Bounded, allowlisted, audited executor for DNS/SMTP/CT live checks."""

    def __init__(self, lane: str, action: str, ctx: LiveCheckContext,
                 *,
                 dns_resolver: Optional[Callable[[str, str, float], List[str]]] = None,
                 smtp_probe: Optional[Callable[[str, int, float], Dict[str, Any]]] = None,
                 transport: Optional[Callable] = None) -> None:
        self.lane = lane
        self.action = action
        self.ctx = ctx
        self._dns_resolver = dns_resolver or (
            lambda name, rtype, timeout: query_dns_udp(
                name, rtype, timeout=timeout))
        self._smtp_probe = smtp_probe or probe_smtp_banner
        self._http = LiveChecker(lane, action, ctx, transport=transport)
        self.targets: List[str] = []
        self.planned: List[str] = []
        self.checks: List[Dict[str, Any]] = []
        self.errors: List[str] = []
        self.skipped_out_of_scope: List[str] = []
        self.requests_made = 0
        self._budget_noted = False

    def _consume_budget(self) -> bool:
        if self.requests_made >= self.ctx.max_requests:
            if not self._budget_noted:
                self._budget_noted = True
                self.errors.append(
                    f"request budget exhausted "
                    f"({self.ctx.max_requests} requests); "
                    "remaining checks skipped")
            return False
        self.requests_made += 1
        return True

    def prepare(self, targets: Sequence[str],
                hosts_to_check: Sequence[str],
                planned_requests: Sequence[str]) -> List[str]:
        ctx = self.ctx
        try:
            ctx.kill_switch.check(self.action)
        except Exception:
            ctx.audit.record(self.action, mode="live-specialist",
                             decision="denied", detail="kill switch engaged",
                             decider=ctx.decider)
            raise
        dedup_targets = list(dict.fromkeys(
            str(t) for t in targets if str(t).strip()))
        if not dedup_targets:
            raise ValueError(f"{self.action}: no live targets given")
        if len(dedup_targets) > ctx.max_targets:
            raise ValueError(
                f"{self.action}: bounded to {ctx.max_targets} live targets "
                f"({len(dedup_targets)} given)")
        self.targets = dedup_targets
        self.planned = list(planned_requests)

        def deny(reason: str) -> PermissionError:
            ctx.audit.record(self.action, mode="live-specialist",
                             target=", ".join(self.targets),
                             decision="denied", detail=reason,
                             decider=ctx.decider)
            return PermissionError(f"{self.action}: {reason}")

        if not ctx.authorized:
            raise deny("live checks require --authorized")
        if not ctx.allowlist:
            raise deny("explicit target allowlist required "
                       "(--live-allowlist)")
        for host in hosts_to_check:
            if not ctx.allowlist.matches_host(host):
                raise deny(f"target not in allowlist: {host}")
        if ctx.approval_gate is not None and not ctx.approval_gate.check(
                self.action, "active-probe"):
            raise deny("active-probe approval gate denied")
        ctx.audit.record(
            self.action, mode="live-specialist",
            target=", ".join(self.targets),
            decision="approved" if ctx.execute else "approved-dry-run",
            detail=("execute" if ctx.execute else "dry-run plan only")
                   + f"; {len(self.planned)} planned request(s)",
            decider=ctx.decider)
        return self.targets

    def query_dns(self, name: str, rtype: str) -> Optional[List[str]]:
        if self.ctx.dry_run:
            return None
        clean = name.lower().rstrip(".")
        rt = rtype.upper()
        self.ctx.kill_switch.check(self.action)
        if not self.ctx.allowlist.matches_host(clean):
            entry = f"{clean} ({rt})"
            if entry not in self.skipped_out_of_scope:
                self.skipped_out_of_scope.append(entry)
            return None
        if not self._consume_budget():
            return None
        started = time.time()
        try:
            values = list(self._dns_resolver(clean, rt, self.ctx.timeout) or [])
        except Exception as exc:
            self.errors.append(f"DNS {rt} {clean}: {_redact(str(exc))}")
            self.ctx.audit.record(
                self.action, mode="live-specialist", target=clean,
                decision="failed", detail=f"DNS {rt}: {_redact(str(exc))}",
                decider=self.ctx.decider)
            self.checks.append({"protocol": "dns", "name": clean,
                                "type": rt, "error": _redact(str(exc))})
            return None
        self.ctx.audit.record(
            self.action, mode="live-specialist", target=clean,
            decision="executed",
            detail=f"DNS {rt} -> {len(values)} record(s) "
                   f"({time.time() - started:.2f}s)",
            decider=self.ctx.decider)
        self.checks.append({"protocol": "dns", "name": clean,
                            "type": rt, "count": len(values)})
        return values

    def probe_smtp(self, host: str, port: int) -> Optional[Dict[str, Any]]:
        if self.ctx.dry_run:
            return None
        clean = host.lower().rstrip(".")
        self.ctx.kill_switch.check(self.action)
        if not self.ctx.allowlist.matches_host(clean):
            entry = f"{clean}:{port} (SMTP)"
            if entry not in self.skipped_out_of_scope:
                self.skipped_out_of_scope.append(entry)
            return None
        if not self._consume_budget():
            return None
        started = time.time()
        try:
            res = dict(self._smtp_probe(clean, int(port), self.ctx.timeout) or {})
        except Exception as exc:
            self.errors.append(f"SMTP {clean}:{port}: {_redact(str(exc))}")
            self.ctx.audit.record(
                self.action, mode="live-specialist",
                target=f"{clean}:{port}", decision="failed",
                detail=f"SMTP: {_redact(str(exc))}", decider=self.ctx.decider)
            self.checks.append({"protocol": "smtp", "host": clean,
                                "port": int(port), "error": _redact(str(exc))})
            return None
        self.ctx.audit.record(
            self.action, mode="live-specialist",
            target=f"{clean}:{port}", decision="executed",
            detail=f"SMTP EHLO starttls={bool(res.get('starttls_supported'))} "
                   f"({time.time() - started:.2f}s)",
            decider=self.ctx.decider)
        self.checks.append({
            "protocol": "smtp", "host": clean, "port": int(port),
            "starttls": bool(res.get("starttls_supported")),
            "tls_version": str(res.get("tls_version") or ""),
        })
        return res

    def http_get(self, url: str) -> Optional[LiveResponse]:
        if self.ctx.dry_run:
            return None
        self.ctx.kill_switch.check(self.action)
        if not self.ctx.allowlist.matches_host(url):
            entry = f"{url} (HTTP)"
            if entry not in self.skipped_out_of_scope:
                self.skipped_out_of_scope.append(entry)
            return None
        if self.requests_made >= self.ctx.max_requests:
            self._consume_budget()
            return None
        self._http.requests_made = self.requests_made
        resp = self._http.get(url)
        self.requests_made = self._http.requests_made
        self.errors.extend(self._http.errors)
        self._http.errors.clear()
        self.checks.extend(self._http.checks)
        self._http.checks.clear()
        return resp

    def finding(self, severity: Severity, check_id: str, title: str,
                description: str, *, url: str = "", evidence: str = "",
                remediation: str = "", confidence: str = "LIKELY",
                area: str = "") -> Finding:
        meta: Dict[str, Any] = {
            "tier": "observed",
            "mode_lane": self.lane,
            "check_id": check_id,
            "kind": check_id,
            "live": True,
        }
        if area:
            meta["area"] = area
        return Finding(
            severity=severity,
            category=self.lane,
            title=title[:200],
            description=description[:600],
            evidence=_redact(evidence, 400),
            url=url,
            remediation=remediation,
            confidence=confidence,
            metadata=meta,
            tier="observed",
        )

    def metadata(self, denied: Optional[List[str]] = None) -> Dict[str, Any]:
        return {
            "enabled": True,
            "lane": self.lane,
            "dry_run": self.ctx.dry_run,
            "executed": bool(self.ctx.execute and self.requests_made),
            "targets": list(self.targets),
            "planned_requests": list(self.planned),
            "requests_made": self.requests_made,
            "checks": list(self.checks),
            "errors": list(self.errors),
            "denied": list(denied or []),
            "skipped_out_of_scope": list(self.skipped_out_of_scope),
            "audit": [dict(e) for e in self.ctx.audit.entries
                      if e.get("action") == self.action],
        }


def parse_ct_entries(resp: LiveResponse) -> List[Dict[str, Any]]:
    """Parse crt.sh-style JSON list or ``{entries|certificates: [...]}``."""
    try:
        doc = json.loads(resp.text)
    except (ValueError, TypeError):
        return []
    if isinstance(doc, list):
        return [e for e in doc[:MAX_CT_ENTRIES] if isinstance(e, dict)]
    if isinstance(doc, dict):
        for key in ("entries", "certificates", "results", "data"):
            val = doc.get(key)
            if isinstance(val, list):
                return [e for e in val[:MAX_CT_ENTRIES] if isinstance(e, dict)]
    return []
