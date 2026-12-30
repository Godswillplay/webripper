"""Wireless pcap/pcapng correlation over operator-provided captures.

Bounded metadata parsing of classic pcap and pcapng files the operator
already captured (radiotap / raw 802.11 / Prism / Ethernet linktypes).
Nothing is transmitted, no radio is touched, no handshake is cracked:
the lane reports what the capture *contains* -- beacon/probe AP
inventory with SSID/BSSID/channel timelines, EAPOL handshake and PMKID
capture indicators (offline-crackable material present), deauth/
disassociation flood indicators, WPS advertisement, EAP identity
exposure, directed-probe SSID leakage, and rogue-AP correlation over
time (a same-SSID BSSID appearing late with weaker security).

Findings are ``observed`` tier: presence in a capture is not proof of
compromise.  Key material (PMKID/MIC/nonces) is never echoed -- only
counts and fingerprints of identifiers.  Inputs are bounded by file
size, packet count and per-packet length; malformed/truncated records
are counted, never raised on.
"""
from __future__ import annotations

import hashlib
import re
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .models import Finding, Severity

MAX_PCAP_BYTES = 64 * 1024 * 1024
MAX_PACKETS = 200_000
MAX_PACKET_BYTES = 65_535
MAX_FINDINGS = 1000
MAX_TIMELINE_BSSIDS = 256
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "wireless"

# Deauth flood: at least this many deauth/disassoc frames from one
# transmitter (or to broadcast) inside the window.  A lone deauth is
# normal roaming behaviour and must not fire.
DEAUTH_FLOOD_COUNT = 20
DEAUTH_FLOOD_WINDOW = 10.0
# A BSSID first seen this long after capture start (and after the SSID
# was already established) is "late appearing" for rogue correlation.
ROGUE_LATE_SECONDS = 30.0
CHANNEL_FLIP_COUNT = 3

_LINKTYPE_ETHERNET = 1
_LINKTYPE_IEEE802_11 = 105
_LINKTYPE_PRISM = 119
_LINKTYPE_RADIOTAP = 127
_LINKTYPE_AVS = 163


def _finding(sev: Severity, kind: str, title: str, description: str, *,
             evidence: str = "", confidence: str = "LIKELY",
             file_path: str = "", remediation: str = "",
             **meta: Any) -> Finding:
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind, "check_id": kind}
    metadata.update(meta)
    return Finding(
        severity=sev, category=CATEGORY, title=title[:200],
        description=description[:600],
        evidence=str(evidence or "")[:EVIDENCE_CHARS],
        file_path=file_path, confidence=confidence, metadata=metadata,
        tier=TIER,
        remediation=remediation or (
            "Confirm against the authorised RF inventory and capture "
            "provenance; this is an observation from provided data, "
            "not proof of exploitation."))


@dataclass
class PcapResult:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    access_points: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "errors": list(self.errors),
            "access_points": list(self.access_points),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata}
                for f in self.findings],
        }


def _mac(raw: bytes) -> str:
    return ":".join("%02X" % b for b in raw[:6]) if len(raw) >= 6 else ""


def _fingerprint(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:8]


# --------------------------------------------------------------------------
# Container parsing: pcap + pcapng -> [(timestamp, linktype, frame)]
# --------------------------------------------------------------------------

def _parse_pcap(data: bytes) -> Tuple[List[Tuple[float, int, bytes]],
                                      Dict[str, Any]]:
    stats: Dict[str, Any] = {"format": "pcap", "truncated_packets": 0,
                             "malformed_packets": 0}
    frames: List[Tuple[float, int, bytes]] = []
    if len(data) < 24:
        stats["malformed_packets"] = 1
        return frames, stats
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, scale = "<", 1e6
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, scale = ">", 1e6
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, scale = "<", 1e9
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, scale = ">", 1e9
    else:
        stats["format"] = "unknown"
        stats["malformed_packets"] = 1
        return frames, stats
    try:
        _maj, _min, _tz, _sig, _snap, linktype = struct.unpack_from(
            endian + "HHIIII", data, 4)
    except struct.error:
        stats["malformed_packets"] = 1
        return frames, stats
    stats["linktypes"] = [linktype]
    offset = 24
    while offset + 16 <= len(data) and len(frames) < MAX_PACKETS:
        ts_sec, ts_frac, incl, _orig = struct.unpack_from(
            endian + "IIII", data, offset)
        offset += 16
        if incl > MAX_PACKET_BYTES or incl > len(data) - offset:
            stats["truncated_packets"] += 1
            break
        frames.append((ts_sec + ts_frac / scale, linktype,
                       data[offset:offset + incl]))
        offset += incl
    if offset < len(data) and len(frames) >= MAX_PACKETS:
        stats["truncated_packets"] += 1
    return frames, stats


def _parse_pcapng(data: bytes) -> Tuple[List[Tuple[float, int, bytes]],
                                        Dict[str, Any]]:
    stats: Dict[str, Any] = {"format": "pcapng", "truncated_packets": 0,
                             "malformed_packets": 0}
    frames: List[Tuple[float, int, bytes]] = []
    endian = "<"
    interfaces: List[Tuple[int, float]] = []  # (linktype, ts resolution)
    offset = 0
    blocks = 0
    while offset + 12 <= len(data) and blocks < MAX_PACKETS + 1024:
        blocks += 1
        block_type_le = struct.unpack_from("<I", data, offset)[0]
        if block_type_le == 0x0A0D0D0A:  # section header
            if offset + 16 > len(data):
                stats["truncated_packets"] += 1
                break
            bom = data[offset + 8:offset + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        try:
            block_type, total = struct.unpack_from(
                endian + "II", data, offset)
        except struct.error:
            stats["malformed_packets"] += 1
            break
        if total < 12 or offset + total > len(data):
            stats["truncated_packets"] += 1
            break
        body = data[offset + 8:offset + total - 4]
        if block_type == 0x00000001 and len(body) >= 8:  # interface desc
            linktype, _res, _snap = struct.unpack_from(
                endian + "HHI", body)
            resolution = 1e6
            # if_tsresol option (code 9) may override resolution.
            opt = 8
            while opt + 4 <= len(body):
                code, length = struct.unpack_from(endian + "HH", body, opt)
                if code == 0:
                    break
                if code == 9 and length >= 1 and opt + 4 < len(body):
                    value = body[opt + 4]
                    resolution = (2.0 ** (value & 0x7F) if value & 0x80
                                  else 10.0 ** value)
                opt += 4 + length + (-length % 4)
            interfaces.append((linktype, resolution))
        elif block_type == 0x00000006 and len(body) >= 20:  # enhanced pkt
            iface, ts_hi, ts_lo, cap_len, _orig = struct.unpack_from(
                endian + "IIIII", body)
            if cap_len > MAX_PACKET_BYTES or 20 + cap_len > len(body):
                stats["truncated_packets"] += 1
            elif len(frames) < MAX_PACKETS:
                linktype, resolution = (interfaces[iface]
                                        if iface < len(interfaces)
                                        else (_LINKTYPE_IEEE802_11, 1e6))
                ticks = (ts_hi << 32) | ts_lo
                frames.append((ticks / resolution, linktype,
                               body[20:20 + cap_len]))
        elif block_type == 0x00000003 and len(body) >= 4:  # simple pkt
            orig_len = struct.unpack_from(endian + "I", body)[0]
            cap_len = min(orig_len, len(body) - 4)
            if len(frames) < MAX_PACKETS and interfaces:
                frames.append((0.0, interfaces[0][0],
                               body[4:4 + cap_len]))
        offset += total
    stats["linktypes"] = sorted({lt for lt, _ in interfaces})
    return frames, stats


# --------------------------------------------------------------------------
# 802.11 decoding
# --------------------------------------------------------------------------

@dataclass
class _Observation:
    ts: float
    bssid: str
    ssid: str = ""
    channel: Optional[int] = None
    encryption: str = ""
    pmf: str = ""
    wps: bool = False


def _parse_rsn(body: bytes) -> Tuple[str, str, List[bytes]]:
    """RSN IE -> (akm label, pmf, pmkids)."""
    pmkids: List[bytes] = []
    if len(body) < 8:
        return "", "", pmkids
    offset = 2 + 4  # version + group cipher
    akm_label = ""
    pmf = ""
    try:
        pairwise_count = struct.unpack_from("<H", body, offset)[0]
        offset += 2 + 4 * pairwise_count
        akm_count = struct.unpack_from("<H", body, offset)[0]
        offset += 2
        akms = []
        for _ in range(min(akm_count, 8)):
            suite = body[offset:offset + 4]
            offset += 4
            akms.append(suite[3] if len(suite) == 4 else -1)
        # AKM suite types: 1=802.1X, 2=PSK, 8=SAE, 9=FT-SAE, 11=802.1X-SHA256,
        # 12=FT-802.1X, 18=OWE, 24=SAE-EXT
        if 8 in akms or 9 in akms or 24 in akms:
            akm_label = "WPA3-SAE" if 2 not in akms else "WPA2/WPA3"
        elif 1 in akms or 11 in akms or 12 in akms:
            akm_label = "WPA2-Enterprise"
        elif 18 in akms:
            akm_label = "OWE"
        elif 2 in akms:
            akm_label = "WPA2-PSK"
        if offset + 2 <= len(body):
            caps = struct.unpack_from("<H", body, offset)[0]
            offset += 2
            if caps & 0x0080:
                pmf = "required"
            elif caps & 0x0040:
                pmf = "optional"
            else:
                pmf = "disabled"
            if offset + 2 <= len(body):
                pmkid_count = struct.unpack_from("<H", body, offset)[0]
                offset += 2
                for _ in range(min(pmkid_count, 16)):
                    if offset + 16 <= len(body):
                        pmkids.append(body[offset:offset + 16])
                    offset += 16
    except (struct.error, IndexError):
        pass
    return akm_label, pmf, pmkids


def _parse_ies(data: bytes) -> List[Tuple[int, bytes]]:
    ies: List[Tuple[int, bytes]] = []
    offset = 0
    while offset + 2 <= len(data) and len(ies) < 64:
        tag, length = data[offset], data[offset + 1]
        offset += 2
        if offset + length > len(data):
            break
        ies.append((tag, data[offset:offset + length]))
        offset += length
    return ies


def _ssid_text(raw: bytes) -> str:
    if not raw or all(b == 0 for b in raw):
        return ""
    return raw.decode("utf-8", "replace")[:64]


class _Capture:
    def __init__(self, source: str) -> None:
        self.source = source
        self.observations: List[_Observation] = []
        self.deauths: List[Tuple[float, str, str, int]] = []
        self.handshakes: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.pmkids: List[Tuple[float, str, str, str]] = []
        self.eap_identities: List[Tuple[float, str]] = []
        self.probe_ssids: Dict[str, set] = defaultdict(set)
        self.frame_counts: Counter = Counter()
        self.malformed = 0

    # -- EAPOL ------------------------------------------------------
    def _eapol(self, ts: float, ap: str, sta: str, payload: bytes) -> None:
        if len(payload) < 4:
            return
        _version, packet_type, length = struct.unpack_from(">BBH", payload)
        body = payload[4:4 + length] if length else payload[4:]
        if packet_type == 0 and len(body) >= 5:  # EAP packet
            code, _ident, _elen, eap_type = struct.unpack_from(
                ">BBHB", body)
            if code == 2 and eap_type == 1 and len(body) > 5:
                identity = body[5:][:128].decode("utf-8", "ignore")
                if identity:
                    self.eap_identities.append((ts, identity))
            return
        if packet_type != 3 or len(body) < 95:  # EAPOL-Key
            return
        key_info = struct.unpack_from(">H", body, 1)[0]
        replay = struct.unpack_from(">Q", body, 5)[0]
        mic = body[77:93]
        key_data_len = struct.unpack_from(">H", body, 93)[0]
        key_data = body[95:95 + key_data_len]
        pairwise = bool(key_info & 0x0008)
        install = bool(key_info & 0x0040)
        ack = bool(key_info & 0x0080)
        has_mic = bool(key_info & 0x0100)
        secure = bool(key_info & 0x0200)
        encrypted = bool(key_info & 0x1000)
        if not pairwise:
            return
        if ack and not has_mic:
            message = 1
        elif not ack and has_mic and not secure:
            message = 2
        elif ack and has_mic and install:
            message = 3
        elif not ack and has_mic and secure:
            message = 4
        else:
            message = 0
        key = (ap, sta)
        entry = self.handshakes.setdefault(key, {
            "messages": set(), "first": ts, "last": ts,
            "replays": Counter(), "mic_fingerprints": set()})
        if message:
            entry["messages"].add(message)
        entry["last"] = ts
        entry["replays"][replay] += 1
        if has_mic and any(mic):
            entry["mic_fingerprints"].add(_fingerprint(mic))
        # PMKID KDE in key data: DD len 00-0F-AC 04 <16-byte PMKID>
        offset = 0
        while offset + 2 <= len(key_data):
            tag, klen = key_data[offset], key_data[offset + 1]
            offset += 2
            if offset + klen > len(key_data):
                break
            kde = key_data[offset:offset + klen]
            if (tag == 221 and klen >= 20
                    and kde[:3] == b"\x00\x0f\xac" and kde[3] == 4):
                self.pmkids.append((ts, ap, sta, _fingerprint(kde[4:20])))
            offset += klen
        _ = encrypted

    # -- 802.11 -----------------------------------------------------
    def dot11(self, ts: float, frame: bytes) -> None:
        if len(frame) < 24:
            self.malformed += 1
            return
        fc = struct.unpack_from("<H", frame)[0]
        ftype = (fc >> 2) & 0x3
        subtype = (fc >> 4) & 0xF
        to_ds = bool(fc & 0x0100)
        from_ds = bool(fc & 0x0200)
        addr1, addr2, addr3 = (_mac(frame[4:10]), _mac(frame[10:16]),
                               _mac(frame[16:22]))
        body = frame[24:]
        if ftype == 0:  # management
            self._mgmt(ts, subtype, addr1, addr2, addr3, body)
        elif ftype == 2:  # data
            self.frame_counts["data"] += 1
            header_len = 24 + (6 if to_ds and from_ds else 0)
            if subtype & 0x8:  # QoS data
                header_len += 2
            payload = frame[header_len:]
            # LLC/SNAP with EAPOL ethertype 0x888E
            if len(payload) >= 8 and payload[:6] == b"\xaa\xaa\x03\x00\x00\x00" \
                    and payload[6:8] == b"\x88\x8e":
                ap, sta = (addr2, addr1) if from_ds else (addr1, addr2)
                self._eapol(ts, ap, sta, payload[8:])
        elif ftype == 1:
            self.frame_counts["control"] += 1

    def _mgmt(self, ts: float, subtype: int, addr1: str, addr2: str,
              addr3: str, body: bytes) -> None:
        names = {0: "assoc-req", 1: "assoc-resp", 4: "probe-req",
                 5: "probe-resp", 8: "beacon", 10: "disassoc",
                 11: "auth", 12: "deauth"}
        self.frame_counts[names.get(subtype, f"mgmt-{subtype}")] += 1
        if subtype in (10, 12):
            reason = (struct.unpack_from("<H", body)[0]
                      if len(body) >= 2 else 0)
            self.deauths.append((ts, addr2, addr1, reason))
            return
        if subtype == 4:  # probe request: directed SSID leakage
            for tag, value in _parse_ies(body):
                if tag == 0:
                    ssid = _ssid_text(value)
                    if ssid:
                        self.probe_ssids[addr2].add(ssid)
            return
        if subtype in (8, 5):  # beacon / probe response
            if len(body) < 12:
                self.malformed += 1
                return
            caps = struct.unpack_from("<H", body, 10)[0]
            privacy = bool(caps & 0x0010)
            obs = _Observation(ts=ts, bssid=addr3 or addr2)
            encryption = "WEP" if privacy else "OPEN"
            for tag, value in _parse_ies(body[12:]):
                if tag == 0:
                    obs.ssid = _ssid_text(value)
                elif tag == 3 and value:
                    obs.channel = value[0]
                elif tag == 48:
                    label, pmf, _pmkids = _parse_rsn(value)
                    encryption = label or "WPA2"
                    obs.pmf = pmf
                elif tag == 221 and len(value) >= 4:
                    if value[:4] == b"\x00\x50\xf2\x01":
                        encryption = "WPA"
                    elif value[:4] == b"\x00\x50\xf2\x04":
                        obs.wps = True
            obs.encryption = encryption
            self.observations.append(obs)
            return
        if subtype == 0:  # association request may carry PMKID list
            if len(body) < 4:
                return
            for tag, value in _parse_ies(body[4:]):
                if tag == 48:
                    _label, _pmf, pmkids = _parse_rsn(value)
                    for pmkid in pmkids:
                        self.pmkids.append(
                            (ts, addr1, addr2, _fingerprint(pmkid)))

    def ethernet(self, ts: float, frame: bytes) -> None:
        if len(frame) < 14:
            self.malformed += 1
            return
        dst, src = _mac(frame[0:6]), _mac(frame[6:12])
        ethertype = struct.unpack_from(">H", frame, 12)[0]
        offset = 14
        if ethertype == 0x8100 and len(frame) >= 18:  # VLAN
            ethertype = struct.unpack_from(">H", frame, 16)[0]
            offset = 18
        self.frame_counts["ethernet"] += 1
        if ethertype == 0x888E:
            self._eapol(ts, src, dst, frame[offset:])


def _strip_link_header(linktype: int, frame: bytes) -> Optional[bytes]:
    if linktype == _LINKTYPE_IEEE802_11:
        return frame
    if linktype == _LINKTYPE_RADIOTAP:
        if len(frame) < 8:
            return None
        length = struct.unpack_from("<H", frame, 2)[0]
        if length < 8 or length > len(frame):
            return None
        return frame[length:]
    if linktype == _LINKTYPE_PRISM:
        if len(frame) < 144:
            return None
        length = struct.unpack_from("<I", frame, 4)[0]
        return frame[length:] if 0 < length <= len(frame) else frame[144:]
    if linktype == _LINKTYPE_AVS:
        return frame[64:] if len(frame) > 64 else None
    return None


_ENCRYPTION_RANK = {"OPEN": 0, "WEP": 1, "WPA": 2, "OWE": 3,
                    "WPA2-PSK": 4, "WPA2": 4, "WPA2-Enterprise": 5,
                    "WPA2/WPA3": 5, "WPA3-SAE": 6}


def _correlation_findings(cap: _Capture) -> List[Finding]:
    findings: List[Finding] = []
    source = cap.source

    # Handshake / PMKID capture indicators.
    for (ap, sta), entry in sorted(cap.handshakes.items()):
        messages = entry["messages"]
        crackable = ({1, 2} <= messages) or ({2, 3} <= messages)
        if crackable:
            findings.append(_finding(
                Severity.MEDIUM, "wifi-pcap-handshake-captured",
                f"WPA handshake captured for {ap} (offline-crackable)",
                f"Provided capture contains EAPOL messages "
                f"{sorted(messages)} for AP {ap} / station {sta}; a "
                "message pair with MIC is enough for offline "
                "dictionary attack against a weak passphrase. The "
                "capture itself is the exposure -- rotate the PSK if "
                "it left authorised hands.",
                evidence=f"ap={ap} sta={sta} messages="
                         f"{sorted(messages)}",
                file_path=source, bssid=ap, station=sta))
        replay_reuse = [r for r, n in entry["replays"].items() if n >= 4]
        if replay_reuse and len(messages) >= 2:
            findings.append(_finding(
                Severity.LOW, "wifi-pcap-eapol-replay-anomaly",
                f"Repeated EAPOL replay counters for {ap}",
                f"Provided capture repeats replay counter(s) "
                f"{replay_reuse[:4]} for AP {ap} / station {sta}, "
                "consistent with retransmission, a deauth-forced "
                "re-handshake loop, or replay tooling.",
                evidence=f"ap={ap} sta={sta} replays={replay_reuse[:4]}",
                confidence="POSSIBLE", file_path=source, bssid=ap))
    if cap.pmkids:
        pairs = sorted({(ap, sta) for _ts, ap, sta, _fp in cap.pmkids})
        findings.append(_finding(
            Severity.MEDIUM, "wifi-pcap-pmkid-captured",
            "PMKID material present in provided capture",
            f"Provided capture contains {len(cap.pmkids)} PMKID(s) "
            f"for {len(pairs)} AP/station pair(s); PMKID enables "
            "offline dictionary attack without a full handshake or "
            "any client interaction.",
            evidence="pairs=" + ", ".join(
                f"{ap}/{sta}" for ap, sta in pairs[:4]),
            file_path=source, pmkid_count=len(cap.pmkids),
            remediation="Prefer SAE/EAP or a long random passphrase; "
                        "disable PMKID roaming where not required."))

    # Deauth flood (sliding window per transmitter / broadcast).
    by_sender: Dict[str, List[Tuple[float, str, int]]] = defaultdict(list)
    for ts, src, dst, reason in cap.deauths:
        by_sender[src].append((ts, dst, reason))
    for src, events in sorted(by_sender.items()):
        events.sort()
        worst = 0
        worst_broadcast = 0
        # Two-pointer sliding window: the naive rescan of events[i:] per
        # event is quadratic on captures with many deauth frames.
        j = 0
        broadcast_in_window = 0
        for i, (ts, dst, _r) in enumerate(events):
            if j < i:
                j = i
                broadcast_in_window = 0
            while j < len(events) and events[j][0] - ts <= DEAUTH_FLOOD_WINDOW:
                if events[j][1] == "FF:FF:FF:FF:FF:FF":
                    broadcast_in_window += 1
                j += 1
            worst = max(worst, j - i)
            worst_broadcast = max(worst_broadcast, broadcast_in_window)
            if dst == "FF:FF:FF:FF:FF:FF" and broadcast_in_window:
                broadcast_in_window -= 1
        if worst >= DEAUTH_FLOOD_COUNT:
            findings.append(_finding(
                Severity.HIGH, "wifi-pcap-deauth-flood",
                f"Deauthentication flood indicator from {src}",
                f"Provided capture shows {worst} deauth/disassoc "
                f"frames from {src} within {DEAUTH_FLOOD_WINDOW:.0f}s"
                + (f" ({worst_broadcast} broadcast)"
                   if worst_broadcast else "")
                + "; sustained deauth is a denial-of-service / "
                "handshake-forcing pattern, not normal roaming.",
                evidence=f"transmitter={src} peak_window={worst} "
                         f"total={len(events)}",
                file_path=source, bssid=src, deauth_count=worst,
                remediation="Require PMF (802.11w), locate the "
                            "transmitter, and check whether a "
                            "handshake capture followed the flood."))

    # AP timeline correlation.
    by_bssid: Dict[str, List[_Observation]] = defaultdict(list)
    for obs in cap.observations:
        by_bssid[obs.bssid].append(obs)
    if cap.observations:
        capture_start = min(o.ts for o in cap.observations)
        ssid_first: Dict[str, float] = {}
        ssid_bssids: Dict[str, Dict[str, _Observation]] = defaultdict(dict)
        for obs in cap.observations:
            if obs.ssid:
                ssid_first[obs.ssid] = min(
                    ssid_first.get(obs.ssid, obs.ts), obs.ts)
                ssid_bssids[obs.ssid].setdefault(obs.bssid, obs)
        for ssid, bssids in sorted(ssid_bssids.items()):
            if len(bssids) < 2:
                continue
            established = min(o.ts for o in bssids.values())
            best_rank = max(_ENCRYPTION_RANK.get(o.encryption, 3)
                            for o in bssids.values())
            for bssid, first_obs in sorted(bssids.items()):
                rank = _ENCRYPTION_RANK.get(first_obs.encryption, 3)
                late = (first_obs.ts - established
                        >= ROGUE_LATE_SECONDS)
                weaker = rank < best_rank
                if late and weaker:
                    findings.append(_finding(
                        Severity.HIGH,
                        "wifi-pcap-rogue-ap-correlation",
                        f"Late-appearing weaker AP for SSID {ssid!r}: "
                        f"{bssid}",
                        f"BSSID {bssid} first advertises SSID "
                        f"{ssid!r} {first_obs.ts - established:.0f}s "
                        f"after the SSID was established, with "
                        f"{first_obs.encryption} while established "
                        "BSSIDs use stronger security; that temporal "
                        "+ downgrade pattern is the rogue/evil-twin "
                        "signature (enterprise APs present from the "
                        "start do not fire this).",
                        evidence=f"ssid={ssid} bssid={bssid} "
                                 f"encryption={first_obs.encryption} "
                                 f"late_by="
                                 f"{first_obs.ts - established:.0f}s",
                        file_path=source, bssid=bssid, ssid=ssid,
                        remediation="Locate the BSSID, confirm against "
                                    "the AP inventory, and treat as "
                                    "rogue until authorised."))
        _ = capture_start

    for bssid, observations in sorted(by_bssid.items()):
        observations.sort(key=lambda o: o.ts)
        channels = [o.channel for o in observations
                    if o.channel is not None]
        flips = sum(1 for a, b in zip(channels, channels[1:]) if a != b)
        if flips >= CHANNEL_FLIP_COUNT:
            findings.append(_finding(
                Severity.LOW, "wifi-pcap-channel-instability",
                f"BSSID {bssid} changes channel repeatedly",
                f"Provided capture shows BSSID {bssid} on channels "
                f"{sorted(set(channels))} with {flips} changes; "
                "repeated hopping can indicate a rogue AP imitating "
                "a BSSID, aggressive ACS, or interference evasion.",
                evidence=f"bssid={bssid} channels="
                         f"{sorted(set(channels))} flips={flips}",
                confidence="POSSIBLE", file_path=source, bssid=bssid))
        ssids = sorted({o.ssid for o in observations if o.ssid})
        if len(ssids) > 1:
            findings.append(_finding(
                Severity.MEDIUM, "wifi-pcap-bssid-ssid-change",
                f"BSSID {bssid} advertises multiple SSIDs over time",
                f"Provided capture shows BSSID {bssid} advertising "
                f"{ssids}; a BSSID changing SSID mid-capture is a "
                "spoofing/reconfiguration indicator.",
                evidence=f"bssid={bssid} ssids={ssids}",
                confidence="POSSIBLE", file_path=source, bssid=bssid))
        if any(o.wps for o in observations):
            findings.append(_finding(
                Severity.MEDIUM, "wifi-pcap-wps-advertised",
                f"WPS advertised by BSSID {bssid}",
                f"Beacons/probe responses from {bssid} carry a WPS "
                "information element; WPS PIN enrolment is brute-"
                "forceable and should be disabled.",
                evidence=f"bssid={bssid} ssids={ssids}",
                file_path=source, bssid=bssid,
                remediation="Disable WPS PIN enrolment on the AP."))

    # EAP identity + directed probe leakage.
    identities = sorted({identity for _ts, identity
                         in cap.eap_identities})
    real_identities = [i for i in identities
                       if not i.lower().startswith(("anonymous", "anon@"))]
    if real_identities:
        masked = [re.sub(r"^(.?).*(@.*)?$",
                         lambda m: (m.group(1) or "") + "***"
                         + (m.group(2) or ""), i)
                  for i in real_identities[:4]]
        findings.append(_finding(
            Severity.LOW, "wifi-pcap-eap-identity-exposure",
            "EAP identities sent in cleartext in provided capture",
            "Provided capture contains EAP Response/Identity values "
            f"({masked}) readable by any passive listener; use an "
            "anonymous outer identity.",
            evidence=f"identities={masked}",
            file_path=source,
            remediation="Set anonymous_identity on supplicants."))
    for sta, ssids in sorted(cap.probe_ssids.items()):
        if len(ssids) >= 5:
            findings.append(_finding(
                Severity.LOW, "wifi-pcap-probe-ssid-leakage",
                f"Station {sta} probes for {len(ssids)} SSIDs by name",
                f"Directed probe requests from {sta} disclose "
                f"{len(ssids)} remembered SSIDs, fingerprinting the "
                "device and enabling karma-style rogue AP lures.",
                evidence=f"station={sta} ssid_count={len(ssids)}",
                confidence="POSSIBLE", file_path=source, station=sta))
    return findings[:MAX_FINDINGS]


def _timeline(cap: _Capture) -> List[Dict[str, Any]]:
    by_bssid: Dict[str, List[_Observation]] = defaultdict(list)
    for obs in cap.observations:
        by_bssid[obs.bssid].append(obs)
    timeline = []
    for bssid, observations in sorted(by_bssid.items()):
        observations.sort(key=lambda o: o.ts)
        timeline.append({
            "bssid": bssid,
            "ssids": sorted({o.ssid for o in observations if o.ssid}),
            "channels": sorted({o.channel for o in observations
                                if o.channel is not None}),
            "encryption": sorted({o.encryption for o in observations}),
            "first_seen": observations[0].ts,
            "last_seen": observations[-1].ts,
            "beacons": len(observations),
            "wps": any(o.wps for o in observations),
            "pmf": ("disabled" if any(o.pmf == "disabled"
                                      for o in observations)
                    else "optional" if any(o.pmf == "optional"
                                           for o in observations)
                    else "required" if any(o.pmf == "required"
                                           for o in observations)
                    else ""),
        })
    return timeline[:MAX_TIMELINE_BSSIDS]


def analyze_pcap(data: Any, *, source: str = "") -> PcapResult:
    """Analyse one provided pcap/pcapng capture (never raises)."""
    source = str(source or "capture.pcap")[:200]
    if isinstance(data, str):
        raw = data.encode("utf-8", "ignore")
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    else:
        return PcapResult(
            summary={"format": "unsupported", "packets": 0,
                     "truncated_packets": 0, "tier": TIER},
            errors=[f"{source}: unsupported capture input "
                    f"{type(data).__name__}"])
    truncated_file = len(raw) > MAX_PCAP_BYTES
    if truncated_file:
        raw = raw[:MAX_PCAP_BYTES]
    try:
        if raw[:4] == b"\x0a\x0d\x0d\x0a":
            frames, stats = _parse_pcapng(raw)
        else:
            frames, stats = _parse_pcap(raw)
        cap = _Capture(source)
        for ts, linktype, frame in frames:
            if linktype == _LINKTYPE_ETHERNET:
                cap.ethernet(ts, frame)
            else:
                stripped = _strip_link_header(linktype, frame)
                if stripped is None:
                    cap.malformed += 1
                else:
                    cap.dot11(ts, stripped)
        findings = _correlation_findings(cap)
    except Exception as exc:  # hostile capture must never crash the lane
        return PcapResult(
            summary={"format": "unparsed", "packets": 0,
                     "truncated_packets": 0, "tier": TIER},
            errors=[f"{source}: {type(exc).__name__}: {exc}"[:200]])
    timeline = _timeline(cap)
    access_points = [{
        "ssid": entry["ssids"][0] if entry["ssids"] else "",
        "bssid": entry["bssid"],
        "channel": entry["channels"][0] if entry["channels"] else None,
        "encryption": (sorted(
            entry["encryption"],
            key=lambda e: _ENCRYPTION_RANK.get(e, 3))[0]
            if entry["encryption"] else ""),
        "wps": entry["wps"],
        "pmf": entry.get("pmf", ""),
        "hidden": not entry["ssids"],
        "source": source,
    } for entry in timeline]
    summary: Dict[str, Any] = {
        "format": stats.get("format", "unknown"),
        "packets": len(frames),
        "linktypes": stats.get("linktypes", []),
        "truncated_packets": stats.get("truncated_packets", 0),
        "malformed_packets": stats.get("malformed_packets", 0)
        + cap.malformed,
        "frame_counts": dict(cap.frame_counts),
        "bssid_timeline": timeline,
        "handshakes": len(cap.handshakes),
        "pmkids": len(cap.pmkids),
        "deauth_frames": len(cap.deauths),
        "tier": TIER,
    }
    if truncated_file:
        summary["truncated"] = True
    errors = ([f"{source}: capture truncated at {MAX_PCAP_BYTES} bytes"]
              if truncated_file else [])
    return PcapResult(findings=findings, summary=summary, errors=errors,
                      access_points=access_points)
