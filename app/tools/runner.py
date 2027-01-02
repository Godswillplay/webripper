"""
External tool runner — runs detected tools and parses their output.

Wraps nmap, nikto, nuclei, gobuster, sslscan, sqlmap into a unified
interface that returns Finding objects.
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ..models import Finding, ScanResult, Severity, resolve_output_dir
from .base import get_tools_dir


def _flags() -> int:
    return subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0


def _find(name: str) -> Optional[str]:
    """Find a tool in tools_dir, system paths, or PATH."""
    from .detector import _find_tool
    return _find_tool(name)


def _ensure_output_dir(output_dir: str) -> str:
    """Resolve (empty -> default, never cwd), create, and return output_dir."""
    output_dir = resolve_output_dir(output_dir)
    os.makedirs(output_dir, exist_ok=True)
    return output_dir


def _ensure_scheme(target: str, default_scheme: str = "https") -> str:
    """Preserve existing http(s):// scheme or prepend default_scheme if missing."""
    t = (target or "").strip()
    if "://" in t:
        return t
    return f"{default_scheme}://{t}"


def _sanitize_header_part(val: str) -> str:
    return re.sub(r"[\r\n\x00]+", "", str(val or "")).strip()


def _build_tool_headers(
    user_agent: str = "",
    auth_cookie: str = "",
    auth_token: str = "",
    custom_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Merge User-Agent, auth cookie, auth token, and custom headers for CLI tool wrappers."""
    headers: Dict[str, str] = {}

    def _set_ci(k: str, v: str) -> None:
        kl = k.lower()
        for existing in [ek for ek in headers if ek.lower() == kl]:
            headers.pop(existing, None)
        headers[k] = v

    def _get_ci(k: str) -> Optional[str]:
        kl = k.lower()
        for ek, ev in headers.items():
            if ek.lower() == kl:
                return ev
        return None

    if custom_headers:
        for k, v in custom_headers.items():
            ck = _sanitize_header_part(k)
            cv = _sanitize_header_part(v)
            if ck and cv:
                _set_ci(ck, cv)

    ua = _sanitize_header_part(user_agent)
    if ua and _get_ci("user-agent") is None:
        _set_ci("User-Agent", ua)

    cookie_parts: List[str] = []
    existing_cookie = _get_ci("cookie")
    if existing_cookie:
        cookie_parts.append(existing_cookie)
    ac = _sanitize_header_part(auth_cookie)
    if ac:
        cookie_parts.append(ac)
    if cookie_parts:
        _set_ci("Cookie", "; ".join(p.rstrip(";") for p in cookie_parts if p))

    tok = _sanitize_header_part(auth_token)
    if tok and _get_ci("authorization") is None:
        if tok.lower().startswith(("bearer ", "basic ", "token ")):
            _set_ci("Authorization", tok)
        else:
            _set_ci("Authorization", f"Bearer {tok}")

    return headers


def _extract_host_port_and_ipv6(target: str) -> Tuple[str, Optional[int], bool]:
    """Extract (hostname, port, is_ipv6) from a URL, host:port, or bare host/IP."""
    t = (target or "").strip()
    host = t
    port: Optional[int] = None

    if "://" in t:
        parsed = urlparse(t)
        host = parsed.hostname or t
        port = parsed.port
    elif t.startswith("["):
        # Bracketed IPv6 like [::1] or [::1]:8443
        parsed = urlparse(f"http://{t}")
        host = parsed.hostname or t.strip("[]")
        port = parsed.port
    elif t.count(":") == 1:
        h_part, _, p_part = t.partition(":")
        if p_part.isdigit():
            host = h_part
            port = int(p_part)

    is_ipv6 = False
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        is_ipv6 = ip_obj.version == 6
    except ValueError:
        is_ipv6 = ":" in host

    return host, port, is_ipv6


def _is_safe_positional_host(host: str) -> bool:
    """True iff *host* is safe as a positional argv element for nmap/sslscan.

    A target like ``http://-oX/tmp/pwn`` yields hostname ``-ox``; passed
    positionally the tool would parse it as an output-file flag (argument
    injection). Real hostnames/IPs never start with '-' or contain
    whitespace/control characters.
    """
    h = (host or "").strip()
    return bool(h) and not h.startswith("-") and not any(
        ch.isspace() or ord(ch) < 0x20 for ch in h)


# =====================================================================
# NMAP
# =====================================================================

def run_nmap(target: str, output_dir: str, timeout: int = 180,
             progress_cb: Optional[Callable[[str], None]] = None) -> List[Finding]:
    """Run nmap and parse XML output into findings, falling back to unprivileged TCP connect scan if CAP_NET_RAW is missing."""
    cb = progress_cb or (lambda s: None)
    path = _find("nmap")
    if not path:
        return []

    output_dir = _ensure_output_dir(output_dir)
    xml_file = os.path.join(output_dir, "nmap_output.xml")

    clean_target, target_port, is_ipv6 = _extract_host_port_and_ipv6(target)
    if not _is_safe_positional_host(clean_target):
        cb("nmap: refusing target host that looks like a CLI flag")
        return []
    port_args = ["-p", str(target_port)] if target_port else ["--top-ports", "1000"]
    ipv6_args = ["-6"] if is_ipv6 else []
    cmd = [path] + ipv6_args + ["-sV", "-sC", "-T4"] + port_args + ["-oX", xml_file, clean_target]

    cb(f"Running: {' '.join(cmd)}")
    start_ts = time.monotonic()
    proc = None
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                       creationflags=_flags(), shell=False)
    except subprocess.TimeoutExpired:
        cb("nmap timed out")
    except Exception as exc:
        cb(f"nmap error: {exc}")
        return []

    # Detect container / CAP_NET_RAW / raw socket permission failures
    raw_socket_error = False
    if proc is not None:
        combined_err = ((proc.stderr or "") + " " + (proc.stdout or "")).lower()
        if (
            "couldn't open a raw socket" in combined_err
            or "raw socket" in combined_err
            or "operation not permitted" in combined_err
            or "failed to open device" in combined_err
            or "requires root privileges" in combined_err
            or "cap_net_raw" in combined_err
        ):
            raw_socket_error = True

    if raw_socket_error or (not os.path.exists(xml_file) and proc is not None and proc.returncode != 0):
        if not os.path.exists(xml_file) or raw_socket_error:
            remaining = max(10, int(timeout - (time.monotonic() - start_ts)))
            cb("nmap raw socket denied (container/CAP_NET_RAW); retrying with unprivileged TCP connect scan (-sT --unprivileged)...")
            fallback_cmd = [path] + ipv6_args + ["-sT", "--unprivileged", "-sV", "-sC", "-T4"] + port_args + ["-oX", xml_file, clean_target]
            try:
                subprocess.run(fallback_cmd, capture_output=True, text=True, timeout=remaining,
                               stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                               creationflags=_flags(), shell=False)
            except subprocess.TimeoutExpired:
                cb("nmap fallback timed out")
            except Exception as exc:
                cb(f"nmap fallback error: {exc}")
                return []

    if not os.path.exists(xml_file):
        return []

    return _parse_nmap_xml(xml_file, cb)


def _parse_nmap_xml(xml_file: str, cb: Callable) -> List[Finding]:
    findings: List[Finding] = []
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()

        for host in root.findall(".//host"):
            addr_el = host.find("address")
            addr = addr_el.get("addr", "") if addr_el is not None else ""

            for port_el in host.findall(".//port"):
                portid = port_el.get("portid", "")
                try:
                    port_num = int(portid)
                except (TypeError, ValueError):
                    continue
                protocol = port_el.get("protocol", "tcp")
                state_el = port_el.find("state")
                state = state_el.get("state", "") if state_el is not None else ""

                if state != "open":
                    continue

                service_el = port_el.find("service")
                svc_name = service_el.get("name", "unknown") if service_el is not None else "unknown"
                svc_product = service_el.get("product", "") if service_el is not None else ""
                svc_version = service_el.get("version", "") if service_el is not None else ""

                banner = f"{svc_product} {svc_version}".strip()
                evidence = f"Port {portid}/{protocol} OPEN — {svc_name}"
                if banner:
                    evidence += f" ({banner})"

                # Collect NSE script output
                scripts = []
                for script_el in port_el.findall(".//script"):
                    sid = script_el.get("id", "")
                    sout = script_el.get("output", "")
                    if sid and sout:
                        scripts.append(f"{sid}: {sout[:200]}")

                if scripts:
                    evidence += "\n\nNSE Scripts:\n" + "\n".join(scripts)

                sev = Severity.INFO
                if svc_name in ("mysql", "postgresql", "mongodb", "redis", "memcached"):
                    sev = Severity.HIGH
                elif scripts:
                    sev = Severity.MEDIUM

                findings.append(Finding(
                    severity=sev,
                    category="nmap",
                    title=f"[nmap] {portid}/{protocol} — {svc_name}" + (f" {banner}" if banner else ""),
                    description=f"nmap detected {svc_name} service on port {portid}.",
                    evidence=evidence,
                    url=f"{addr}:{portid}",
                    metadata={
                        "port": port_num, "protocol": protocol,
                        "service": svc_name, "product": svc_product,
                        "version": svc_version, "scripts": scripts,
                        "cwe": "", "owasp": "",
                        "source": "nmap",
                    },
                ))

        cb(f"nmap: parsed {len(findings)} open ports")

    except ET.ParseError as exc:
        cb(f"nmap XML parse error: {exc}")

    return findings


def nmap_command(target: str) -> str:
    host, port_num, is_ipv6 = _extract_host_port_and_ipv6(target)
    v6_flag = "-6 " if is_ipv6 else ""
    port_flag = f"-p {port_num}" if port_num else "--top-ports 1000"
    return f"nmap {v6_flag}-sV -sC -T4 {port_flag} {host}"


# =====================================================================
# NIKTO
# =====================================================================

def run_nikto(target: str, output_dir: str, timeout: int = 120,
              progress_cb: Optional[Callable[[str], None]] = None,
              proxy: str = "",
              user_agent: str = "",
              auth_cookie: str = "",
              auth_token: str = "",
              custom_headers: Optional[Dict[str, str]] = None) -> List[Finding]:
    cb = progress_cb or (lambda s: None)
    path = _find("nikto") or _find("nikto.pl")
    if not path:
        return []

    output_dir = _ensure_output_dir(output_dir)
    nikto_target = _ensure_scheme(target)
    json_file = os.path.join(output_dir, "nikto_output.json")
    cmd = [path, "-h", nikto_target, "-Format", "json", "-output", json_file]

    # nikto.pl requires Perl runtime
    if path.lower().endswith(".pl"):
        perl = shutil.which("perl")
        if not perl:
            cb("nikto: Perl runtime not found in PATH; skipping nikto.pl")
            return []
        cmd = [perl, path, "-h", nikto_target, "-Format", "json", "-output", json_file]

    if proxy:
        cmd.extend(["-useproxy", _sanitize_header_part(proxy)])
    merged_hdrs = _build_tool_headers(user_agent=user_agent, custom_headers=custom_headers)
    ua_hdr = next((v for k, v in merged_hdrs.items() if k.lower() == "user-agent"), "")
    if ua_hdr:
        cmd.extend(["-useragent", ua_hdr])

    cb("Running nikto...")
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                       creationflags=_flags(), shell=False)
    except subprocess.TimeoutExpired:
        cb("nikto timed out")
    except Exception as exc:
        cb(f"nikto error: {exc}")
        return []

    if not os.path.exists(json_file):
        return []

    findings: List[Finding] = []
    try:
        with open(json_file, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)

        vulns: List[Dict] = []
        if isinstance(data, dict):
            vulns = data.get("vulnerabilities", []) or []
        elif isinstance(data, list):
            for entry in data:
                if isinstance(entry, dict) and "vulnerabilities" in entry:
                    vulns.extend(entry.get("vulnerabilities", []) or [])
                elif isinstance(entry, dict):
                    vulns.append(entry)

        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            msg = vuln.get("msg", vuln.get("message", ""))
            osvdb = vuln.get("OSVDB", vuln.get("id", ""))
            method = vuln.get("method", "GET")
            uri = vuln.get("url", vuln.get("uri", ""))

            findings.append(Finding(
                severity=Severity.MEDIUM,
                category="nikto",
                title=f"[nikto] {msg[:80]}",
                description=msg,
                evidence=f"OSVDB-{osvdb}: {method} {uri}" if osvdb else msg,
                url=uri,
                remediation="Review nikto finding and apply recommended fix.",
                metadata={
                    "osvdb": str(osvdb), "method": method,
                    "cwe": "", "owasp": "A05:2021 Security Misconfiguration",
                    "source": "nikto",
                },
            ))

        cb(f"nikto: {len(findings)} findings")
    except (json.JSONDecodeError, Exception) as exc:
        cb(f"nikto parse error: {exc}")

    return findings


def nikto_command(target: str) -> str:
    return f"nikto -h {_ensure_scheme(target)}"


# =====================================================================
# NUCLEI
# =====================================================================

def _has_nuclei_templates() -> bool:
    """Check if Nuclei vulnerability templates directory exists and contains templates."""
    candidate_dirs = [
        Path.home() / "nuclei-templates",
        Path.home() / ".config" / "nuclei-templates",
        get_tools_dir() / "nuclei-templates",
    ]
    xdg_data = os.environ.get("XDG_DATA_HOME")
    if xdg_data:
        candidate_dirs.append(Path(xdg_data) / "nuclei-templates")

    for c in candidate_dirs:
        if c.is_dir():
            try:
                for entry in c.iterdir():
                    if entry.is_file() and entry.suffix in (".yaml", ".yml"):
                        return True
                    if entry.is_dir() and entry.name not in (".git", ".github"):
                        return True
            except Exception:
                continue
    return False


def ensure_nuclei_templates(nuclei_path: str, progress_cb: Optional[Callable[[str], None]] = None) -> bool:
    """Ensure nuclei templates exist, downloading them via -update-templates if missing."""
    cb = progress_cb or (lambda s: None)
    if _has_nuclei_templates():
        return True

    cb("Nuclei templates not found. Running nuclei -update-templates...")
    try:
        proc = subprocess.run(
            [nuclei_path, "-update-templates"],
            capture_output=True,
            text=True,
            timeout=120,
            creationflags=_flags(),
            shell=False,
            stdin=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode == 0:
            cb("Nuclei templates updated successfully.")
            return True
        else:
            cb(f"Nuclei template update warning: {proc.stderr[:200]}")
            return False
    except Exception as exc:
        cb(f"Failed to update Nuclei templates: {exc}")
        return False


def run_nuclei(target: str, output_dir: str, timeout: int = 180,
               progress_cb: Optional[Callable[[str], None]] = None,
               proxy: str = "",
               user_agent: str = "",
               auth_cookie: str = "",
               auth_token: str = "",
               custom_headers: Optional[Dict[str, str]] = None) -> List[Finding]:
    cb = progress_cb or (lambda s: None)
    path = _find("nuclei")
    if not path:
        return []

    output_dir = _ensure_output_dir(output_dir)
    tpl_start = time.monotonic()
    tpl_ok = ensure_nuclei_templates(path, cb)
    if not tpl_ok and not _has_nuclei_templates():
        cb("nuclei: templates unavailable after update check; skipping nuclei scan")
        return []
    scan_timeout = max(10, int(timeout - (time.monotonic() - tpl_start)))

    nuclei_target = _ensure_scheme(target)
    json_file = os.path.join(output_dir, "nuclei_output.jsonl")
    cmd = [path, "-u", nuclei_target, "-jsonl", "-o", json_file, "-silent", "-severity", "critical,high,medium", "-no-interactsh", "-timeout", "5"]
    if proxy:
        cmd.extend(["-proxy", _sanitize_header_part(proxy)])
    for hk, hv in _build_tool_headers(
        user_agent=user_agent,
        auth_cookie=auth_cookie,
        auth_token=auth_token,
        custom_headers=custom_headers,
    ).items():
        cmd.extend(["-H", f"{hk}: {hv}"])

    cb("Running nuclei...")
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=scan_timeout,
                       stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                       creationflags=_flags(), shell=False)
    except subprocess.TimeoutExpired:
        cb("nuclei timed out")
    except Exception as exc:
        cb(f"nuclei error: {exc}")
        return []

    if not os.path.exists(json_file):
        return []

    findings: List[Finding] = []
    _sev_map = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
                "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}

    try:
        with open(json_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue

                template_id = entry.get("template-id", entry.get("templateID", ""))
                info_dict = entry.get("info") or {}
                name = info_dict.get("name", template_id)
                severity_str = (info_dict.get("severity") or "info").lower()
                matched = entry.get("matched-at", entry.get("matched", ""))
                extracted = entry.get("extracted-results", [])
                classification = info_dict.get("classification") or {}
                cve_refs = classification.get("cve-id", []) or []
                if isinstance(cve_refs, str):
                    cve_refs = [cve_refs]
                cwe_refs = classification.get("cwe-id", []) or []
                if isinstance(cwe_refs, str):
                    cwe_refs = [cwe_refs]
                cwe_str = ", ".join(str(c) for c in cwe_refs if c)

                findings.append(Finding(
                    severity=_sev_map.get(severity_str, Severity.INFO),
                    category="nuclei",
                    title=f"[nuclei] {name}",
                    description=entry.get("info", {}).get("description", name),
                    evidence=f"Template: {template_id}\nMatched: {matched}" +
                             (f"\nExtracted: {extracted}" if extracted else "") +
                             (f"\nCVE: {', '.join(cve_refs)}" if cve_refs else ""),
                    url=matched,
                    remediation=entry.get("info", {}).get("remediation", "See nuclei template for details."),
                    metadata={
                        "template_id": template_id,
                        "cve": ", ".join(cve_refs) if cve_refs else "",
                        "cwe": cwe_str, "owasp": "",
                        "source": "nuclei",
                    },
                ))

        cb(f"nuclei: {len(findings)} findings")
    except Exception as exc:
        cb(f"nuclei parse error: {exc}")

    return findings


def nuclei_command(target: str) -> str:
    return f"nuclei -u {_ensure_scheme(target)} -severity critical,high,medium"


# =====================================================================
# GOBUSTER
# =====================================================================

def run_gobuster(target: str, output_dir: str, wordlist: str = "",
                 timeout: int = 120,
                 progress_cb: Optional[Callable[[str], None]] = None,
                 proxy: str = "",
                 user_agent: str = "",
                 auth_cookie: str = "",
                 auth_token: str = "",
                 custom_headers: Optional[Dict[str, str]] = None) -> List[Finding]:
    cb = progress_cb or (lambda s: None)
    path = _find("gobuster")
    if not path:
        return []

    output_dir = _ensure_output_dir(output_dir)
    target = _ensure_scheme(target)

    if not wordlist:
        # Try SecLists
        seclist_candidates = [
            get_tools_dir().parent / "SecLists" / "common.txt",
            Path(os.environ.get("APPDATA", os.path.expanduser("~"))) / "WebRipper" / "SecLists" / "common.txt",
        ]
        sl = next((p for p in seclist_candidates if p.is_file()), None)
        if sl is not None:
            wordlist = str(sl)
        else:
            try:
                from ..wordlists.paths import BUILTIN_PATHS
                temp_wl = Path(output_dir) / "_gobuster_builtin.txt"
                temp_wl.write_text("\n".join(p.lstrip("/") for p in BUILTIN_PATHS), encoding="utf-8")
                wordlist = str(temp_wl)
            except Exception:
                cb("gobuster: no wordlist available")
                return []

    out_file = os.path.join(output_dir, "gobuster_output.txt")
    cmd = [path, "dir", "-u", target, "-w", wordlist, "-o", out_file,
           "-q", "--no-color", "-t", "20"]
    if proxy:
        cmd.extend(["-p", _sanitize_header_part(proxy)])
    merged_hdrs = _build_tool_headers(
        user_agent=user_agent,
        auth_cookie=auth_cookie,
        auth_token=auth_token,
        custom_headers=custom_headers,
    )
    ua_key = next((k for k in merged_hdrs if k.lower() == "user-agent"), None)
    if ua_key:
        cmd.extend(["-a", merged_hdrs.pop(ua_key)])
    for hk, hv in merged_hdrs.items():
        cmd.extend(["-H", f"{hk}: {hv}"])

    cb("Running gobuster...")
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                       creationflags=_flags(), shell=False)
    except subprocess.TimeoutExpired:
        cb("gobuster timed out")
    except Exception as exc:
        cb(f"gobuster error: {exc}")
        return []

    if not os.path.exists(out_file):
        return []

    findings: List[Finding] = []
    try:
        with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                # gobuster output: /path (Status: 200) [Size: 1234]
                m = re.match(r"(/\S+)\s+\(Status:\s*(\d+)\)\s*\[Size:\s*(\d+)\]", line)
                if m:
                    path_found, status, size = m.group(1), int(m.group(2)), int(m.group(3))
                    if status in (200, 201, 301, 302, 403):
                        sev = Severity.MEDIUM if status == 200 else Severity.LOW
                        findings.append(Finding(
                            severity=sev,
                            category="gobuster",
                            title=f"[gobuster] {path_found} ({status})",
                            description=f"Directory/file found: {path_found}",
                            evidence=f"Status: {status}, Size: {size}",
                            url=f"{target.rstrip('/')}{path_found}",
                            metadata={"status": status, "size": size,
                                      "cwe": "", "owasp": "", "source": "gobuster"},
                        ))
        cb(f"gobuster: {len(findings)} paths found")
    except Exception as exc:
        cb(f"gobuster parse error: {exc}")

    return findings


def gobuster_command(target: str) -> str:
    return f"gobuster dir -u {_ensure_scheme(target)} -w /usr/share/seclists/Discovery/Web-Content/common.txt -t 30"


# =====================================================================
# SSLSCAN
# =====================================================================

def run_sslscan(target: str, output_dir: str, timeout: int = 60,
                progress_cb: Optional[Callable[[str], None]] = None) -> List[Finding]:
    cb = progress_cb or (lambda s: None)
    path = _find("sslscan")
    if not path:
        return []

    output_dir = _ensure_output_dir(output_dir)
    host, port_num, is_ipv6 = _extract_host_port_and_ipv6(target)
    if not _is_safe_positional_host(host):
        cb("sslscan: refusing target host that looks like a CLI flag")
        return []
    if is_ipv6:
        ssl_target = f"[{host}]:{port_num}" if port_num else host
    else:
        ssl_target = f"{host}:{port_num}" if port_num else host

    xml_file = os.path.join(output_dir, "sslscan_output.xml")
    cmd = [path] + (["-6"] if is_ipv6 else []) + [f"--xml={xml_file}", ssl_target]

    cb("Running sslscan...")
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                       creationflags=_flags(), shell=False)
    except subprocess.TimeoutExpired:
        cb("sslscan timed out")
    except Exception as exc:
        cb(f"sslscan error: {exc}")
        return []

    if not os.path.exists(xml_file):
        return []

    findings: List[Finding] = []
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()

        for cipher in root.findall(".//cipher"):
            status = cipher.get("status", "")
            sslversion = cipher.get("sslversion", "")
            name = cipher.get("cipher", "")
            bits = cipher.get("bits", "")

            if status == "accepted" and ("SSLv" in sslversion or "TLSv1.0" in sslversion or "TLSv1.1" in sslversion):
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="sslscan",
                    title=f"[sslscan] Weak cipher: {name} ({sslversion})",
                    description=f"Cipher {name} accepted on deprecated {sslversion}.",
                    evidence=f"{sslversion}: {name} ({bits}-bit)",
                    remediation=f"Disable {sslversion} and this cipher suite.",
                    metadata={"cwe": "CWE-326", "owasp": "A02:2021 Cryptographic Failures",
                              "source": "sslscan"},
                ))

        cb(f"sslscan: {len(findings)} findings")
    except ET.ParseError as exc:
        cb(f"sslscan XML parse error: {exc}")

    return findings


def sslscan_command(target: str) -> str:
    host, port_num, is_ipv6 = _extract_host_port_and_ipv6(target)
    if is_ipv6:
        ssl_target = f"[{host}]:{port_num}" if port_num else host
        return f"sslscan -6 {ssl_target}"
    ssl_target = f"{host}:{port_num}" if port_num else host
    return f"sslscan {ssl_target}"


# =====================================================================
# SUBFINDER
# =====================================================================

def run_subfinder(target: str, output_dir: str, timeout: int = 120,
                  progress_cb: Optional[Callable[[str], None]] = None) -> List[Finding]:
    """Run subfinder to enumerate passive subdomains for the target host."""
    cb = progress_cb or (lambda s: None)
    path = _find("subfinder")
    if not path:
        return []

    host, _, _ = _extract_host_port_and_ipv6(target)
    if not _is_safe_positional_host(host):
        cb("subfinder: refusing target host that looks like a CLI flag")
        return []
    try:
        ipaddress.ip_address(host.strip("[]"))
        cb("subfinder: target is an IP address; skipping subdomain enumeration")
        return []
    except ValueError:
        pass

    output_dir = _ensure_output_dir(output_dir)
    json_file = os.path.join(output_dir, "subfinder_output.jsonl")
    cmd = [path, "-d", host, "-json", "-o", json_file, "-silent"]

    cb("Running subfinder...")
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                       creationflags=_flags(), shell=False)
    except subprocess.TimeoutExpired:
        cb("subfinder timed out")
    except Exception as exc:
        cb(f"subfinder error: {exc}")
        return []

    if not os.path.exists(json_file):
        return []

    findings: List[Finding] = []
    seen: set[str] = set()
    try:
        with open(json_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                sub = ""
                source_name = ""
                try:
                    entry = json.loads(line)
                    if isinstance(entry, dict):
                        sub = str(entry.get("host", "") or "").strip()
                        source_name = str(entry.get("source", "") or "").strip()
                except json.JSONDecodeError:
                    sub = line
                if not sub or sub in seen:
                    continue
                seen.add(sub)
                findings.append(Finding(
                    severity=Severity.INFO,
                    category="subfinder",
                    title=f"[subfinder] Subdomain discovered: {sub}",
                    description=f"Passive subdomain enumeration discovered {sub} for {host}.",
                    evidence=f"Subdomain: {sub}" + (f" (source: {source_name})" if source_name else ""),
                    url=f"https://{sub}",
                    metadata={"subdomain": sub, "root_domain": host, "source": "subfinder"},
                ))
        cb(f"subfinder: {len(findings)} subdomains discovered")
    except Exception as exc:
        cb(f"subfinder parse error: {exc}")

    return findings


def subfinder_command(target: str) -> str:
    host, _, _ = _extract_host_port_and_ipv6(target)
    return f"subfinder -d {host} -silent"


# =====================================================================
# HTTPX
# =====================================================================

def run_httpx(target: str, output_dir: str, timeout: int = 120,
              progress_cb: Optional[Callable[[str], None]] = None,
              proxy: str = "",
              user_agent: str = "",
              auth_cookie: str = "",
              auth_token: str = "",
              custom_headers: Optional[Dict[str, str]] = None) -> List[Finding]:
    """Run ProjectDiscovery httpx for HTTP probing, title extraction, and tech fingerprinting."""
    cb = progress_cb or (lambda s: None)
    path = _find("httpx")
    if not path:
        return []

    output_dir = _ensure_output_dir(output_dir)
    httpx_target = _ensure_scheme(target)
    json_file = os.path.join(output_dir, "httpx_output.jsonl")
    cmd = [path, "-u", httpx_target, "-json", "-o", json_file, "-silent", "-title", "-tech-detect", "-status-code"]
    if proxy:
        cmd.extend(["-http-proxy", _sanitize_header_part(proxy)])
    for hk, hv in _build_tool_headers(
        user_agent=user_agent,
        auth_cookie=auth_cookie,
        auth_token=auth_token,
        custom_headers=custom_headers,
    ).items():
        cmd.extend(["-H", f"{hk}: {hv}"])

    cb("Running httpx...")
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                       creationflags=_flags(), shell=False)
    except subprocess.TimeoutExpired:
        cb("httpx timed out")
    except Exception as exc:
        cb(f"httpx error: {exc}")
        return []

    if not os.path.exists(json_file):
        return []

    findings: List[Finding] = []
    try:
        with open(json_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(entry, dict):
                    continue
                probe_url = str(entry.get("url", httpx_target) or httpx_target)
                status_code = entry.get("status_code", entry.get("status-code", 0))
                title = str(entry.get("title", "") or "")
                techs = entry.get("tech", entry.get("technologies", [])) or []
                webserver = str(entry.get("webserver", "") or "")

                ev_parts = [f"URL: {probe_url}", f"Status: {status_code}"]
                if title:
                    ev_parts.append(f"Title: {title}")
                if webserver:
                    ev_parts.append(f"Server: {webserver}")
                if techs:
                    ev_parts.append(f"Tech: {', '.join(str(t) for t in techs)}")

                findings.append(Finding(
                    severity=Severity.INFO,
                    category="httpx",
                    title=f"[httpx] {probe_url} ({status_code})" + (f" — {title[:60]}" if title else ""),
                    description="HTTP probing and technology detection via httpx.",
                    evidence="\n".join(ev_parts),
                    url=probe_url,
                    metadata={
                        "status_code": status_code,
                        "title": title,
                        "webserver": webserver,
                        "tech": techs,
                        "source": "httpx",
                    },
                ))
        cb(f"httpx: {len(findings)} live endpoints probed")
    except Exception as exc:
        cb(f"httpx parse error: {exc}")

    return findings


def httpx_command(target: str) -> str:
    return f"httpx -u {_ensure_scheme(target)} -title -tech-detect -status-code -silent"


# =====================================================================
# SQLMAP — Command generation only (does NOT auto-run)
# =====================================================================

def _sanitize_sqlmap_arg(val: str) -> str:
    cleaned = re.sub(r"[\r\n\x00]+", "", str(val or ""))
    return shlex.quote(cleaned)


def generate_sqlmap_commands(
    endpoints: List[str],
    forms: Optional[List[Dict]] = None,
) -> List[str]:
    """Generate safely quoted sqlmap commands for discovered endpoints with parameters."""
    commands = []

    for endpoint in endpoints:
        if "?" in endpoint and "=" in endpoint:
            quoted_ep = _sanitize_sqlmap_arg(endpoint)
            commands.append(
                f"sqlmap -u {quoted_ep} --batch --level=3 --risk=2 --threads=5"
            )

    if forms:
        for form in forms:
            action = form.get("action", "")
            method = form.get("method", "POST")
            params = form.get("params", "")
            if action and method.upper() == "POST" and params:
                quoted_action = _sanitize_sqlmap_arg(action)
                quoted_params = _sanitize_sqlmap_arg(params)
                commands.append(
                    f"sqlmap -u {quoted_action} --data={quoted_params} --batch --level=3 --risk=2"
                )

    return commands


# =====================================================================
# OWASP ZAP
# =====================================================================

def run_zap(
    target: str,
    output_dir: str = "",
    timeout: int = 120,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> List[Finding]:
    """
    Run ZAP passive/active harvesting step if ZAP is running on port 8090 or 8091,
    delegating to ZAPManager to harvest findings.
    Ensures all findings strictly adhere to WebRipper's finding contract
    (confidence='POSSIBLE' or 'INFO', never 'VERIFIED').
    """
    cb = progress_cb or (lambda s: None)
    try:
        from .zap import ZAPManager
    except Exception as exc:
        cb(f"zap: ZAPManager not available: {exc}")
        return []

    try:
        mgr = ZAPManager()
        zap_info = mgr.detect_zap()
        is_running = mgr.is_proxy_running()
        if not is_running:
            try:
                mgr_fb = ZAPManager(port=8091)
                if mgr_fb.is_proxy_running():
                    mgr = mgr_fb
                    is_running = True
            except TypeError:
                # Support zero-arg mock ZAPManager classes in tests
                pass

        if not is_running:
            if not zap_info.get("installed"):
                cb("zap: OWASP ZAP is not installed or running")
            else:
                cb("zap: OWASP ZAP is installed but no active daemon is running on ports 8090/8091; skipping alert harvest")
            return []

        cb("Harvesting findings from OWASP ZAP...")
        if hasattr(mgr, "drain_passive_scan"):
            try:
                mgr.drain_passive_scan(timeout=min(20.0, float(timeout)), settle_delay=1.0)
            except Exception as drain_exc:
                cb(f"zap: passive scan drain notice: {drain_exc}")

        clean_target = _ensure_scheme(target)
        raw_findings = mgr.get_alerts(base_url=clean_target) if hasattr(mgr, "get_alerts") else []
        enforced_findings: List[Finding] = []

        for f in raw_findings:
            # Enforce WebRipper finding contract: confidence must only be POSSIBLE or INFO, never VERIFIED
            conf = f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence)
            if conf.upper() == "INFO" or f.severity == Severity.INFO:
                f.confidence = "INFO"
            else:
                f.confidence = "POSSIBLE"
            enforced_findings.append(f)

        cb(f"zap: {len(enforced_findings)} findings harvested")
        return enforced_findings
    except Exception as exc:
        cb(f"zap error: {exc}")
        return []


def zap_command(target: str) -> str:
    return "zaproxy -Xmx512m -daemon -port 8090"


# =====================================================================
# Runner — runs all available tools
# =====================================================================

def run_all_tools(
    target: str, output_dir: str,
    endpoints: Optional[List[str]] = None,
    timeout: int = 120,
    progress_cb: Optional[Callable[[str], None]] = None,
    wordlist_path: str = "",
    forms: Optional[List[Dict]] = None,
    skip_zap: bool = False,
    proxy: str = "",
    user_agent: str = "",
    auth_cookie: str = "",
    auth_token: str = "",
    custom_headers: Optional[Dict[str, str]] = None,
) -> Tuple[List[Finding], Dict[str, str]]:
    """Run all detected tools. Returns (findings, manual_commands)."""
    cb = progress_cb or (lambda s: None)
    output_dir = _ensure_output_dir(output_dir)
    all_findings: List[Finding] = []
    manual_commands: Dict[str, str] = {}

    http_opts: Dict[str, Any] = {}
    if proxy:
        http_opts["proxy"] = proxy
    if user_agent:
        http_opts["user_agent"] = user_agent
    if auth_cookie:
        http_opts["auth_cookie"] = auth_cookie
    if auth_token:
        http_opts["auth_token"] = auth_token
    if custom_headers:
        http_opts["custom_headers"] = dict(custom_headers)

    # Always generate manual commands
    manual_commands["nmap"] = nmap_command(target)
    manual_commands["nikto"] = nikto_command(target)
    manual_commands["nuclei"] = nuclei_command(target)
    manual_commands["gobuster"] = gobuster_command(target)
    manual_commands["sslscan"] = sslscan_command(target)
    manual_commands["httpx"] = httpx_command(target)
    manual_commands["subfinder"] = subfinder_command(target)
    manual_commands["zaproxy"] = zap_command(target)

    if endpoints or forms:
        sqli_cmds = generate_sqlmap_commands(endpoints or [], forms=forms)
        if sqli_cmds:
            manual_commands["sqlmap"] = "\n".join(sqli_cmds)

    # Run installed tools (respecting user-configured timeout without artificial caps)
    tool_runners = [
        ("nmap", run_nmap, {"target": target, "output_dir": output_dir, "timeout": timeout}),
        ("nikto", run_nikto, {"target": target, "output_dir": output_dir, "timeout": timeout, **http_opts}),
        ("nuclei", run_nuclei, {"target": target, "output_dir": output_dir, "timeout": timeout, **http_opts}),
        ("sslscan", run_sslscan, {"target": target, "output_dir": output_dir, "timeout": timeout}),
        ("httpx", run_httpx, {"target": target, "output_dir": output_dir, "timeout": timeout, **http_opts}),
        ("subfinder", run_subfinder, {"target": target, "output_dir": output_dir, "timeout": timeout}),
    ]

    for name, runner, kwargs in tool_runners:
        if _find(name):
            cb(f"\n=== Running {name} ===")
            try:
                findings = runner(progress_cb=cb, **kwargs)
                all_findings.extend(findings)
                cb(f"{name}: {len(findings)} findings")
            except Exception as exc:
                cb(f"{name} failed: {exc}")
        else:
            cb(f"{name}: not installed (use manual command)")

    # Gobuster needs wordlist
    if _find("gobuster"):
        cb("\n=== Running gobuster ===")
        try:
            findings = run_gobuster(
                target,
                output_dir,
                wordlist=wordlist_path,
                timeout=timeout,
                progress_cb=cb,
                **http_opts,
            )
            all_findings.extend(findings)
        except Exception as exc:
            cb(f"gobuster failed: {exc}")

    # OWASP ZAP
    if not skip_zap and (_find("zaproxy") or _find("zap")):
        cb("\n=== Running OWASP ZAP ===")
        try:
            findings = run_zap(target, output_dir, timeout=timeout, progress_cb=cb)
            all_findings.extend(findings)
        except Exception as exc:
            cb(f"zaproxy failed: {exc}")

    return all_findings, manual_commands
