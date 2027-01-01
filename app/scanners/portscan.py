"""
TCP port scanner for WebRipper Recon.

Async TCP connect scan on top 100 ports with service banner grabbing.
Used as fallback when nmap is not installed.
"""

from __future__ import annotations

import asyncio
import re
import socket
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .base import BaseScanner
from ..models import Finding, ScanResult, Severity

# Top 100 most common ports
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 161, 389, 443, 445, 465, 514, 587, 636, 993,
    995, 1025, 1080, 1433, 1434, 1521, 1723, 2049, 2082, 2083,
    2086, 2087, 2096, 2181, 3000, 3128, 3306, 3389, 4443, 4444,
    4567, 4848, 5000, 5432, 5555, 5601, 5672, 5900, 5984, 6379,
    6443, 7001, 7002, 7077, 7443, 8000, 8008, 8009, 8080, 8081,
    8082, 8083, 8088, 8089, 8090, 8161, 8443, 8444, 8500, 8834,
    8880, 8888, 8983, 9000, 9001, 9042, 9043, 9060, 9090, 9091,
    9200, 9300, 9443, 9999, 10000, 10250, 11211, 15672, 27017, 27018,
    28017, 50000, 50070, 50075, 61616, 2375, 2376, 4040, 6066, 8472,
]

# HTTP probe ports (common web/admin/API ports)
_HTTP_PROBE_PORTS = frozenset({
    80, 3000, 5000, 8000, 8008, 8080,
    8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090,
    8161, 8880, 8888, 9000, 9090, 9200,
})

# Service identification from banner patterns. Specific services
# precede generic HTTP: Docker/CouchDB/Elasticsearch/Jenkins answer
# over HTTP, and an "HTTP/1.1" status line must not mask them.
_SERVICE_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    ("SSH", re.compile(r"SSH-\d", re.IGNORECASE), "SSH remote access"),
    ("FTP", re.compile(r"220.*FTP", re.IGNORECASE), "FTP file transfer"),
    ("SMTP", re.compile(r"220.*SMTP|220.*mail", re.IGNORECASE), "Mail server"),
    ("MySQL", re.compile(r"mysql|MariaDB", re.IGNORECASE), "MySQL database"),
    ("PostgreSQL", re.compile(r"PostgreSQL", re.IGNORECASE), "PostgreSQL database"),
    ("POP3", re.compile(r"\+OK.*POP3", re.IGNORECASE), "POP3 mail"),
    ("Redis", re.compile(r"REDIS|(?:^|[\r\n])\-ERR\s|\+PONG|\-NOAUTH|\-DENIED", re.IGNORECASE), "Redis cache/database"),
    ("MongoDB", re.compile(r"MongoDB|ismaster", re.IGNORECASE), "MongoDB database"),
    ("Elasticsearch", re.compile(r"elasticsearch|lucene|x-elastic-product", re.IGNORECASE), "Elasticsearch"),
    ("RDP", re.compile(r"\x03\x00", re.IGNORECASE), "Remote Desktop"),
    ("IMAP", re.compile(r"\* OK.*IMAP", re.IGNORECASE), "IMAP mail"),
    ("VNC", re.compile(r"^RFB \d{3}\.\d{3}", re.MULTILINE), "VNC remote desktop"),
    ("Memcached", re.compile(r"^VERSION \d+\.\d+", re.MULTILINE), "Memcached cache"),
    ("Docker", re.compile(r"\"ApiVersion\"\s*:|Docker/\d", re.IGNORECASE), "Docker API"),
    ("CouchDB", re.compile(r"\"couchdb\"\s*:", re.IGNORECASE), "CouchDB database"),
    ("Jenkins", re.compile(r"X-Jenkins", re.IGNORECASE), "Jenkins build server"),
    ("Consul", re.compile(r"<title>[^<]*Consul|\"Consul\"", re.IGNORECASE), "HashiCorp Consul"),
    ("Kubelet", re.compile(r"kubelet", re.IGNORECASE), "Kubernetes kubelet"),
    ("Telnet", re.compile(r"telnet", re.IGNORECASE), "Telnet remote access"),
    ("HTTP", re.compile(r"HTTP/\d", re.IGNORECASE), "Web server"),
]

# Banner patterns that are just a service name word: they only count
# as proof on the service's own port, never on an unrelated web page
# that merely mentions the word.
_WEAK_BANNER_SERVICES = frozenset({"Telnet", "Kubelet"})

# Read-only protocol probes for dangerous services that never banner
# first. One short request on the already-open connection; the reply
# must match the service pattern above to count as proof. A bare TCP
# accept (CDN/anycast edge, tarpit, unrelated service) proves nothing
# about which service -- if any -- is behind the port.
_PROTOCOL_PROBES: Dict[int, bytes] = {
    6379: b"PING\r\n",                       # Redis -> +PONG / -NOAUTH
    11211: b"version\r\n",                   # Memcached -> VERSION x.y
    2375: b"GET /version HTTP/1.0\r\nHost: localhost\r\n\r\n",  # Docker
    5984: b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",         # CouchDB
    8500: b"GET /ui/ HTTP/1.0\r\nHost: localhost\r\n\r\n",      # Consul
    9200: b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",         # Elasticsearch
}

# Known port-to-service mapping for when banner grabbing fails
_PORT_SERVICES: Dict[int, Tuple[str, str]] = {
    21: ("FTP", "File Transfer Protocol"),
    22: ("SSH", "Secure Shell"),
    23: ("Telnet", "Unencrypted remote access"),
    25: ("SMTP", "Mail server"),
    53: ("DNS", "Domain Name System"),
    80: ("HTTP", "Web server"),
    110: ("POP3", "Mail retrieval"),
    111: ("RPCbind", "RPC port mapper"),
    135: ("MSRPC", "Microsoft RPC"),
    139: ("NetBIOS", "Windows file sharing"),
    143: ("IMAP", "Mail access"),
    161: ("SNMP", "Network monitoring"),
    389: ("LDAP", "Directory service"),
    443: ("HTTPS", "Encrypted web server"),
    445: ("SMB", "Windows file sharing"),
    465: ("SMTPS", "Encrypted mail"),
    514: ("Syslog", "System logging / RSH"),
    587: ("SMTP Submission", "Mail submission"),
    636: ("LDAPS", "Encrypted LDAP"),
    993: ("IMAPS", "Encrypted IMAP"),
    995: ("POP3S", "Encrypted POP3"),
    1025: ("RPC/NFS", "Microsoft RPC / NFS"),
    1080: ("SOCKS", "SOCKS proxy"),
    1433: ("MSSQL", "Microsoft SQL Server"),
    1434: ("MSSQL Monitor", "Microsoft SQL Server Browser"),
    1521: ("Oracle", "Oracle database"),
    1723: ("PPTP", "Point-to-Point Tunneling Protocol"),
    2049: ("NFS", "Network File System"),
    2082: ("cPanel", "cPanel web interface"),
    2083: ("cPanel SSL", "cPanel HTTPS interface"),
    2086: ("WHM", "Web Host Manager"),
    2087: ("WHM SSL", "Web Host Manager HTTPS"),
    2096: ("Webmail SSL", "cPanel Webmail HTTPS"),
    2181: ("ZooKeeper", "Apache ZooKeeper"),
    2375: ("Docker", "Docker API (unencrypted)"),
    2376: ("Docker TLS", "Docker API (encrypted)"),
    3000: ("Dev Server", "Node.js/Grafana/Gitea"),
    3128: ("Squid", "Squid HTTP proxy"),
    3306: ("MySQL", "MySQL database"),
    3389: ("RDP", "Remote Desktop Protocol"),
    4040: ("Spark UI", "Apache Spark web UI"),
    4443: ("HTTPS Alt", "Alternative HTTPS"),
    4444: ("Metasploit/Selenium", "Default listener / Selenium Grid"),
    4567: ("HTTP Alt", "Sinatra / HTTP alternative"),
    4848: ("GlassFish", "GlassFish admin console"),
    5000: ("Dev Server", "Flask/Docker Registry"),
    5432: ("PostgreSQL", "PostgreSQL database"),
    5555: ("ADB/Freeciv", "Android Debug Bridge / alt service"),
    5601: ("Kibana", "Elasticsearch dashboard"),
    5672: ("AMQP", "RabbitMQ messaging"),
    5900: ("VNC", "Virtual Network Computing"),
    5984: ("CouchDB", "CouchDB database"),
    6066: ("Spark REST", "Apache Spark REST submission"),
    6379: ("Redis", "Redis cache/database"),
    6443: ("Kubernetes API", "K8s API server"),
    7001: ("WebLogic", "Oracle WebLogic"),
    7002: ("WebLogic SSL", "Oracle WebLogic HTTPS"),
    7077: ("Spark Master", "Apache Spark master"),
    7443: ("HTTPS Alt", "Alternative HTTPS"),
    8000: ("HTTP Alt", "Alternative HTTP"),
    8008: ("HTTP Alt", "Alternative HTTP"),
    8009: ("AJP", "Apache JServ Protocol"),
    8080: ("HTTP Proxy", "HTTP proxy/alt web server"),
    8081: ("HTTP Alt", "Alternative HTTP"),
    8082: ("HTTP Alt", "Alternative HTTP"),
    8083: ("HTTP Alt", "Alternative HTTP"),
    8088: ("HTTP Alt", "Alternative HTTP / YARN"),
    8089: ("Splunk", "Splunk management / HTTP Alt"),
    8090: ("HTTP Alt", "Alternative HTTP / Confluence"),
    8161: ("ActiveMQ Web", "Apache ActiveMQ web console"),
    8443: ("HTTPS Alt", "Alternative HTTPS"),
    8444: ("HTTPS Alt", "Alternative HTTPS"),
    8472: ("Flannel VXLAN", "Kubernetes overlay network"),
    8500: ("Consul", "HashiCorp Consul"),
    8834: ("Nessus", "Nessus vulnerability scanner"),
    8880: ("HTTP Alt", "Alternative HTTP"),
    8888: ("HTTP Alt", "Alternative HTTP"),
    8983: ("Solr", "Apache Solr"),
    9000: ("SonarQube", "SonarQube/PHP-FPM"),
    9001: ("Supervisor/Tor", "Supervisor / Tor ORPort"),
    9042: ("Cassandra", "Apache Cassandra CQL"),
    9043: ("Cassandra SSL", "Apache Cassandra TLS"),
    9060: ("WebSphere", "IBM WebSphere admin console"),
    9090: ("Prometheus", "Prometheus monitoring"),
    9091: ("HTTP Alt", "Alternative HTTP / Pushgateway"),
    9200: ("Elasticsearch", "Elasticsearch HTTP"),
    9300: ("Elasticsearch", "Elasticsearch transport"),
    9443: ("HTTPS Alt", "Alternative HTTPS"),
    9999: ("HTTP Alt", "Alternative HTTP / Debug port"),
    10000: ("Webmin", "Webmin admin interface"),
    10250: ("Kubelet", "Kubernetes kubelet"),
    11211: ("Memcached", "Memcached cache"),
    15672: ("RabbitMQ", "RabbitMQ management"),
    27017: ("MongoDB", "MongoDB database"),
    27018: ("MongoDB Shard", "MongoDB shard server"),
    28017: ("MongoDB HTTP", "MongoDB web status interface"),
    50000: ("Jenkins", "Jenkins build server"),
    50070: ("Hadoop NameNode", "Hadoop HDFS web UI"),
    50075: ("Hadoop DataNode", "Hadoop HDFS DataNode UI"),
    61616: ("ActiveMQ", "Apache ActiveMQ OpenWire"),
}

# Dangerous services that should NOT be internet-facing
_DANGEROUS_SERVICES = {
    "Redis": (Severity.CRITICAL, "Redis without authentication allows remote command execution. Attacker connects with redis-cli and runs CONFIG SET dir /var/www/html; CONFIG SET dbfilename shell.php; SET test '<?php system($_GET[\"cmd\"]);?>'; SAVE — creating a webshell for full server control."),
    "MongoDB": (Severity.CRITICAL, "MongoDB without auth allows full database access. Attacker connects with mongosh and runs show dbs; use admin; db.getUsers() to enumerate all data. Ransomware groups automate this to mass-wipe databases."),
    "Elasticsearch": (Severity.HIGH, "Elasticsearch without auth exposes all indexed data. Attacker hits GET /_cat/indices to list all indices, then GET /index/_search?size=10000 to dump data. Often contains logs with PII, credentials, and session tokens."),
    "Memcached": (Severity.HIGH, "Memcached without auth allows reading cached data including session tokens and user data. Also used for DDoS amplification attacks."),
    "Docker": (Severity.CRITICAL, "Exposed Docker API allows full container control. Attacker creates a privileged container mounting the host filesystem: docker -H target:2375 run -v /:/mnt --privileged -it alpine chroot /mnt — full host access."),
    "Kubelet": (Severity.CRITICAL, "Exposed kubelet API allows pod listing, exec into containers, and secrets extraction. Attacker can pivot across the entire Kubernetes cluster."),
    "CouchDB": (Severity.HIGH, "CouchDB without auth allows database enumeration and data theft. GET /_all_dbs lists all databases."),
    "Consul": (Severity.HIGH, "Exposed Consul allows service discovery enumeration, KV store access (may contain secrets), and service registration manipulation."),
    "Telnet": (Severity.HIGH, "Telnet sends credentials in plaintext. Any network observer captures login credentials. Often has default credentials on IoT/network devices."),
    "FTP": (Severity.MEDIUM, "FTP sends credentials in plaintext. Check for anonymous access: ftp target → login: anonymous → password: test@test.com. Anonymous FTP may expose sensitive files."),
    "VNC": (Severity.HIGH, "VNC provides direct graphical desktop access. Many VNC servers have weak or no authentication. Attacker gets full desktop control."),
    "SNMP": (Severity.MEDIUM, "SNMP with default community string 'public' reveals detailed system info: OS version, network interfaces, running processes, installed software."),
    "RDP": (Severity.MEDIUM, "RDP is targeted for brute-force attacks and has had critical vulnerabilities (BlueKeep CVE-2019-0708). Ensure NLA is enabled and use strong credentials."),
    "SMB": (Severity.HIGH, "SMB has had critical vulnerabilities (EternalBlue/MS17-010, PrintNightmare). Check for null sessions: smbclient -L target -N. May expose file shares."),
    "Jenkins": (Severity.HIGH, "Jenkins often has unauthenticated access to /script console allowing Groovy code execution = full server RCE."),
}


class PortScanner(BaseScanner):
    """Async TCP connect scan with service detection and banner grabbing."""

    @property
    def name(self) -> str:
        return "portscan"

    @property
    def description(self) -> str:
        return "TCP port scan with service detection and banner grabbing"

    def scan(self) -> ScanResult:
        start = time.time()
        parsed = urlparse(self._settings.url)
        hostname = parsed.hostname or ""

        if not hostname:
            self._log("No hostname to scan")
            return self._build_result(start)

        ports_to_scan = list(TOP_PORTS)
        if parsed.port and parsed.port not in ports_to_scan:
            ports_to_scan.append(parsed.port)

        self._log(f"Scanning {len(ports_to_scan)} ports on {hostname}...")

        try:
            open_ports = self._run_coro_sync(self._scan_ports(hostname, ports_to_scan))
        except Exception as exc:
            self._log(f"Port scan error: {exc}")
            open_ports = []

        self._log(f"Port scan complete: {len(open_ports)} open ports, {len(self._findings)} findings")
        return self._build_result(
            start, hostname=hostname,
            open_ports=[p for p, _, _ in open_ports],
            total_scanned=len(ports_to_scan),
        )

    async def _scan_ports(
        self, hostname: str, ports: Optional[List[int]] = None,
    ) -> List[Tuple[int, str, str]]:
        """Scan all ports concurrently and return (port, service, banner) for open ports."""
        sem = asyncio.Semaphore(20)
        open_ports: List[Tuple[int, str, str]] = []
        raw_timeout = float(getattr(self._settings, "timeout", 2.0) or 2.0)
        connect_timeout = max(0.1, min(raw_timeout, 5.0))
        banner_timeout = max(0.1, min(connect_timeout, 1.0))
        delay = float(getattr(self._settings, "delay", 0.0) or 0.0)
        target_ports = ports if ports is not None else TOP_PORTS

        async def check_port(port: int) -> Optional[Tuple[int, str, str]]:
            async with sem:
                if delay > 0:
                    await asyncio.sleep(delay)
                writer = None
                try:
                    fut = asyncio.open_connection(hostname, port)
                    reader, writer = await asyncio.wait_for(fut, timeout=connect_timeout)

                    # Grab banner; dangerous services that never
                    # banner first get one read-only protocol probe,
                    # web ports an HTTP HEAD.
                    banner = ""
                    try:
                        if port in _PROTOCOL_PROBES:
                            writer.write(_PROTOCOL_PROBES[port])
                            await writer.drain()
                        elif port in _HTTP_PROBE_PORTS:
                            writer.write(b"HEAD / HTTP/1.0\r\nHost: " + hostname.encode() + b"\r\n\r\n")
                            await writer.drain()
                        data = await asyncio.wait_for(reader.read(4096), timeout=banner_timeout)
                        banner = data.decode("utf-8", errors="replace").strip()[:1024]
                    except (asyncio.TimeoutError, UnicodeDecodeError, OSError):
                        pass

                    # Identify service
                    service = self._identify_service(port, banner)
                    return (port, service, banner)

                except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                    return None
                finally:
                    if writer is not None:
                        try:
                            writer.close()
                            await writer.wait_closed()
                        except Exception:
                            pass

        tasks = [check_port(port) for port in target_ports]
        results = await asyncio.gather(*tasks)

        for result in results:
            if result:
                open_ports.append(result)

        if self._looks_like_tarpit(open_ports):
            # Proxy/fake-DNS/tarpit accepts nearly every port; per-port
            # findings are artifacts, collapse to one honest note.
            self._add_finding(Finding(
                severity=Severity.INFO,
                category="portscan",
                title=f"Port scan inconclusive: {len(open_ports)} ports accept TCP (proxy/tarpit artifact)",
                description=(
                    "Nearly every probed port accepted a TCP connection "
                    "with little banner proof; this indicates a proxy, "
                    "fake-DNS resolver, CDN edge, or tarpit, not real "
                    "exposed services. Per-port results suppressed."
                ),
                evidence=f"{len(open_ports)} open of {len(target_ports)} probed",
                url=hostname,
                metadata={"open_ports": [p for p, _, _ in open_ports],
                          "tarpit_suspected": True},
            ))
            return open_ports

        for port, service, banner in open_ports:
            self._report_open_port(hostname, port, service, banner)

        return open_ports

    @classmethod
    def _looks_like_tarpit(cls, open_ports) -> bool:
        if len(open_ports) < 40:
            return False
        proven = sum(
            1 for port, service, banner in open_ports
            if cls._banner_proves_service(port, service, banner)
        )
        return proven / len(open_ports) < 0.2

    def _identify_service(self, port: int, banner: str) -> str:
        """Identify service from banner or port number."""
        if banner:
            if port in (110, 995) and banner.lstrip().startswith("+OK"):
                return "POP3"
            for svc_name, pattern, _ in _SERVICE_PATTERNS:
                if svc_name in _WEAK_BANNER_SERVICES and \
                        _PORT_SERVICES.get(port, ("", ""))[0] != svc_name:
                    continue
                if pattern.search(banner):
                    return svc_name

        if port in _PORT_SERVICES:
            return _PORT_SERVICES[port][0]

        return "Unknown"

    @staticmethod
    def _banner_proves_service(port: int, service: str, banner: str) -> bool:
        """True only when the banner/protocol reply identifies *service*.

        A bare TCP accept proves the port is open, not what is behind
        it: CDN/anycast edges and tarpits accept on ports where no
        such service exists.
        """
        if not banner:
            return False
        if service == "POP3" and port in (110, 995) and \
                banner.lstrip().startswith("+OK"):
            return True
        if service in _WEAK_BANNER_SERVICES and \
                _PORT_SERVICES.get(port, ("", ""))[0] != service:
            return False
        for svc_name, pattern, _ in _SERVICE_PATTERNS:
            if svc_name == service:
                return bool(pattern.search(banner))
        return False

    def _report_open_port(self, hostname: str, port: int, service: str, banner: str) -> None:
        """Create a finding for an open port."""
        port_info = _PORT_SERVICES.get(port, ("Unknown", "Unknown service"))
        svc_desc = port_info[1] if port in _PORT_SERVICES else service

        proven = self._banner_proves_service(port, service, banner)

        # Dangerous-service severity requires banner/protocol proof.
        # TCP-accept-only on a dangerous port (typical CDN edge) is
        # an INFO open-port note with the suspected service named.
        if service in _DANGEROUS_SERVICES and proven:
            sev, exploit = _DANGEROUS_SERVICES[service]
            self._add_finding(Finding(
                severity=sev,
                category="portscan",
                title=f"DANGEROUS: {service} on port {port}",
                description=f"{service} ({svc_desc}) is exposed to the internet on port {port}.",
                evidence=f"Port {port} OPEN — {service}" + (f"\nBanner: {banner}" if banner else ""),
                url=f"{hostname}:{port}",
                remediation=f"Restrict {service} access with firewall rules. Only allow connections from trusted IPs. Enable authentication if not already configured.",
                metadata={
                    "exploit": exploit,
                    "impact": f"Depends on {service} configuration — ranges from data theft to full server compromise",
                    "cwe": "CWE-284",
                    "owasp": "A05:2021 Security Misconfiguration",
                    "time_to_exploit": "~5 minutes for unauthenticated services",
                    "port": port, "service": service, "banner": banner,
                    "service_confirmed": True, "proof": "banner",
                },
            ))
        else:
            unconfirmed_dangerous = service in _DANGEROUS_SERVICES
            self._add_finding(Finding(
                severity=Severity.INFO,
                category="portscan",
                title=(f"Open port: {port}/{service} (unconfirmed)"
                       if unconfirmed_dangerous
                       else f"Open port: {port}/{service}"),
                description=(
                    f"Port {port} accepts TCP connections but gave no "
                    f"banner/protocol proof of {service} ({svc_desc}); "
                    f"this may be a CDN/anycast edge, tarpit, or a "
                    f"different service. Verify before treating as "
                    f"exposed {service}."
                    if unconfirmed_dangerous else
                    f"{service} ({svc_desc}) is running on port {port}."
                ),
                evidence=f"Port {port} OPEN — {service}" + (f"\nBanner: {banner}" if banner else " (no banner; TCP accept only)"),
                url=f"{hostname}:{port}",
                metadata={
                    "port": port, "service": service, "banner": banner,
                    "service_confirmed": proven,
                    "proof": "banner" if proven else "tcp-accept-only",
                    **({"suspected_service": service}
                       if unconfirmed_dangerous else {}),
                    "cwe": "", "owasp": "",
                },
            ))
