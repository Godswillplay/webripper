"""
TLS/SSL certificate scanner for WebRipper Recon.

Analyzes the target's TLS configuration: certificate validity, TLS version,
cipher suites, mixed content, and certificate chain issues.
"""

from __future__ import annotations

import os
import re
import ssl
import socket
import tempfile
import time
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from .base import BaseScanner
from ..models import Finding, ScanResult, Severity


class TLSScanner(BaseScanner):
    """Analyzes TLS certificate and configuration of the target."""

    @property
    def name(self) -> str:
        return "tls"

    @property
    def description(self) -> str:
        return "Analyzes TLS certificate validity, version, ciphers, and mixed content"

    def scan(self) -> ScanResult:
        start = time.time()
        target_url = self._settings.url or ""
        try:
            parsed = urlparse(target_url)
            scheme = (parsed.scheme or "http").lower()
            hostname = parsed.hostname or ""
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            self._log(f"Invalid target URL '{target_url}': {exc}")
            return self._build_result(start, error=str(exc))

        if scheme != "https":
            self._add_finding(Finding(
                severity=Severity.HIGH,
                category="tls",
                title="Site uses HTTP (no encryption)",
                description="Target URL uses unencrypted HTTP. All data transmitted in plaintext.",
                evidence=target_url,
                url=target_url,
                remediation="Enable HTTPS with a valid TLS certificate. Use Let's Encrypt for free certificates. Redirect all HTTP to HTTPS.",
                metadata={
                    "exploit": "Attacker on the same network runs Wireshark/tcpdump or uses ARP spoofing (Bettercap/Ettercap) to intercept ALL traffic: credentials, session cookies, personal data, API responses — everything is visible in plaintext.",
                    "impact": "Complete traffic interception — credentials, session tokens, personal data exposed to network attackers",
                    "cwe": "CWE-319", "owasp": "A02:2021 Cryptographic Failures",
                    "time_to_exploit": "~2 minutes on shared network",
                },
            ))
            self._check_mixed_content()
            return self._build_result(start, scheme="http")

        self._log(f"Analyzing TLS for {hostname}:{port}")

        # Connect and get certificate info
        self._check_certificate(hostname, port)
        self._check_mixed_content()

        self._log(f"TLS scan complete: {len(self._findings)} findings")
        return self._build_result(start, hostname=hostname, port=port)

    def _get_timeout(self) -> float:
        try:
            t = float(getattr(self._settings, "timeout", 10) or 10)
            return max(1.0, t)
        except (TypeError, ValueError):
            return 10.0

    def _open_connection(self, hostname: str, port: int, timeout: float) -> socket.socket:
        """Open a TCP socket, tunneling through HTTP CONNECT proxy if configured."""
        proxy = self._get_proxy()
        if proxy:
            try:
                pp = urlparse(proxy)
                proxy_scheme = pp.scheme.lower()
                proxy_host = pp.hostname
                proxy_port = pp.port or (443 if proxy_scheme == "https" else 8080)
            except ValueError as exc:
                raise OSError(f"Invalid proxy URL '{proxy}': {exc}") from exc
            if proxy_scheme in ("http", "https") and proxy_host:
                sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
                try:
                    target_host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
                    connect_req = (
                        f"CONNECT {target_host}:{port} HTTP/1.1\r\n"
                        f"Host: {target_host}:{port}\r\n\r\n"
                    ).encode("ascii")
                    sock.sendall(connect_req)
                    buf = b""
                    while b"\r\n\r\n" not in buf and len(buf) < 8192:
                        chunk = sock.recv(1024)
                        if not chunk:
                            break
                        buf += chunk
                    status_line = buf.split(b"\r\n", 1)[0]
                    if b" 200 " not in status_line and not status_line.endswith(b" 200"):
                        raise OSError(f"Proxy CONNECT failed: {status_line.decode('ascii', errors='replace')}")
                    return sock
                except Exception:
                    sock.close()
                    raise
        return socket.create_connection((hostname, port), timeout=timeout)

    @staticmethod
    def _decode_der_cert(der_cert: Optional[bytes]) -> dict:
        """Best-effort decode of a DER certificate when verification failed."""
        if not der_cert:
            return {}
        decode_fn = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
        if not callable(decode_fn):
            return {}
        tf_path = ""
        try:
            pem = ssl.DER_cert_to_PEM_cert(der_cert)
            with tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem") as tf:
                tf.write(pem)
                tf_path = tf.name
            return decode_fn(tf_path) or {}
        except Exception:
            return {}
        finally:
            if tf_path:
                try:
                    os.unlink(tf_path)
                except OSError:
                    pass

    def _probe_legacy_protocols(
        self, hostname: str, port: int, timeout: float, primary_version: Optional[str],
    ) -> None:
        """Probe whether the server still accepts deprecated TLSv1.0 / TLSv1.1."""
        probes = []
        if hasattr(ssl, "TLSVersion"):
            if hasattr(ssl.TLSVersion, "TLSv1"):
                probes.append((
                    ssl.TLSVersion.TLSv1,
                    "TLSv1.0",
                    Severity.HIGH,
                    "Weak TLS version: TLSv1.0",
                    "Server supports TLSv1.0, which has known vulnerabilities (BEAST, POODLE).",
                    "Disable TLS 1.0 and 1.1. Configure server to use TLS 1.2+ only.",
                    "Attacker performs protocol downgrade attack using tools like tlsattacker. TLSv1.0 is vulnerable to BEAST (CBC cipher attacks) and POODLE (padding oracle).",
                    "~30 minutes for BEAST, ~15 minutes for POODLE",
                ))
            if hasattr(ssl.TLSVersion, "TLSv1_1"):
                probes.append((
                    ssl.TLSVersion.TLSv1_1,
                    "TLSv1.1",
                    Severity.MEDIUM,
                    "Deprecated TLS version: TLSv1.1",
                    "Server supports TLS 1.1, which is deprecated by all major browsers since 2020.",
                    "Disable TLS 1.1. Use TLS 1.2 or 1.3 only.",
                    "Server allows downgrade to deprecated TLS 1.1 cipher suites.",
                    "N/A currently",
                ))

        pv = primary_version or ""
        probe_timeout = min(timeout, 5.0)
        for proto_enum, label, sev, title, desc, rem, exploit, tte in probes:
            if label in pv:
                continue
            try:
                pctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                pctx.check_hostname = False
                pctx.verify_mode = ssl.CERT_NONE
                try:
                    pctx.set_ciphers("ALL:@SECLEVEL=0")
                except ssl.SSLError:
                    pass
                pctx.minimum_version = proto_enum
                pctx.maximum_version = proto_enum
                with self._open_connection(hostname, port, probe_timeout) as psock:
                    with pctx.wrap_socket(psock, server_hostname=hostname) as pssock:
                        neg = pssock.version() or label
                        self._add_finding(Finding(
                            severity=sev,
                            category="tls",
                            title=title,
                            description=desc,
                            evidence=f"Legacy protocol accepted: {neg}",
                            url=self._settings.url,
                            remediation=rem,
                            metadata={
                                "exploit": exploit,
                                "impact": "Session cookie decryption or weakened transport security",
                                "cwe": "CWE-326", "owasp": "A02:2021 Cryptographic Failures",
                                "time_to_exploit": tte,
                            },
                        ))
            except (ssl.SSLError, ValueError, OSError, socket.timeout):
                pass

    def _check_certificate(self, hostname: str, port: int) -> None:
        timeout_val = self._get_timeout()
        target_url = self._settings.url
        cert: dict = {}
        cipher = None
        version: Optional[str] = None
        der_cert: Optional[bytes] = None

        try:
            # Single verifying handshake first — avoids double handshake on valid certs
            ctx_verified = ssl.create_default_context()
            try:
                with self._open_connection(hostname, port, timeout_val) as sock:
                    with ctx_verified.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert(binary_form=False) or {}
                        cipher = ssock.cipher()
                        version = ssock.version()
                        der_cert = ssock.getpeercert(binary_form=True)
            except ssl.SSLCertVerificationError as e:
                self._add_finding(Finding(
                    severity=Severity.HIGH,
                    category="tls",
                    title="Certificate verification failed",
                    description=str(e),
                    evidence=str(e),
                    url=target_url,
                    remediation="Fix the certificate issue: obtain a valid certificate from a trusted CA.",
                    metadata={
                        "exploit": "Invalid certificates trigger browser warnings. Users who click 'proceed anyway' are vulnerable to MITM attacks. Automated tools and APIs that skip verification are directly exploitable.",
                        "impact": "Man-in-the-middle attacks — attacker intercepts and modifies all HTTPS traffic",
                        "cwe": "CWE-295", "owasp": "A02:2021 Cryptographic Failures",
                        "time_to_exploit": "~5 minutes with MITM proxy",
                    },
                ))
                # Fallback unverified handshake only when verification failed
                ctx_unverified = ssl.create_default_context()
                ctx_unverified.check_hostname = False
                ctx_unverified.verify_mode = ssl.CERT_NONE
                with self._open_connection(hostname, port, timeout_val) as sock2:
                    with ctx_unverified.wrap_socket(sock2, server_hostname=hostname) as ssock2:
                        cipher = ssock2.cipher()
                        version = ssock2.version()
                        der_cert = ssock2.getpeercert(binary_form=True)
                cert = self._decode_der_cert(der_cert)

            # TLS version
            if version:
                if "TLSv1.0" in version or "SSLv" in version:
                    self._add_finding(Finding(
                        severity=Severity.HIGH,
                        category="tls",
                        title=f"Weak TLS version: {version}",
                        description=f"Server uses {version}, which has known vulnerabilities (BEAST, POODLE).",
                        evidence=f"Negotiated: {version}",
                        url=target_url,
                        remediation="Disable TLS 1.0 and 1.1. Configure server to use TLS 1.2+ only.",
                        metadata={
                            "exploit": f"Attacker performs protocol downgrade attack using tools like tlsattacker. {version} is vulnerable to BEAST (CBC cipher attacks) and POODLE (padding oracle). Attacker on the network can decrypt session cookies byte-by-byte.",
                            "impact": "Session cookie decryption — account hijacking via network attack",
                            "cwe": "CWE-326", "owasp": "A02:2021 Cryptographic Failures",
                            "time_to_exploit": "~30 minutes for BEAST, ~15 minutes for POODLE",
                        },
                    ))
                elif "TLSv1.1" in version:
                    self._add_finding(Finding(
                        severity=Severity.MEDIUM,
                        category="tls",
                        title=f"Deprecated TLS version: {version}",
                        description="TLS 1.1 is deprecated by all major browsers since 2020.",
                        evidence=f"Negotiated: {version}",
                        url=target_url,
                        remediation="Disable TLS 1.1. Use TLS 1.2 or 1.3 only.",
                        metadata={
                            "exploit": "While no practical attacks exist for TLS 1.1 specifically, it uses older cipher suites and is rejected by modern browsers, breaking compatibility.",
                            "impact": "Reduced security posture, potential for future vulnerabilities",
                            "cwe": "CWE-326", "owasp": "A02:2021 Cryptographic Failures",
                            "time_to_exploit": "N/A currently",
                        },
                    ))
                else:
                    self._add_finding(Finding(
                        severity=Severity.INFO,
                        category="tls",
                        title=f"TLS version: {version}",
                        description=f"Server negotiated {version}.",
                        evidence=f"Version: {version}",
                        url=target_url,
                        metadata={"cwe": "", "owasp": ""},
                    ))

            # Deep certificate analysis over the already-negotiated cert
            # (provided-data lane; no additional probing). Expiry kinds are
            # excluded because the checks below already report them.
            if der_cert:
                try:
                    from ..crypto_tls import analyze_certificate_chain
                    for finding in analyze_certificate_chain(
                            [der_cert], hostname=hostname,
                            exclude_kinds={"cert-expired", "cert-expiring-soon",
                                           "chain-incomplete"}):
                        finding.url = target_url
                        self._add_finding(finding)
                except Exception as exc:  # never break the scan on analysis
                    self._log(f"Deep certificate analysis skipped: {exc}")

            # Probe whether legacy TLSv1.0/1.1 protocols are also enabled
            self._probe_legacy_protocols(hostname, port, timeout_val, version)

            # Cipher suite
            if cipher:
                cipher_name, proto, bits = cipher
                if bits and bits < 128:
                    self._add_finding(Finding(
                        severity=Severity.HIGH,
                        category="tls",
                        title=f"Weak cipher: {cipher_name} ({bits}-bit)",
                        description=f"Cipher {cipher_name} uses only {bits}-bit encryption.",
                        evidence=f"Cipher: {cipher_name}, Protocol: {proto}, Bits: {bits}",
                        url=target_url,
                        remediation="Disable weak ciphers. Use AES-256-GCM or ChaCha20-Poly1305.",
                        metadata={
                            "exploit": f"A {bits}-bit cipher can be brute-forced with moderate computing resources. Attacker captures encrypted traffic and decrypts offline.",
                            "impact": "Traffic decryption — all HTTPS data exposed",
                            "cwe": "CWE-326", "owasp": "A02:2021 Cryptographic Failures",
                            "time_to_exploit": "Hours to days depending on cipher strength",
                        },
                    ))
                if "RC4" in cipher_name or "DES" in cipher_name or "NULL" in cipher_name:
                    self._add_finding(Finding(
                        severity=Severity.HIGH,
                        category="tls",
                        title=f"Insecure cipher: {cipher_name}",
                        description=f"Cipher {cipher_name} is known to be broken.",
                        evidence=f"Cipher: {cipher_name}",
                        url=target_url,
                        remediation=f"Disable {cipher_name}. Use modern AEAD ciphers.",
                        metadata={
                            "exploit": f"{cipher_name} has known cryptographic weaknesses. Attacker can decrypt traffic using known attacks specific to this cipher.",
                            "impact": "Traffic decryption",
                            "cwe": "CWE-327", "owasp": "A02:2021 Cryptographic Failures",
                            "time_to_exploit": "~1 hour",
                        },
                    ))

            # Certificate details
            if cert:
                # Expiry
                not_after = cert.get("notAfter", "")
                if not_after:
                    try:
                        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        now = datetime.now(timezone.utc)
                        days_left = (expiry - now).days
                        if days_left < 0:
                            self._add_finding(Finding(
                                severity=Severity.CRITICAL,
                                category="tls",
                                title="Certificate EXPIRED",
                                description=f"Certificate expired {abs(days_left)} days ago on {not_after}.",
                                evidence=f"Expired: {not_after}",
                                url=target_url,
                                remediation="Renew the certificate immediately. Use Let's Encrypt with auto-renewal.",
                                metadata={
                                    "exploit": "Expired certificates cause browser warnings. Users who proceed are vulnerable to MITM. Automated systems may fail or skip verification.",
                                    "impact": "MITM attacks, browser warnings reducing user trust, broken API integrations",
                                    "cwe": "CWE-298", "owasp": "A02:2021 Cryptographic Failures",
                                    "time_to_exploit": "~5 minutes for MITM",
                                },
                            ))
                        elif days_left < 30:
                            self._add_finding(Finding(
                                severity=Severity.MEDIUM,
                                category="tls",
                                title=f"Certificate expires in {days_left} days",
                                description=f"Certificate expires on {not_after}. Renew soon to avoid outages.",
                                evidence=f"Expires: {not_after} ({days_left} days)",
                                url=target_url,
                                remediation="Renew the certificate. Set up auto-renewal with certbot or your CA.",
                                metadata={
                                    "exploit": "No direct exploit, but expiry causes service disruption and may force emergency changes that introduce vulnerabilities.",
                                    "impact": "Service disruption, potential security bypass during emergency renewal",
                                    "cwe": "CWE-298", "owasp": "A02:2021 Cryptographic Failures",
                                    "time_to_exploit": "N/A",
                                },
                            ))

                    except (ValueError, TypeError):
                        pass

                # Subject / SAN
                subject = dict(x[0] for x in cert.get("subject", ()) if x)
                cn = subject.get("commonName", "")
                if cn:
                    self._add_finding(Finding(
                        severity=Severity.INFO,
                        category="tls",
                        title=f"Certificate CN: {cn}",
                        description=f"Certificate issued to {cn}",
                        evidence=f"CN={cn}, Issuer: {dict(x[0] for x in cert.get('issuer', ()) if x).get('organizationName', 'Unknown')}",
                        url=target_url,
                        metadata={"cwe": "", "owasp": ""},
                    ))

        except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError) as e:
            self._log(f"Could not connect to {hostname}:{port} — {e}")
        except Exception as e:
            self._log(f"TLS scan error: {e}")

    def _check_mixed_content(self) -> None:
        """Check for HTTP resources loaded on HTTPS pages."""
        if not (self._settings.url or "").lower().startswith("https://"):
            return

        all_files = self._get_downloaded_files()
        html_files = []
        for f in all_files:
            lower = f.local_path.lower()
            ct = (getattr(f, "content_type", "") or "").lower()
            if (
                lower.endswith((".html", ".htm", ".php", ".asp", ".aspx", ".jsp"))
                or "text/html" in ct
            ):
                html_files.append(f)

        # Focus on active subresources (<script/img/iframe src>, <link href>, <form action>)
        re_http = re.compile(
            r"""(?:(?:src|action)\s*=\s*['"]http://[^'"]+['"]|<link\b[^>]*?\bhref\s*=\s*['"]http://[^'"]+['"])""",
            re.IGNORECASE,
        )

        for f in html_files:
            if not os.path.isfile(f.local_path):
                continue
            try:
                seen_in_file = set()
                with open(f.local_path, "r", encoding="utf-8", errors="ignore") as fh:
                    for ln, line in enumerate(fh, 1):
                        for m in re_http.finditer(line):
                            ev = m.group(0)[:150]
                            key = (ln, ev)
                            if key in seen_in_file:
                                continue
                            seen_in_file.add(key)
                            self._add_finding(Finding(
                                severity=Severity.MEDIUM,
                                category="tls",
                                title="Mixed content: HTTP resource on HTTPS page",
                                description="HTTPS page loads an active resource or submits forms over unencrypted HTTP.",
                                evidence=ev,
                                file_path=f.local_path,
                                line_number=ln,
                                url=f.url or self._settings.url,
                                remediation="Change all resource URLs to HTTPS or use protocol-relative URLs (//).",
                                metadata={
                                    "exploit": "Attacker on the network intercepts the HTTP resource and replaces it with malicious content (JS injection, image replacement, CSS keylogger). The HTTPS page becomes compromised through the insecure resource.",
                                    "impact": "Content injection via network MITM — can escalate to full XSS on the HTTPS page",
                                    "cwe": "CWE-311", "owasp": "A02:2021 Cryptographic Failures",
                                    "time_to_exploit": "~5 minutes with MITM proxy",
                                },
                            ))
            except (OSError, IOError):
                pass
