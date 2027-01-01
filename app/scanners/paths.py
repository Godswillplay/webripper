"""
Exposed file and path prober for WebRipper Recon.

Probes for sensitive files, directories, and misconfigurations using
a curated wordlist + optional SecLists integration.
"""

from __future__ import annotations

import asyncio
import difflib
import os
import re
import time
from typing import Callable, Coroutine, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import aiohttp

from ..localhost_resolver import lab_connector
from ..ledger import aiohttp_trace_configs

from .base import BaseScanner, read_body_capped
from .endpoints import infer_params_for_path, parse_endpoint_response
from ..models import Finding, ScanResult, Severity
from ..wordlists.paths import load_wordlist


# ---------------------------------------------------------------------------
# Severity mapping for discovered paths
# ---------------------------------------------------------------------------

_CRITICAL_PATHS = {
    ".git/head", ".git/config", ".git/index", ".svn/entries", ".svn/wc.db",
    ".hg/dirstate", ".bzr/readme",
    ".env", ".env.local", ".env.production", ".env.development", ".env.staging",
    ".env.backup", ".env.bak", ".env.old",
    ".aws/credentials", "wp-config.php", "database.yml",
    "credentials.json", "id_rsa", "id_rsa.pub",
    "backup.zip", "backup.tar.gz", "backup.sql", "backup.sql.gz",
    "db.sql", "dump.sql", "database.sql", "site.zip",
    "www.zip", "html.zip", "public.zip",
}

_HIGH_PATHS = {
    "phpinfo.php", "info.php", "test.php",
    "wp-config.php.bak", "wp-config.php.old",
    ".aws/config", "application.yml", "application.properties",
    "settings.py", "config.php", "config.js",
    "error.log", "access.log", "debug.log", "app.log",
    "actuator/env", "actuator/configprops",
    "admin", "admin/", "administrator", "administrator/",
    "wp-admin/", "wp-login.php", "phpmyadmin/", "phpmyadmin",
    "adminer.php", "console",
    "_debug", "_debugbar", "debug/vars",
    "server-status", "server-info",
    "wp-content/debug.log",
    ".htpasswd", ".ssh/authorized_keys",
}

_MEDIUM_PATHS = {
    "swagger", "swagger/", "swagger-ui.html", "swagger-ui/",
    "swagger.json", "swagger.yaml", "api-docs", "api-docs/",
    "openapi.json", "openapi.yaml",
    "graphql", "graphql/playground", "graphiql",
    "package.json", "package-lock.json", "composer.json", "composer.lock",
    "requirements.txt", "gemfile", "gemfile.lock",
    "config.json", "config.yml", "config.yaml",
    "docker-compose.yml", "docker-compose.yaml", "dockerfile",
    "main.tf", "terraform.tfstate", ".terraform/terraform.tfstate",
    ".well-known/csaf/provider-metadata.json",
    "wp-json/wp/v2/users",
    "elmah.axd", "trace.axd",
    "web.config", "appsettings.json",
    ".htaccess", ".npmrc", ".babelrc", ".eslintrc",
    "webpack.config.js", "tsconfig.json", "gruntfile.js", "gulpfile.js",
}

_LOW_PATHS = {
    "robots.txt", "sitemap.xml", "sitemap_index.xml",
    ".well-known/security.txt", "security.txt", "humans.txt",
    "manifest.json", "manifest.webmanifest", "browserconfig.xml",
    "favicon.ico", "crossdomain.xml", "clientaccesspolicy.xml",
    "readme.html", "license.txt", "changelog.txt",
    "xmlrpc.php",
}

# Descriptions for path categories
_PATH_DESCRIPTIONS: Dict[str, str] = {
    ".git": "Git repository data — may expose full source code history",
    ".svn": "SVN repository data — may expose source code",
    ".hg": "Mercurial repository data — may expose source code",
    ".env": "Environment file — often contains database credentials, API keys, and secrets",
    "backup": "Backup file — may contain database dumps or full site archives",
    "dump": "Database dump — may contain all application data",
    "admin": "Admin panel — provides privileged access to application management",
    "phpmyadmin": "phpMyAdmin — database management interface",
    "phpinfo": "PHP info page — reveals server configuration, installed modules, environment variables",
    "debug": "Debug endpoint — may expose internal application state and variables",
    "swagger": "API documentation — reveals all API endpoints and expected parameters",
    "graphql": "GraphQL playground — allows arbitrary query execution",
    "config": "Configuration file — may contain sensitive settings",
    "package.json": "Node.js package manifest — reveals dependencies and versions",
    "composer": "PHP Composer manifest — reveals dependencies and versions",
    "requirements": "Python requirements — reveals dependencies and versions",
    "docker": "Docker configuration — reveals infrastructure setup",
    "wp-": "WordPress file — may reveal version, configuration, or debug information",
    "actuator": "Spring Boot Actuator — exposes application internals",
    ".htpasswd": "Password file — contains hashed credentials",
    "error.log": "Error log — may contain stack traces with sensitive information",
    "id_rsa": "SSH private key — grants server access",
    "robots.txt": "Robots file — may reveal hidden paths",
    "sitemap": "Sitemap — lists all public pages",
}


# ---------------------------------------------------------------------------
# Exploit intelligence mapping for discovered paths
# ---------------------------------------------------------------------------

def _get_exploit_intel(path: str, severity: Severity) -> Dict:
    """Return exploit intelligence metadata for a discovered path."""
    clean = path.lstrip("/").lower()

    # --- CRITICAL: Version control ---
    if any(p in clean for p in (".git/", ".git\\" , ".svn", ".hg", ".bzr")):
        return {
            "exploit": (
                f"Download the file directly: curl TARGET/{path.lstrip('/')}. "
                "Use git-dumper / svn-extractor to reconstruct the full repository. "
                "Contains: source code, commit history, configs, credentials, deployment secrets."
            ),
            "impact": "Full source code exposure, credential theft, intellectual property leak",
            "cwe": "CWE-538",
            "owasp": "A05:2021",
            "time_to_exploit": "< 5 minutes",
        }

    # --- CRITICAL: Environment files ---
    if ".env" in clean:
        return {
            "exploit": (
                f"curl TARGET/{path.lstrip('/')} to download the environment file. "
                "Parse for DB_PASSWORD, API_KEY, SECRET_KEY, AWS credentials. "
                "Use extracted secrets to access databases, third-party APIs, or cloud infrastructure."
            ),
            "impact": "Full credential exposure — database, API keys, cloud secrets",
            "cwe": "CWE-538",
            "owasp": "A05:2021",
            "time_to_exploit": "< 2 minutes",
        }

    # --- CRITICAL: SSH keys ---
    if "id_rsa" in clean:
        return {
            "exploit": (
                f"curl TARGET/{path.lstrip('/')} to download the SSH private key. "
                "Use: ssh -i id_rsa user@TARGET to gain direct server shell access. "
                "No password required if key is not passphrase-protected."
            ),
            "impact": "Direct SSH server access, full system compromise",
            "cwe": "CWE-538",
            "owasp": "A05:2021",
            "time_to_exploit": "< 2 minutes",
        }

    # --- CRITICAL: Credentials file ---
    if "credentials" in clean:
        return {
            "exploit": (
                f"curl TARGET/{path.lstrip('/')} to download credentials JSON/file. "
                "Contains API tokens, OAuth secrets, service account keys. "
                "Use extracted credentials to authenticate as the application."
            ),
            "impact": "Full credential exposure, lateral movement to cloud services",
            "cwe": "CWE-538",
            "owasp": "A05:2021",
            "time_to_exploit": "< 2 minutes",
        }

    # --- CRITICAL: Backup / database dumps ---
    if any(p in clean for p in ("backup", "dump", ".sql", "site.zip", "db.")):
        return {
            "exploit": (
                f"curl -O TARGET/{path.lstrip('/')} to download the backup/dump file. "
                "Extract for database tables, user records with password hashes, "
                "application secrets, and full site source code."
            ),
            "impact": "Complete data breach — user data, credentials, business data",
            "cwe": "CWE-538",
            "owasp": "A05:2021",
            "time_to_exploit": "< 5 minutes",
        }

    # --- HIGH: phpinfo / debug pages ---
    if any(p in clean for p in ("phpinfo", "info.php", "test.php", "debug", "_debugbar")):
        return {
            "exploit": (
                f"Access TARGET/{path.lstrip('/')} directly in a browser. "
                "phpinfo: reveals full server config, document root, loaded PHP extensions, "
                "environment variables (may include secrets). Debug endpoints expose "
                "internal application state, SQL queries, and stack traces."
            ),
            "impact": "Server configuration disclosure, potential secret leakage via environment variables",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "< 2 minutes",
        }

    # --- HIGH: Admin panels ---
    if any(p in clean for p in ("admin", "wp-admin", "wp-login", "phpmyadmin", "adminer", "console")):
        return {
            "exploit": (
                f"Navigate to TARGET/{path.lstrip('/')} in a browser. "
                "Try default credentials (admin/admin, admin/password, root/root). "
                "Brute-force with Hydra or Burp Intruder. phpMyAdmin/Adminer: "
                "once authenticated, execute arbitrary SQL to dump or modify data."
            ),
            "impact": "Administrative access, full application/database control",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "5 – 30 minutes",
        }

    # --- HIGH: Log files ---
    if ".log" in clean or "access.log" in clean or "error.log" in clean:
        return {
            "exploit": (
                f"curl TARGET/{path.lstrip('/')} to download log files. "
                "Logs contain: client IPs, authenticated usernames, SQL queries, "
                "stack traces with file paths, and sometimes session tokens or passwords "
                "logged by mistake."
            ),
            "impact": "Information disclosure — IPs, usernames, internal paths, potential credentials",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "< 5 minutes",
        }

    # --- HIGH: .htpasswd / authorized_keys ---
    if ".htpasswd" in clean or "authorized_keys" in clean:
        return {
            "exploit": (
                f"curl TARGET/{path.lstrip('/')} to download the file. "
                ".htpasswd: crack hashes with John the Ripper or hashcat. "
                "authorized_keys: map trusted SSH public keys to identify trusted users/machines."
            ),
            "impact": "Credential theft, authentication bypass",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "5 – 15 minutes",
        }

    # --- HIGH: Spring Actuator ---
    if "actuator" in clean:
        return {
            "exploit": (
                f"Access TARGET/{path.lstrip('/')} in a browser. "
                "actuator/env: dumps all environment variables including secrets. "
                "actuator/configprops: reveals full application configuration. "
                "actuator/heapdump: download JVM heap for credential extraction."
            ),
            "impact": "Full application configuration and secret exposure",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "< 5 minutes",
        }

    # --- HIGH: server-status / server-info ---
    if "server-status" in clean or "server-info" in clean:
        return {
            "exploit": (
                f"Access TARGET/{path.lstrip('/')} in a browser. "
                "Reveals active connections, client IPs, requested URLs, "
                "virtual hosts, and server version information."
            ),
            "impact": "Internal server state exposure, user IP disclosure",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "< 2 minutes",
        }

    # --- MEDIUM: API documentation ---
    if any(p in clean for p in ("swagger", "api-docs", "openapi", "graphql", "graphiql")):
        return {
            "exploit": (
                f"Access TARGET/{path.lstrip('/')} to explore the full API surface. "
                "Swagger/OpenAPI: reveals every endpoint, parameter, and expected schema. "
                "GraphQL: use introspection query to map all types, mutations, and queries. "
                "Enables crafting targeted attacks against undocumented internal endpoints."
            ),
            "impact": "Full API surface enumeration, attack surface mapping",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "5 – 15 minutes",
        }

    # --- MEDIUM: Dependency manifests ---
    if any(p in clean for p in ("package.json", "package-lock", "composer.json", "composer.lock",
                                 "requirements.txt", "gemfile")):
        return {
            "exploit": (
                f"curl TARGET/{path.lstrip('/')} to download the dependency manifest. "
                "Parse for exact library versions, then cross-reference with CVE databases "
                "(Snyk, NVD) to find known vulnerabilities in pinned dependencies."
            ),
            "impact": "Dependency version disclosure, targeted CVE exploitation",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "10 – 30 minutes",
        }

    # --- MEDIUM: Config / infrastructure files ---
    if any(p in clean for p in ("config.", "docker-compose", "dockerfile", "web.config",
                                 "appsettings", ".htaccess", ".npmrc", ".babelrc",
                                 ".eslintrc", "webpack.config", "tsconfig", "gruntfile",
                                 "gulpfile")):
        return {
            "exploit": (
                f"curl TARGET/{path.lstrip('/')} to download the configuration file. "
                "May reveal internal architecture, database connection strings, API endpoints, "
                "build settings, and version info useful for further targeted attacks."
            ),
            "impact": "Internal architecture disclosure, potential credential exposure",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "5 – 15 minutes",
        }

    # --- MEDIUM: WordPress user enumeration ---
    if "wp-json/wp/v2/users" in clean:
        return {
            "exploit": (
                "Access TARGET/wp-json/wp/v2/users to enumerate all WordPress usernames. "
                "Use the revealed usernames for targeted brute-force against wp-login.php."
            ),
            "impact": "User enumeration, brute-force attack enablement",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "5 – 15 minutes",
        }

    # --- MEDIUM: ASP.NET diagnostics ---
    if "elmah.axd" in clean or "trace.axd" in clean:
        return {
            "exploit": (
                f"Access TARGET/{path.lstrip('/')} in a browser. "
                "ELMAH: reveals all unhandled exceptions with full stack traces, "
                "request details, and server variables. Trace.axd: shows detailed "
                "request tracing with session data."
            ),
            "impact": "Exception details, stack traces, internal path disclosure",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "< 5 minutes",
        }

    # --- LOW: robots.txt / sitemap ---
    if "robots.txt" in clean or "sitemap" in clean:
        return {
            "exploit": (
                f"curl TARGET/{path.lstrip('/')} to read the file. "
                "robots.txt Disallow entries often reveal hidden admin panels, staging "
                "environments, and internal paths the site owner wants hidden from crawlers. "
                "Sitemaps list all public pages for comprehensive mapping."
            ),
            "impact": "Hidden path disclosure, site structure mapping",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "< 2 minutes",
        }

    # --- LOW: xmlrpc.php ---
    if "xmlrpc.php" in clean:
        return {
            "exploit": (
                "Send a POST to TARGET/xmlrpc.php with system.listMethods to enumerate "
                "available methods. Use wp.getUsersBlogs for credential brute-forcing "
                "(bypasses login rate limits). Can also be abused for DDoS amplification "
                "via pingback.ping."
            ),
            "impact": "Brute-force amplification, DDoS vector",
            "cwe": "CWE-288",
            "owasp": "A05:2021",
            "time_to_exploit": "5 – 15 minutes",
        }

    # --- LOW/INFO: Standard files ---
    if any(p in clean for p in ("security.txt", "humans.txt", "manifest.json",
                                 "manifest.webmanifest", "browserconfig",
                                 "crossdomain", "clientaccesspolicy",
                                 "favicon", "readme", "license", "changelog")):
        return {
            "exploit": (
                f"Standard file present at TARGET/{path.lstrip('/')}. "
                "May reveal application version, contact information, internal team names, "
                "or allowed cross-domain policies that could be leveraged for further recon."
            ),
            "impact": "Minor information disclosure",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "< 2 minutes",
        }

    # --- Fallback based on severity ---
    if severity == Severity.CRITICAL:
        return {
            "exploit": f"Download TARGET/{path.lstrip('/')} directly. Analyze contents for secrets, credentials, and source code.",
            "impact": "Potential full source code or credential exposure",
            "cwe": "CWE-538",
            "owasp": "A05:2021",
            "time_to_exploit": "< 5 minutes",
        }
    if severity == Severity.HIGH:
        return {
            "exploit": f"Access TARGET/{path.lstrip('/')} in browser. Analyze for configuration details, admin functionality, or debug data.",
            "impact": "Server configuration disclosure, potential admin access",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "5 – 15 minutes",
        }
    if severity == Severity.MEDIUM:
        return {
            "exploit": f"Access TARGET/{path.lstrip('/')}. File may reveal internal architecture, API endpoints, version info useful for further attacks.",
            "impact": "Information disclosure",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "time_to_exploit": "10 – 30 minutes",
        }
    return {
        "exploit": f"Standard file present at TARGET/{path.lstrip('/')}. May reveal version or configuration details.",
        "impact": "Minor information disclosure",
        "cwe": "CWE-200",
        "owasp": "A05:2021",
        "time_to_exploit": "< 2 minutes",
    }


def _get_severity(path: str) -> Severity:
    """Determine severity for a discovered path."""
    clean = path.lstrip("/").lower()
    if clean in _CRITICAL_PATHS:
        return Severity.CRITICAL
    if clean in _HIGH_PATHS:
        return Severity.HIGH
    if clean in _MEDIUM_PATHS:
        return Severity.MEDIUM
    if clean in _LOW_PATHS:
        return Severity.LOW
    # Fallback heuristics
    if any(p in clean for p in (".env", ".git/", "backup", "dump.sql", "id_rsa", ".aws/credentials", "wp-config", "database.yml")):
        return Severity.CRITICAL
    if any(p in clean for p in ("admin", "debug", "phpinfo", ".log", ".bak", "application.yml", "application.properties", "settings.py", ".aws/config")):
        return Severity.HIGH
    if clean in ("metrics", "actuator/prometheus", "prometheus") or \
            clean.endswith("/metrics"):
        return Severity.MEDIUM
    if any(p in clean for p in ("swagger", "api-docs", "config.", "package.json")):
        return Severity.MEDIUM
    return Severity.LOW


def _get_description(path: str) -> str:
    """Get a description for the discovered path."""
    clean = path.lstrip("/").lower()
    for prefix, desc in _PATH_DESCRIPTIONS.items():
        if prefix in clean:
            return desc
    return "Sensitive file or directory found accessible on the web server"


def _get_remediation(path: str) -> str:
    """Get remediation advice for the discovered path."""
    clean = path.lstrip("/").lower()
    if ".git/" in clean or clean.endswith("/.git") or clean == ".git":
        return "Remove the .git directory from the web root or block access via server configuration."
    if ".env" in clean:
        return "Move environment files outside the web root. Block access via server configuration."
    if "backup" in clean or "dump" in clean or ".sql" in clean:
        return "Remove backup files from the web server. Store backups in a secure, non-web-accessible location."
    if "admin" in clean or "phpmyadmin" in clean:
        return "Restrict admin panel access by IP, add authentication, or move to a non-standard path."
    if "swagger" in clean or "api-docs" in clean or "graphql" in clean:
        return "Disable API documentation in production or restrict access with authentication."
    if "phpinfo" in clean or "debug" in clean:
        return "Remove debug/info pages from production. They expose sensitive server configuration."
    if ".log" in clean:
        return "Block access to log files via server configuration. Move logs outside the web root."
    return "Block access to this file via web server configuration or remove it from the web root."


# ---------------------------------------------------------------------------
# Directory listing (autoindex) detection
# ---------------------------------------------------------------------------

_RE_DIR_LISTING_HEADING = re.compile(
    r"<(?:title|h[12])[^>]*>\s*(?:Index of|Directory listing for)\s+/[^<]*</(?:title|h[12])>",
    re.IGNORECASE,
)
_RE_PARENT_DIR_LINK = re.compile(
    r"<a\s+[^>]*href\s*=\s*[\"'][^\"']*[\"'][^>]*>\s*(?:\[To\s+)?Parent Directory\]?\s*</a>",
    re.IGNORECASE,
)
_RE_INDEX_OF_PLAIN = re.compile(
    r"\bIndex of\s+/[^\r\n<\"']{0,200}",
    re.IGNORECASE,
)
# express serve-index (and similar) listing format
_RE_SERVE_INDEX = re.compile(
    r"<title>\s*listing directory\s+/[^<]*</title>|"
    r"<h1>\s*listing directory\s+/[^<]*</h1>",
    re.IGNORECASE,
)
_RE_PARENT_DIR_PLAIN = re.compile(
    r"(?:\bParent Directory\b|href\s*=\s*[\"']\.\./?[\"']|\bLast modified\b)",
    re.IGNORECASE,
)


def _extract_proof_snippet(text: str, match: re.Match, max_len: int = 240) -> str:
    """Extract a compact single-line proof snippet starting near a regex match."""
    start = max(0, match.start() - 20)
    end = min(len(text), start + max_len)
    snippet = re.sub(r"\s+", " ", text[start:end]).strip()
    if len(snippet) > max_len:
        snippet = snippet[:max_len].rstrip()
    return snippet


def detect_directory_listing(body: bytes | str) -> Optional[str]:
    """Detect web server directory listing / autoindex signatures in a response body.

    Returns a compact proof snippet string when detected, or None otherwise.
    """
    if not body:
        return None
    if isinstance(body, bytes):
        text = body[:32768].decode("utf-8", errors="ignore")
    else:
        text = body[:32768]

    stripped = text.lstrip()
    if not stripped or stripped.startswith(("{", "[")):
        return None

    m = _RE_DIR_LISTING_HEADING.search(text)
    if m:
        return _extract_proof_snippet(text, m)

    m = _RE_SERVE_INDEX.search(text)
    if m:
        return _extract_proof_snippet(text, m)

    m = _RE_PARENT_DIR_LINK.search(text)
    if m:
        return _extract_proof_snippet(text, m)

    idx_match = _RE_INDEX_OF_PLAIN.search(text)
    if idx_match and _RE_PARENT_DIR_PLAIN.search(text):
        return _extract_proof_snippet(text, idx_match)

    return None


def _normalize_soft404_text(body: bytes, probe_token: str = "") -> str:
    """Normalize an HTML response body for soft-404 / SPA catch-all comparison.

    Strips dynamic request IDs/timestamps and any echoed probe path token so
    SPA catch-alls that interpolate the requested path still match baseline.
    """
    text = body[:8192].decode("utf-8", errors="ignore").lower()
    if probe_token:
        clean_tok = probe_token.strip("/").lower()
        if clean_tok:
            text = text.replace(clean_tok, "<path>")
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _is_soft_404_body(
    body: bytes,
    body_hash: str,
    is_html_body: bool,
    ref_status: int,
    ref_hash: str,
    ref_length: int,
    ref_is_html: bool,
    ref_text: str,
    probe_token: str,
    valid_non_html_resp: bool,
    distinct_dir: bool,
) -> bool:
    """Return True if a 200 OK response matches a soft-404 or SPA catch-all baseline."""
    if ref_status != 200:
        return False
    if body_hash and ref_hash and body_hash == ref_hash:
        return True
    body_len = len(body)
    if ref_length > 0 and abs(body_len - ref_length) < ref_length * 0.05:
        if not ((ref_is_html and valid_non_html_resp) or distinct_dir):
            return True
    if is_html_body and ref_is_html and ref_text and not distinct_dir:
        probe_text = _normalize_soft404_text(body, probe_token)
        if probe_text == ref_text:
            return True
        if difflib.SequenceMatcher(None, ref_text[:4096], probe_text[:4096]).ratio() >= 0.90:
            return True
    return False


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class PathScanner(BaseScanner):
    """Probes for exposed sensitive files, directories, and misconfigurations."""

    @property
    def name(self) -> str:
        return "paths"

    @property
    def description(self) -> str:
        return "Probes for exposed sensitive files, directories, and misconfigurations"

    def _effective_delay(self) -> float:
        """Return configured delay or rate_limit_delay in seconds."""
        raw_delay = getattr(self._settings, "delay", 0.0)
        if not raw_delay:
            raw_delay = getattr(self._settings, "rate_limit_delay", 0.0)
        try:
            delay = float(raw_delay or 0.0)
        except (TypeError, ValueError):
            return 0.0
        return delay if delay > 0 else 0.0

    def _is_url_in_scope(self, url: str) -> bool:
        """Respect same_origin_only / include_external / multi_targets scope guards."""
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return False
        if getattr(self._settings, "include_external", False):
            return True
        allowed_urls: List[str] = []
        target_url = self._get_target_url()
        if target_url:
            allowed_urls.append(target_url)
        for mt in getattr(self._settings, "multi_targets", []) or []:
            if mt:
                allowed_urls.append(mt)
        if not allowed_urls:
            return True
        same_origin = bool(getattr(self._settings, "same_origin_only", True))
        req_netloc = parsed.netloc.lower()
        req_host = (parsed.hostname or "").lower()
        for base in allowed_urls:
            bp = urlparse(base)
            if not bp.netloc:
                continue
            if same_origin:
                if req_netloc == bp.netloc.lower():
                    from ..scope_path import path_in_scope, scope_prefixes
                    prefixes = scope_prefixes(self._settings)
                    if prefixes:
                        return path_in_scope(parsed.path or "/", prefixes)
                    return True
            else:
                base_host = (bp.hostname or "").lower()
                if base_host and (req_host == base_host or req_host.endswith("." + base_host)):
                    return True
        return False

    def scan(self) -> ScanResult:
        start = time.time()

        custom_wl = getattr(self._settings, "wordlist_path", "")
        if custom_wl and not os.path.isfile(custom_wl):
            self._log(f"WARNING: Custom wordlist not found: {custom_wl} — falling back to default wordlist")

        profile = getattr(self._settings, "profile", "standard")
        wordlist = load_wordlist(custom_wl, profile=profile)
        self._log(f"Loaded {len(wordlist)} paths to probe")

        # Build base URL (strip known web filename leaf like /index.php, keep directory/version subpaths like /app or /v1.0)
        _web_leaf_exts = (
            ".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".jspx",
            ".cgi", ".pl", ".py", ".rb", ".do", ".action", ".cfm",
            ".shtml", ".xhtml", ".xml", ".json", ".txt", ".js",
        )
        parsed = urlparse(self._settings.url)
        raw_path = parsed.path or ""
        if raw_path and not raw_path.endswith("/"):
            last_seg = raw_path.rsplit("/", 1)[-1]
            if last_seg.lower().endswith(_web_leaf_exts):
                raw_path = raw_path.rsplit("/", 1)[0]
        subpath = raw_path.rstrip("/")
        base_url = f"{parsed.scheme}://{parsed.netloc}{subpath}"

        # Run async probing
        found: List[Dict] = []
        if wordlist:
            try:
                found = self._run_coro_sync(self._probe_all(base_url, wordlist))
            except Exception as exc:
                self._log(f"Path probing error: {exc}")
                found = []

        # Also inspect already-downloaded crawled HTML pages for directory listings (zero extra requests)
        seen_dir_urls = {
            (item.get("url") or "").rstrip("/").lower()
            for item in found
            if item.get("directory_listing") and item.get("url")
        }
        html_exts = (".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".shtml", ".xhtml")
        for fr in self._get_downloaded_files():
            fr_url = getattr(fr, "url", "") or ""
            if not fr_url:
                continue
            norm_url = fr_url.rstrip("/").lower()
            if norm_url in seen_dir_urls:
                continue
            fr_ct = (getattr(fr, "content_type", "") or "").lower()
            fr_lp = (getattr(fr, "local_path", "") or "").lower()
            fr_path = urlparse(fr_url).path or "/"
            last_seg = fr_path.rsplit("/", 1)[-1]
            looks_html = (
                "html" in fr_ct
                or fr_lp.endswith(html_exts)
                or fr_path.endswith("/")
                or "." not in last_seg
            )
            if not looks_html:
                continue
            try:
                with open(fr.local_path, "rb") as fh:
                    raw_bytes = fh.read(32768)
            except OSError:
                continue
            dir_snippet = detect_directory_listing(raw_bytes)
            if dir_snippet:
                seen_dir_urls.add(norm_url)
                found.append({
                    "path": fr_path,
                    "url": fr_url,
                    "status": getattr(fr, "status", 0) or 200,
                    "content_type": getattr(fr, "content_type", "") or "text/html",
                    "content_length": getattr(fr, "size", 0) or len(raw_bytes),
                    "verified": True,
                    "directory_listing": True,
                    "proof_snippet": dir_snippet,
                })

        # Create findings
        for item in found:
            status_code = item["status"]
            is_verified = item.get("verified", False)
            is_dir_listing = bool(item.get("directory_listing"))

            if is_dir_listing:
                dir_snippet = item.get("proof_snippet", "")
                ct = item.get("content_type", "text/html") or "text/html"
                cl = item.get("content_length", 0)
                severity = Severity.MEDIUM
                evidence = (
                    f"HTTP {status_code} — {ct} ({cl} bytes) [DIRECTORY LISTING]\n"
                    f"Proof snippet: {dir_snippet}"
                )
                self._add_finding(Finding(
                    severity=severity,
                    category="paths",
                    title=f"Directory Listing Enabled: {item['path']}",
                    description="Directory listing (autoindex) is enabled — exposes directory contents and files",
                    evidence=evidence,
                    url=item["url"],
                    confidence="LIKELY",
                    remediation=(
                        "Disable directory listing (autoindex) in the web server configuration "
                        "(e.g., 'Options -Indexes' in Apache or 'autoindex off;' in Nginx)."
                    ),
                    metadata={
                        "status_code": status_code,
                        "verified": is_verified,
                        "content_type": item.get("content_type", ""),
                        "content_length": cl,
                        "response_url": item.get("response_url", ""),
                        "directory_listing": True,
                        "proof_snippet": dir_snippet,
                        "exploit": (
                            f"Browse or curl TARGET/{item['path'].lstrip('/')} to enumerate all files "
                            "and subdirectories exposed by autoindex. Download backups, configs, "
                            "source archives, or sensitive artifacts listed in the index."
                        ),
                        "impact": "Directory structure and file enumeration leading to sensitive file exposure",
                        "cwe": "CWE-548",
                        "owasp": "A05:2021",
                        "time_to_exploit": "< 2 minutes",
                    },
                ))
                continue

            # Determine severity based on verification
            if status_code == 403:
                # 403 = path probably exists but blocked — downgrade to LOW
                severity = Severity.LOW
                evidence = f"HTTP 403 Forbidden — path exists but access is denied"
            elif status_code in (301, 302, 307, 308):
                # Redirect — only kept if it's meaningful (not to homepage)
                redirect_to = item.get("response_url", "")
                severity = Severity.LOW  # redirects are informational
                evidence = f"HTTP {status_code} → {redirect_to}"
            else:
                # 200 = actually accessible and content-verified
                severity = _get_severity(item["path"])
                ct = item.get("content_type", "unknown")
                cl = item.get("content_length", 0)
                evidence = f"HTTP {status_code} — {ct} ({cl} bytes) [ACCESSIBLE]"

            exploit_intel = _get_exploit_intel(item["path"], severity)
            confidence = "LIKELY" if status_code == 200 else "POSSIBLE"
            path_meta: Dict = {
                "status_code": status_code,
                "verified": is_verified,
                "content_type": item.get("content_type", ""),
                "content_length": item.get("content_length", 0),
                "response_url": item.get("response_url", ""),
                "exploit": exploit_intel["exploit"],
                "impact": exploit_intel["impact"],
                "cwe": exploit_intel["cwe"],
                "owasp": exploit_intel["owasp"],
                "time_to_exploit": exploit_intel["time_to_exploit"],
            }
            for key in ("params", "inferred_params", "param_sources", "forms", "link_params", "json_keys", "allowed_methods"):
                val = item.get(key)
                if val:
                    path_meta[key] = val
            if item.get("allowed_methods"):
                path_meta["method"] = item["allowed_methods"][0]
            self._add_finding(Finding(
                severity=severity,
                category="paths",
                title=item["path"],
                description=_get_description(item["path"]),
                evidence=evidence,
                url=item["url"],
                confidence=confidence,
                remediation=_get_remediation(item["path"]),
                metadata=path_meta,
            ))

        self._log(f"Path scan complete: {len(found)} exposed paths found")
        return self._build_result(
            start,
            paths_probed=len(wordlist),
            paths_found=len(found),
        )

    async def _probe_all(self, base_url: str, wordlist: List[str]) -> List[Dict]:
        """Probe all paths with baseline calibration to eliminate false positives."""
        found: List[Dict] = []
        sem = asyncio.Semaphore(10)
        rate_lock = asyncio.Lock()
        last_req = [0.0]

        async def _pace() -> None:
            delay = self._effective_delay()
            if delay <= 0:
                return
            async with rate_lock:
                loop = asyncio.get_running_loop()
                now = loop.time()
                wait = delay - (now - last_req[0])
                if wait > 0:
                    await asyncio.sleep(wait)
                last_req[0] = loop.time()

        timeout = aiohttp.ClientTimeout(total=self._settings.timeout)
        connector = lab_connector()

        proxy = self._get_proxy()
        headers = self._build_headers()

        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=headers,
            max_line_size=131072,
            max_field_size=131072,
        ) as session:
            # --- STEP 1: Baseline calibration ---
            # Fetch a known-bad URL to fingerprint the site's "not found" behavior
            baseline = await self._get_baseline(session, base_url, proxy, pace_fn=_pace)
            self._log(f"Baseline: status={baseline['status']}, "
                      f"size={baseline['content_length']}, "
                      f"redirect={baseline.get('redirect_to', 'none')}")

            # --- STEP 2: Probe all paths ---
            tasks = [
                self._probe_one(session, sem, base_url, path, proxy, baseline, pace_fn=_pace)
                for path in wordlist
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for r in results:
                if isinstance(r, dict):
                    found.append(r)

        return found

    async def _get_baseline(
        self,
        session: aiohttp.ClientSession,
        base_url: str,
        proxy: Optional[str],
        pace_fn: Optional[Callable[[], Coroutine]] = None,
    ) -> Dict:
        """Fetch a random non-existent path to calibrate the site's 404 behavior.

        Many sites return 200 with a custom error page (soft-404) or redirect
        all unknown paths to the homepage.  We capture that fingerprint here
        so we can filter it out later.
        """
        import hashlib, random, string
        garbage = "".join(random.choices(string.ascii_lowercase, k=12))
        url = urljoin(base_url + "/", garbage)
        baseline: Dict = {
            "status": 404,
            "content_length": 0,
            "body_hash": "",
            "redirect_to": "",
        }
        try:
            if pace_fn is not None:
                await pace_fn()
            elif self._settings.delay > 0:
                await asyncio.sleep(self._settings.delay)
            async with session.get(url, allow_redirects=False, proxy=proxy) as resp:
                baseline["status"] = resp.status
                body = await read_body_capped(resp, 2 * 1024 * 1024)
                baseline["content_length"] = len(body)
                baseline["body_hash"] = hashlib.md5(body[:4096]).hexdigest()
                ct_b = (resp.headers.get("Content-Type", "") or "").lower()
                baseline["content_type"] = ct_b
                baseline["is_html"] = (
                    "text/html" in ct_b
                    or body.lstrip()[:256].lower().startswith((b"<!doctype", b"<html"))
                )
                baseline["body_text"] = _normalize_soft404_text(body, garbage) if baseline["is_html"] else ""
                baseline["dir_snippet"] = detect_directory_listing(body)
                if resp.status in (301, 302, 307, 308):
                    baseline["redirect_to"] = resp.headers.get("Location", "")
        except Exception:
            pass

        # Also get the homepage fingerprint
        try:
            if pace_fn is not None:
                await pace_fn()
            elif self._settings.delay > 0:
                await asyncio.sleep(self._settings.delay)
            async with session.get(base_url + "/", allow_redirects=True, proxy=proxy) as resp:
                body = await read_body_capped(resp, 2 * 1024 * 1024)
                baseline["home_status"] = resp.status
                baseline["home_length"] = len(body)
                baseline["home_hash"] = hashlib.md5(body[:4096]).hexdigest()
                ct_h = (resp.headers.get("Content-Type", "") or "").lower()
                baseline["home_content_type"] = ct_h
                baseline["home_is_html"] = (
                    "text/html" in ct_h
                    or body.lstrip()[:256].lower().startswith((b"<!doctype", b"<html"))
                )
                baseline["home_text"] = _normalize_soft404_text(body) if baseline["home_is_html"] else ""
                baseline["home_dir_snippet"] = detect_directory_listing(body)
        except Exception:
            baseline["home_status"] = 0
            baseline["home_length"] = 0
            baseline["home_hash"] = ""
            baseline["home_content_type"] = ""
            baseline["home_is_html"] = False
            baseline["home_text"] = ""
            baseline["home_dir_snippet"] = None

        return baseline

    async def _probe_one(
        self,
        session: aiohttp.ClientSession,
        sem: asyncio.Semaphore,
        base_url: str,
        path: str,
        proxy: Optional[str],
        baseline: Dict,
        pace_fn: Optional[Callable[[], Coroutine]] = None,
    ) -> Optional[Dict]:
        """Probe a single path with false-positive filtering."""
        import hashlib
        async with sem:
            url = urljoin(base_url + "/", path.lstrip("/"))
            if not self._is_url_in_scope(url):
                return None
            if pace_fn is not None:
                await pace_fn()
            elif self._effective_delay() > 0:
                await asyncio.sleep(self._effective_delay())
            try:
                async with session.get(url, allow_redirects=False, proxy=proxy) as resp:
                    status = resp.status

                    # ---- REDIRECT (301/302/307/308) ----
                    if status in (301, 302, 307, 308):
                        location = resp.headers.get("Location", "")
                        # Filter: if site redirects ALL unknown paths the same way,
                        # this redirect is NOT meaningful
                        if baseline.get("redirect_to") and location == baseline["redirect_to"]:
                            return None
                        # Filter: redirect to homepage / root = not a real finding
                        if self._is_homepage_redirect(location, base_url):
                            return None
                        # Filter: canonical host/scheme redirect preserving
                        # path (www->apex, http->https) fires for every
                        # path, existent or not; no existence proof.
                        if self._is_canonical_redirect(location, url):
                            return None
                        # Keep: redirect to a relevant path (e.g. /admin -> /admin/login)
                        return {
                            "path": path,
                            "url": url,
                            "status": status,
                            "content_type": "REDIRECT",
                            "response_url": location,
                            "verified": True,
                        }

                    # ---- 200 OK ----
                    if status == 200:
                        body = await read_body_capped(resp, 2 * 1024 * 1024)
                        body_text = body.decode("utf-8", errors="ignore")
                        self._record_response_anomalies(status=status, body=body_text, url=url, metadata={"path": path})
                        body_len = len(body)
                        body_hash = hashlib.md5(body[:4096]).hexdigest()
                        ct = resp.headers.get("Content-Type", "")

                        clean = path.lstrip("/").lower()
                        ct_lower = ct.lower()
                        body_stripped = body.lstrip()
                        body_head_lower = body_stripped[:256].lower()
                        is_html_body = (
                            "text/html" in ct_lower
                            or body_head_lower.startswith((b"<!doctype", b"<html"))
                        )
                        is_git_internal = (
                            ".git/" in clean or clean.endswith("/.git") or clean == ".git"
                        )
                        sensitive_data_exts = (
                            ".env", ".sql", ".bak", ".backup", ".zip",
                            ".tar.gz", ".tar", ".tgz", ".db", ".sqlite", ".yaml",
                            ".yml", ".ini", ".conf", ".key", ".pem", ".log",
                            ".json", ".xml", ".txt", ".old", ".properties",
                            ".htaccess", ".htpasswd", ".npmrc", ".toml",
                            "id_rsa", ".pub", ".lock", ".sum", ".gradle",
                            ".gitignore", ".gitattributes", ".dockerignore", ".ds_store",
                        )
                        is_non_html_path = is_git_internal or any(ext in clean for ext in sensitive_data_exts)
                        valid_non_html_resp = (
                            is_non_html_path
                            and not is_html_body
                            and bool(body_stripped)
                        )

                        dir_snippet = detect_directory_listing(body)
                        distinct_dir_from_baseline = bool(
                            dir_snippet and dir_snippet != baseline.get("dir_snippet")
                        )
                        distinct_dir_from_home = bool(
                            dir_snippet and dir_snippet != baseline.get("home_dir_snippet")
                        )

                        # Only filter against /random baseline when baseline itself is 200 (true soft-404)
                        if _is_soft_404_body(
                            body=body,
                            body_hash=body_hash,
                            is_html_body=is_html_body,
                            ref_status=int(baseline.get("status", 0) or 0),
                            ref_hash=str(baseline.get("body_hash", "") or ""),
                            ref_length=int(baseline.get("content_length", 0) or 0),
                            ref_is_html=bool(baseline.get("is_html", False)),
                            ref_text=str(baseline.get("body_text", "") or ""),
                            probe_token=path,
                            valid_non_html_resp=valid_non_html_resp,
                            distinct_dir=distinct_dir_from_baseline,
                        ):
                            return None

                        # Filter: same page as homepage (SPA catch-all route)
                        home_len = int(baseline.get("home_length", 0) or 0)
                        home_status = int(baseline.get("home_status", 200 if home_len else 0) or 0)
                        if _is_soft_404_body(
                            body=body,
                            body_hash=body_hash,
                            is_html_body=is_html_body,
                            ref_status=home_status,
                            ref_hash=str(baseline.get("home_hash", "") or ""),
                            ref_length=home_len if (home_len > 200 or (is_html_body and baseline.get("home_is_html"))) else 0,
                            ref_is_html=bool(baseline.get("home_is_html", False)),
                            ref_text=str(baseline.get("home_text", "") or ""),
                            probe_token=path,
                            valid_non_html_resp=valid_non_html_resp,
                            distinct_dir=distinct_dir_from_home,
                        ):
                            return None

                        # Filter: Reject HTML responses for binary/config/data/key paths (SPA catch-all 200 OK)
                        if is_non_html_path:
                            if is_html_body:
                                return None
                            if ".env" in clean and b"=" not in body:
                                return None
                            if clean.endswith(".json") and not body_stripped.startswith((b"{", b"[")):
                                return None
                            if clean.endswith(".xml") and not body_stripped.startswith(b"<"):
                                return None
                            if is_git_internal and not (
                                b"ref: refs/" in body or b"[core]" in body or b"DIRC" in body
                            ):
                                return None

                        # Flag directory listings before admin-page check so autoindex on /admin/ etc. is preserved
                        if dir_snippet:
                            return {
                                "path": path,
                                "url": url,
                                "status": status,
                                "content_type": ct,
                                "content_length": body_len,
                                "verified": True,
                                "directory_listing": True,
                                "proof_snippet": dir_snippet,
                            }

                        # Extra validation for admin/sensitive HTML pages:
                        # make sure an HTML page actually IS an admin/login page (not a generic page).
                        # Non-HTML API responses (e.g. JSON) that passed soft-404 filtering are real endpoints.
                        if is_html_body and any(k in clean for k in ("admin", "dashboard", "console", "manager", "panel")):
                            if not self._looks_like_admin_page(body):
                                return None

                        parsed_resp = parse_endpoint_response(
                            body,
                            url,
                            content_type=ct,
                            headers=dict(resp.headers.items()),
                            is_in_scope_fn=self._is_url_in_scope,
                        )
                        params_list = list(parsed_resp.get("params") or [])
                        param_sources = dict(parsed_resp.get("param_sources") or {})
                        inferred_params: List[str] = []
                        for inf_p in infer_params_for_path(path):
                            if inf_p not in params_list:
                                params_list.append(inf_p)
                                inferred_params.append(inf_p)
                                param_sources[inf_p] = "inferred"

                        result_entry: Dict = {
                            "path": path,
                            "url": url,
                            "status": status,
                            "content_type": ct,
                            "content_length": body_len,
                            "verified": True,
                        }
                        if params_list:
                            result_entry["params"] = params_list
                        if inferred_params:
                            result_entry["inferred_params"] = inferred_params
                        if param_sources:
                            result_entry["param_sources"] = param_sources
                        for key in ("forms", "link_params", "json_keys", "allowed_methods"):
                            val = parsed_resp.get(key)
                            if val:
                                result_entry[key] = val
                        return result_entry

                    # ---- 403 FORBIDDEN ----
                    if status == 403:
                        # 403 means path probably exists but is blocked.
                        # Only report it if baseline doesn't also return 403
                        if baseline.get("status") == 403:
                            return None
                        return {
                            "path": path,
                            "url": url,
                            "status": status,
                            "content_type": "FORBIDDEN",
                            "note": "Path exists but access is denied",
                            "verified": False,  # not confirmed accessible
                        }

                    # ---- 5xx SERVER ERROR (recorded as anomaly, never a finding) ----
                    if 500 <= status <= 599:
                        body_5xx = await read_body_capped(resp, 512 * 1024)
                        self._record_response_anomalies(
                            status=status,
                            body=body_5xx.decode("utf-8", errors="ignore"),
                            url=url,
                            metadata={"path": path},
                        )
                        return None

                    # Ignore 404, etc.
                    return None

            except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                pass

            return None

    @staticmethod
    def _is_canonical_redirect(location: str, url: str) -> bool:
        """True for www<->apex or http->https redirect preserving path."""
        if not location:
            return False
        try:
            src = urlparse(url)
            dst = urlparse(urljoin(url, location))
        except ValueError:
            return False
        if src.path.rstrip("/") != dst.path.rstrip("/"):
            return False
        src_host = (src.hostname or "").lower().removeprefix("www.")
        dst_host = (dst.hostname or "").lower().removeprefix("www.")
        return src_host == dst_host and bool(src_host)

    @staticmethod
    def _is_homepage_redirect(location: str, base_url: str) -> bool:
        """Check if a redirect target is just the homepage, subpath root, or generic catch-all."""
        if not location:
            return False
        try:
            parsed_base = urlparse(base_url)
            resolved = urljoin(base_url.rstrip("/") + "/", location)
            parsed_loc = urlparse(resolved)
        except ValueError:
            return False

        base_path = parsed_base.path.rstrip("/").lower()
        loc_path = parsed_loc.path.rstrip("/").lower()

        # Redirect to root or subpath root (e.g. /app -> /app/)
        if (
            parsed_loc.scheme.lower() == parsed_base.scheme.lower()
            and parsed_loc.netloc.lower() == parsed_base.netloc.lower()
            and loc_path == base_path
        ):
            return True
        if loc_path in ("", "/"):
            return True

        # Redirect to common catch-all pages (either at root or under subpath)
        catch_alls = ("/index", "/index.html", "/index.php", "/home", "/welcome",
                      "/404", "/not-found", "/error")
        if loc_path in catch_alls:
            return True
        if base_path and any(loc_path == base_path + ca for ca in catch_alls):
            return True
        return False

    @staticmethod
    def _looks_like_admin_page(body: bytes) -> bool:
        """Verify a page actually contains admin/login form or title signals, not just navbar links."""
        try:
            text = body[:16384].decode("utf-8", errors="ignore").lower()
        except Exception:
            return False

        # Password input field is a definitive login/admin signal
        if re.search(r"<input\b[^>]*\btype\s*=\s*['\"]?password\b", text):
            return True

        # Form with authentication fields/actions
        has_form = "<form" in text
        if has_form and any(tok in text for tok in (
            "username", "password", "passwd", "authenticate", "two-factor", "otp"
        )):
            return True

        # Explicit admin product/title indicators (avoid generic navbar words like login/dashboard/email)
        strong_admin_markers = (
            "admin panel", "control panel", "django administration",
            "phpmyadmin", "adminer", "cpanel", "wp-login", "webmail",
        )
        if any(marker in text for marker in strong_admin_markers):
            return True

        title_match = re.search(r"<title[^>]*>(.*?)</title>", text, re.S)
        if title_match and any(w in title_match.group(1) for w in ("admin", "login", "sign in", "console", "dashboard")):
            return True

        return False

