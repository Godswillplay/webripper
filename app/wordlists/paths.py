"""
Curated sensitive-path wordlist + SecLists downloader.

Provides:
    - BUILTIN_PATHS: ~150 commonly exposed paths (always available)
    - download_seclists(): downloads SecLists Discovery/Web-Content to %APPDATA%
    - load_wordlist(): returns paths from custom file, SecLists, or builtin fallback
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import Callable, List, Optional
from urllib.request import ProxyHandler, Request, build_opener, urlopen

from .. import DEFAULT_USER_AGENT

_logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Curated built-in wordlist (~150 most impactful paths)
# ---------------------------------------------------------------------------

# Bounded common-endpoint probe list for route discovery (used by PathScanner
# and EndpointScanner's optional active probe helper).
COMMON_ENDPOINT_PATHS: List[str] = [
    "/api",
    "/api/data",
    "/api/users",
    "/api/admin",
    "/api/admin/users",
    "/api/v1/admin",
    "/api/internal",
    "/fetch",
    "/checkout",
    "/profile",
    "/account",
    "/admin",
    "/backup",
    "/upload",
    "/search",
    "/login",
    "/register",
    "/settings",
    "/dashboard",
]

BUILTIN_PATHS: List[str] = [
    # Common application & API endpoints
    "/api",
    "/api/data",
    "/api/users",
    "/api/admin",
    "/api/admin/users",
    "/api/v1/admin",
    "/api/internal",
    "/fetch",
    "/checkout",
    "/profile",
    "/account",
    "/backup",
    "/upload",
    "/search",
    "/register",
    "/settings",

    # Version control exposure
    "/.git/HEAD",
    "/.git/config",
    "/.git/index",
    "/.gitignore",
    "/.svn/entries",
    "/.svn/wc.db",
    "/.hg/dirstate",
    "/.bzr/README",

    # Environment & config files
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.env.development",
    "/.env.staging",
    "/.env.backup",
    "/.env.bak",
    "/.env.old",
    "/config.json",
    "/config.yml",
    "/config.yaml",
    "/config.xml",
    "/config.php",
    "/config.js",
    "/settings.json",
    "/settings.py",
    "/application.yml",
    "/application.properties",
    "/appsettings.json",
    "/web.config",
    "/wp-config.php",
    "/wp-config.php.bak",
    "/wp-config.php.old",
    "/database.yml",
    "/credentials.json",

    # Backups & archives
    "/backup.zip",
    "/backup.tar.gz",
    "/backup.sql",
    "/backup.sql.gz",
    "/db.sql",
    "/dump.sql",
    "/database.sql",
    "/site.zip",
    "/www.zip",
    "/html.zip",
    "/public.zip",

    # Admin panels
    "/admin",
    "/admin/",
    "/administrator",
    "/administrator/",
    "/wp-admin/",
    "/wp-login.php",
    "/phpmyadmin/",
    "/phpMyAdmin/",
    "/adminer.php",
    "/cpanel",
    "/webmail",
    "/login",
    "/auth/login",
    "/dashboard",
    "/panel",
    "/console",
    "/manage",

    # Debug & status endpoints
    "/_debug",
    "/_debugbar",
    "/debug/vars",
    "/debug/pprof",
    "/server-status",
    "/server-info",
    "/phpinfo.php",
    "/info.php",
    "/test.php",
    "/elmah.axd",
    "/trace.axd",
    "/_profiler",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/actuator/configprops",
    "/health",
    "/healthz",
    "/status",
    "/metrics",
    "/__debug__/",

    # API documentation (exposed = attack surface map)
    "/swagger",
    "/swagger/",
    "/swagger-ui.html",
    "/swagger-ui/",
    "/swagger.json",
    "/swagger.yaml",
    "/api-docs",
    "/api-docs/",
    "/openapi.json",
    "/openapi.yaml",
    "/redoc",
    "/graphql",
    "/graphql/playground",
    "/graphiql",
    "/_graphql",
    "/api/v1/",
    "/api/v2/",

    # Well-known & metadata
    "/robots.txt",
    "/sitemap.xml",
    "/sitemap_index.xml",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/.well-known/jwks.json",
    "/.well-known/change-password",
    "/security.txt",
    "/humans.txt",
    "/manifest.json",
    "/manifest.webmanifest",
    "/browserconfig.xml",
    "/favicon.ico",

    # Package & dependency files (tech disclosure)
    "/package.json",
    "/package-lock.json",
    "/yarn.lock",
    "/composer.json",
    "/composer.lock",
    "/Gemfile",
    "/Gemfile.lock",
    "/requirements.txt",
    "/Pipfile",
    "/Pipfile.lock",
    "/go.mod",
    "/go.sum",
    "/Cargo.toml",
    "/pom.xml",
    "/build.gradle",

    # WordPress specific
    "/xmlrpc.php",
    "/wp-json/",
    "/wp-json/wp/v2/users",
    "/wp-content/debug.log",
    "/wp-includes/",
    "/readme.html",
    "/license.txt",

    # Source & dev artifacts
    "/.DS_Store",
    "/Thumbs.db",
    "/.htaccess",
    "/.htpasswd",
    "/Dockerfile",
    "/docker-compose.yml",
    "/docker-compose.yaml",
    # Misplaced infrastructure-as-code / advisory metadata
    "/main.tf",
    "/terraform.tfstate",
    "/.terraform/terraform.tfstate",
    "/.well-known/csaf/provider-metadata.json",
    "/.dockerignore",
    "/Makefile",
    "/Rakefile",
    "/Gruntfile.js",
    "/gulpfile.js",
    "/webpack.config.js",
    "/tsconfig.json",
    "/.babelrc",
    "/.eslintrc",
    "/.npmrc",
    "/id_rsa",
    "/id_rsa.pub",
    "/.ssh/authorized_keys",

    # Error & log files
    "/error.log",
    "/access.log",
    "/debug.log",
    "/app.log",
    "/errors.log",

    # Service workers & JS maps
    "/service-worker.js",
    "/sw.js",
    "/precache-manifest.js",

    # Cloud metadata & credentials
    "/.aws/credentials",
    "/.aws/config",
    "/latest/meta-data/",
    "/v1/meta-data/",
]

# ---------------------------------------------------------------------------
# SecLists integration
# ---------------------------------------------------------------------------

SECLISTS_DIR_NAME = "SecLists"
SECLISTS_WEB_CONTENT_URL = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/"
    "master/Discovery/Web-Content/common.txt"
)
SECLISTS_RAFT_URL = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/"
    "master/Discovery/Web-Content/raft-medium-files.txt"
)


def get_seclists_dir() -> Path:
    """Return the OS-appropriate SecLists storage directory."""
    if sys.platform == "win32":
        base = Path(
            os.environ.get("APPDATA")
            or os.environ.get("LOCALAPPDATA")
            or (Path.home() / "AppData" / "Roaming")
        )
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
    return base / "WebRipper" / SECLISTS_DIR_NAME


def is_seclists_installed() -> bool:
    """Check if SecLists common wordlists are downloaded."""
    common = get_seclists_dir() / "common.txt"
    return common.is_file() and common.stat().st_size > 0


def download_seclists(
    progress_callback: Optional[Callable[[str], None]] = None,
    timeout: int = 30,
    proxy: str = "",
) -> bool:
    """Download SecLists common + raft-medium wordlists atomically.

    Returns True on success, False on failure.
    """
    cb = progress_callback or (lambda s: None)
    dest = get_seclists_dir()
    dest.mkdir(parents=True, exist_ok=True)

    files = [
        ("common.txt", SECLISTS_WEB_CONTENT_URL),
        ("raft-medium-files.txt", SECLISTS_RAFT_URL),
    ]

    opener = build_opener(ProxyHandler({"http": proxy, "https": proxy})) if proxy else None

    for name, url in files:
        target = dest / name
        if target.is_file() and target.stat().st_size > 0:
            cb(f"Already downloaded: {name}")
            continue
        tmp_path = dest / f"{name}.tmp"
        try:
            cb(f"Downloading {name}...")
            req = Request(url, headers={"User-Agent": DEFAULT_USER_AGENT})
            if opener is not None:
                resp_ctx = opener.open(req, timeout=timeout)
            else:
                resp_ctx = urlopen(req, timeout=timeout)
            with resp_ctx as resp:
                max_wl_bytes = 50 * 1024 * 1024  # 50MB safety cap per wordlist
                data = resp.read(max_wl_bytes + 1)
            if len(data) > max_wl_bytes:
                raise ValueError(f"Wordlist {name} exceeds {max_wl_bytes} byte limit")
            if not data:
                raise ValueError(f"Empty response downloading {name}")
            tmp_path.write_bytes(data)
            os.replace(tmp_path, target)
            cb(f"Saved: {target}")
        except Exception as exc:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            cb(f"Failed to download {name}: {exc}")
            return False

    return True


def get_seclists_size_estimate() -> str:
    """Return estimated download size."""
    return "~2 MB"


def _read_wordlist_file(filepath: Path) -> List[str]:
    """Read normalized non-comment paths from a wordlist file."""
    entries: List[str] = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                if not line.startswith("/"):
                    line = "/" + line
                entries.append(line)
    return entries


def load_wordlist(custom_path: str = "", profile: str = "standard") -> List[str]:
    """Load paths for probing.

    Priority:
        1. Custom wordlist file (if provided and exists)
        2. SecLists common.txt (plus raft-medium-files.txt when profile == 'aggressive')
        3. Built-in curated list (always available)

    Returns deduplicated list of paths.
    """
    paths: List[str] = []

    # 1. Custom wordlist
    if custom_path:
        if os.path.isfile(custom_path):
            paths = _read_wordlist_file(Path(custom_path))
            return list(dict.fromkeys(paths))
        _logger.warning(
            "Custom wordlist not found: %s — falling back to default wordlist",
            custom_path,
        )

    # 2. SecLists
    seclists_dir = get_seclists_dir()
    seclists_common = seclists_dir / "common.txt"
    if seclists_common.is_file():
        paths.extend(_read_wordlist_file(seclists_common))
        if (profile or "").lower() == "aggressive":
            raft_file = seclists_dir / "raft-medium-files.txt"
            if raft_file.is_file():
                paths.extend(_read_wordlist_file(raft_file))
        # Also add our curated paths that SecLists might miss
        paths.extend(BUILTIN_PATHS)
        return list(dict.fromkeys(paths))

    # 3. Builtin fallback
    return list(BUILTIN_PATHS)
