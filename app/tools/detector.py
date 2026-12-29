"""
Tool detector — auto-detect installed security tools and manage installation.

Scans both system PATH and %APPDATA%/WebRipper/tools/ for known tools.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Callable, Dict, List, Optional
from urllib.request import urlopen, Request

from ..models import ToolStatus
from .base import get_tools_dir, _download_file, _extract_zip


# ---------------------------------------------------------------------------
# Tool definitions: name, detection command, installable, size, download logic
# ---------------------------------------------------------------------------

def _platform_asset_hint(tool: str) -> str:
    """Return platform hint token for a tool ('windows', 'darwin', or 'linux')."""
    sys_plat = platform.system().lower()
    if sys_plat == "windows":
        return "win" if tool == "sslscan" else "windows"
    if sys_plat == "darwin":
        return "darwin"
    return "linux"


_TOOL_DEFS = {
    "nmap": {
        "display": "nmap", "check_args": ["--version"],
        "installable": False, "size": "~25MB",
        "url": "https://nmap.org/download.html",
        "note": "Requires installer (Npcap driver)",
    },
    "nikto": {
        "display": "nikto", "check_args": ["-Version"],
        "installable": False, "size": "~5MB",
        "url": "https://github.com/sullo/nikto",
        "note": "Requires Perl runtime",
    },
    "sqlmap": {
        "display": "sqlmap", "check_args": ["--version"],
        "installable": True, "size": "~15MB",
        "url": "https://github.com/sqlmapproject/sqlmap/archive/refs/heads/master.zip",
        "install_type": "zip_python",
    },
    "hashid": {
        "display": "hashid", "check_args": ["--version"],
        "installable": True, "size": "~1MB",
        "url": "https://pypi.org/project/hashid/",
        "install_type": "pip",
    },
    "gobuster": {
        "display": "gobuster", "check_args": ["version"],
        "installable": True, "size": "~8MB",
        "url": "https://github.com/OJ/gobuster/releases/latest",
        "install_type": "github_release",
        "asset_pattern": _platform_asset_hint("gobuster"),
    },
    "nuclei": {
        "display": "nuclei", "check_args": ["-version"],
        "installable": True, "size": "~30MB",
        "url": "https://github.com/projectdiscovery/nuclei/releases/latest",
        "install_type": "github_release",
        "asset_pattern": _platform_asset_hint("nuclei"),
    },
    "sslscan": {
        "display": "sslscan", "check_args": ["--version"],
        "installable": platform.system().lower() == "windows", "size": "~2MB",
        "url": "https://github.com/rbsec/sslscan/releases/latest",
        "install_type": "github_release",
        "asset_pattern": _platform_asset_hint("sslscan"),
    },
    "httpx": {
        "display": "httpx", "check_args": ["-version"],
        "installable": True, "size": "~15MB",
        "url": "https://github.com/projectdiscovery/httpx/releases/latest",
        "install_type": "github_release",
        "asset_pattern": _platform_asset_hint("httpx"),
    },
    "subfinder": {
        "display": "subfinder", "check_args": ["-version"],
        "installable": True, "size": "~15MB",
        "url": "https://github.com/projectdiscovery/subfinder/releases/latest",
        "install_type": "github_release",
        "asset_pattern": _platform_asset_hint("subfinder"),
    },
    "burpsuite": {
        "display": "Burp Suite", "check_args": [],
        "installable": True, "size": "~300MB",
        "url": "https://portswigger.net",
        "install_type": "burp_custom",
    },
    "wpscan": {
        "display": "wpscan", "check_args": ["--version"],
        "installable": False, "size": "~50MB",
        "url": "https://wpscan.com",
        "note": "Requires Ruby runtime",
    },
    "whatweb": {
        "display": "whatweb", "check_args": ["--version"],
        "installable": False, "size": "~10MB",
        "url": "https://github.com/urbanadventurer/WhatWeb",
        "note": "Requires Ruby runtime",
    },
    "zaproxy": {
        "display": "OWASP ZAP", "check_args": ["-version"],
        "installable": False, "size": "~200MB",
        "url": "https://www.zaproxy.org/download/",
        "note": "Requires Java 11+ runtime",
    },
}


def _find_tool(name: str) -> Optional[str]:
    """Find a tool executable in PATH or tools dir."""
    if name in ("burp", "burpsuite"):
        from .burp import BurpManager
        burp_info = BurpManager().detect_burp()
        if burp_info.get("installed") and burp_info.get("path"):
            return burp_info["path"]

    if name in ("zaproxy", "zap"):
        try:
            from .zap import ZAPManager
            return ZAPManager().detect_zap()["path"]
        except Exception:
            pass

    if name == "nmap":
        from .installer import COMMON_NMAP_PATHS
        which = shutil.which("nmap")
        if which:
            return which
        for p in COMMON_NMAP_PATHS:
            if os.path.isfile(p):
                return p
        tools_dir = get_tools_dir()
        for cand in [tools_dir / "nmap" / "nmap.exe", tools_dir / "nmap" / "nmap"]:
            if cand.is_file():
                return str(cand)

    tools_dir = get_tools_dir()
    is_win = platform.system() == "Windows"
    exts = [".exe", ""] if is_win else [""]

    # Special case for Python/Perl scripts
    script_candidates = []
    if name == "sqlmap":
        script_candidates.extend(["sqlmap.py", "sqlmap-master/sqlmap.py"])
    elif name == "nikto":
        script_candidates.extend(["nikto.pl", "program/nikto.pl"])

    # 1. Check tools_dir root & direct subdir
    for ext in exts:
        for cand in [tools_dir / f"{name}{ext}", tools_dir / name / f"{name}{ext}"]:
            if cand.is_file():
                return str(cand)

    for sc in script_candidates:
        cand = tools_dir / name / sc
        if cand.is_file():
            return str(cand)
        cand_root = tools_dir / sc
        if cand_root.is_file():
            return str(cand_root)

    # 2. Walk subdirs in tools_dir (handles nested pip --target <name>/bin/ and <name>/<name>/<name>.py layouts)
    target_names = {f"{name}{ext}".lower() for ext in exts}
    target_names.update(f"{name}{s}".lower() for s in (".bat", ".cmd"))
    for sc in script_candidates:
        target_names.add(Path(sc).name.lower())

    tool_subdir = tools_dir / name
    if tool_subdir.is_dir():
        for bin_sub in ("bin", "Scripts"):
            bin_dir = tool_subdir / bin_sub
            if bin_dir.is_dir():
                for entry in sorted(bin_dir.iterdir()):
                    if entry.is_file() and entry.stem.lower() == name.lower():
                        return str(entry)
        nested_py = tool_subdir / name / f"{name}.py"
        if nested_py.is_file():
            return str(nested_py)
        for root, _, files in os.walk(tool_subdir):
            for fname in files:
                if fname.lower() in target_names:
                    return str(Path(root) / fname)

    if tools_dir.is_dir():
        for sub in tools_dir.iterdir():
            if sub.is_dir():
                for ext in exts:
                    cand = sub / f"{name}{ext}"
                    if cand.is_file():
                        return str(cand)
                for sc in script_candidates:
                    cand = sub / sc
                    if cand.is_file():
                        return str(cand)

    # 3. Check common Windows installer paths (e.g. Nmap and Burp)
    if is_win:
        prog_files = [
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.environ.get("LOCALAPPDATA", r"C:\Users\Default\AppData\Local"),
        ]
        if name == "nmap":
            for pf in prog_files:
                cand = Path(pf) / "Nmap" / "nmap.exe"
                if cand.is_file():
                    return str(cand)
        elif name in ("burp", "burpsuite"):
            for pf in prog_files:
                for cand in [
                    Path(pf) / "BurpSuitePro" / "BurpSuitePro.exe",
                    Path(pf) / "BurpSuiteCommunity" / "BurpSuiteCommunity.exe",
                    Path(pf) / "PortSwigger" / "BurpSuiteCommunity" / "BurpSuiteCommunity.exe",
                    Path(pf) / "PortSwigger" / "BurpSuitePro" / "BurpSuitePro.exe",
                ]:
                    if cand.is_file():
                        return str(cand)

    # 4. System PATH
    return shutil.which(name)


_VERSION_TIMEOUT = 5.0


def _is_zap_path(tool_path: str) -> bool:
    lower = tool_path.lower()
    return (
        any(k in lower for k in ("zaproxy", "zed attack proxy", "zap.bat", "zap.sh", "zap.jar", "zap.exe"))
        or lower.endswith("zap")
    )


def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*[mGKF]", "", text)


def _first_line(text: str, limit: int = 160) -> str:
    for line in _strip_ansi(text).splitlines():
        cleaned = line.strip()
        if cleaned:
            return cleaned[:limit]
    return ""


def _probe_tool(
    tool_path: str,
    check_args: List[str],
    timeout: float = _VERSION_TIMEOUT,
) -> tuple[bool, str, str]:
    """Run a tool's version command and return (installed, version, reason).

    A tool is only reported as installed if its version command actually
    executes and exits with return code 0 within ``timeout`` seconds.
    Tools without ``check_args`` (e.g. portable Burp JAR) only verify that
    the file exists.
    """
    if not tool_path:
        return False, "", "not found in PATH or tools directory"

    if not check_args:
        if not os.path.isfile(tool_path):
            return False, "", f"file not found: {tool_path}"
        if tool_path.lower().endswith(".jar"):
            return True, "Community (Portable JAR)", ""
        return True, "installed", ""

    is_zap = _is_zap_path(tool_path)

    try:
        flags = subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0
        cmd = [tool_path] + check_args
        lower_path = tool_path.lower()
        if lower_path.endswith(".py"):
            if getattr(sys, "frozen", False):
                py_bin = shutil.which("python") or shutil.which("python3")
                if not py_bin:
                    return False, "", "missing interpreter: python not found"
                cmd = [py_bin, tool_path] + check_args
            else:
                cmd = [sys.executable, tool_path] + check_args
        elif lower_path.endswith(".pl"):
            perl = shutil.which("perl")
            if not perl:
                return False, "", "missing interpreter: perl not found"
            cmd = [perl, tool_path] + check_args
        elif lower_path.endswith(".jar"):
            java = shutil.which("java")
            if not java:
                return False, "", "missing interpreter: java not found"
            cmd = [java, "-jar", tool_path] + check_args
        elif lower_path.endswith((".bat", ".cmd")) and platform.system() == "Windows":
            cmd = [os.environ.get("COMSPEC", "cmd.exe"), "/c", tool_path] + check_args

        result = subprocess.run(
            cmd,
            capture_output=True, text=True, timeout=timeout,
            creationflags=flags, shell=False,
            stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
        )
    except subprocess.TimeoutExpired:
        return False, "", f"version command timed out after {timeout}s"
    except PermissionError as exc:
        return False, "", f"permission denied: {exc}"
    except FileNotFoundError as exc:
        return False, "", f"failed to execute: {exc}"
    except OSError as exc:
        return False, "", f"failed to execute: {exc}"
    except Exception as exc:
        return False, "", f"version check failed: {exc}"

    output = (result.stdout + result.stderr).strip()
    if result.returncode != 0:
        detail = _first_line(result.stderr) or _first_line(result.stdout)
        reason = f"version command exited with code {result.returncode}"
        if detail:
            reason = f"{reason}: {detail}"
        return False, "", reason

    clean_output = _strip_ansi(output)
    m = re.search(r"(?:version|v)?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[\w.]+)?)\b", clean_output, re.IGNORECASE)
    if m:
        return True, m.group(1), ""

    if is_zap:
        try:
            from .zap import ZAPManager
            zap_info = ZAPManager().detect_zap()
            if zap_info.get("version"):
                return True, zap_info["version"], ""
        except Exception:
            pass

    return True, "installed", ""


def _get_version(tool_path: str, check_args: List[str]) -> str:
    """Try to get version string from tool."""
    ok, version, _reason = _probe_tool(tool_path, check_args)
    if ok:
        return version

    if _is_zap_path(tool_path):
        try:
            from .zap import ZAPManager
            zap_info = ZAPManager().detect_zap()
            if zap_info.get("version"):
                return zap_info["version"]
        except Exception:
            pass
    return ""


def detect_all_tools() -> List[ToolStatus]:
    """Detect all known tools and return their status."""
    results = []
    for name, info in _TOOL_DEFS.items():
        path = _find_tool(name)
        installed = False
        version = ""
        reason = "not found in PATH or tools directory"
        if path:
            installed, version, reason = _probe_tool(path, info["check_args"])

        results.append(ToolStatus(
            name=info["display"],
            installed=installed,
            version=version,
            path=path or "",
            installable=info["installable"],
            install_size=info["size"],
            install_url=info["url"],
            reason=reason,
        ))
    return results


def install_tool(
    tool_name: str,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> bool:
    """Install a tool to the tools directory using the unified ToolInstaller."""
    from .installer import ToolInstaller
    installer = ToolInstaller(progress_cb=progress_cb)
    return installer.install_tool(tool_name)


def install_all_missing(
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Dict[str, bool]:
    """Install all missing installable tools using the unified ToolInstaller."""
    from .installer import ToolInstaller
    installer = ToolInstaller(progress_cb=progress_cb)
    return installer.install_all_missing()
