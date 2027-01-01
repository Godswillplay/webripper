"""
Base tool wrapper and utility classes for external tool integration.

Provides BaseTool ABC, subprocess helpers, download/extract helpers,
and the tools directory management.
"""

from __future__ import annotations

import io
import os
import platform
import shutil
import stat
import subprocess
import sys
import zipfile
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Callable, Dict, List, Optional
from urllib.request import urlopen, Request

from .. import DEFAULT_USER_AGENT
from ..models import Finding, Severity


def get_tools_dir() -> Path:
    """Return the platform-appropriate WebRipper/tools directory."""
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            legacy = Path(appdata) / "WebRipper" / "tools"
            if legacy.is_dir():
                return legacy
        base = Path(
            os.environ.get("LOCALAPPDATA")
            or appdata
            or (Path.home() / "AppData" / "Local")
        )
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
    d = base / "WebRipper" / "tools"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _download_file(
    url: str, dest: Path,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> bool:
    """Download a file from URL to dest path streaming in chunks. Returns True on success."""
    cb = progress_cb or (lambda s: None)
    try:
        cb(f"Downloading {dest.name}...")
        req = Request(url, headers={"User-Agent": DEFAULT_USER_AGENT})
        dest.parent.mkdir(parents=True, exist_ok=True)
        total_bytes = 0
        with urlopen(req, timeout=90) as resp, open(dest, "wb") as f:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                f.write(chunk)
                total_bytes += len(chunk)
        cb(f"Downloaded {dest.name} ({total_bytes} bytes)")
        return True
    except Exception as exc:
        cb(f"Download failed: {exc}")
        return False


# Archive-bomb caps for tool downloads: total uncompressed bytes and
# member count.  Enforced on bytes actually written (streaming), not
# just declared header sizes, which a crafted archive can lie about.
_MAX_EXTRACT_BYTES = 4 * 1024 * 1024 * 1024
_MAX_EXTRACT_MEMBERS = 100_000


def _member_dest(dest_path: Path, name: str, kind: str = "archive") -> Path:
    member_dest = (dest_path / name).resolve()
    if member_dest != dest_path and not member_dest.is_relative_to(dest_path):
        raise RuntimeError(f"{kind} Slip attempt detected: {name}")
    return member_dest


def extract_zip_capped(zf: zipfile.ZipFile, dest_path: Path,
                       max_bytes: int, max_members: int) -> None:
    """Stream-extract *zf* under *dest_path* with slip + bomb caps."""
    dest_path = Path(dest_path).resolve()
    dest_path.mkdir(parents=True, exist_ok=True)
    infos = zf.infolist()
    if len(infos) > max_members:
        raise RuntimeError(
            f"archive has {len(infos)} members (cap {max_members})")
    # Validate every member before writing anything.
    planned = []
    declared = 0
    for member in infos:
        if stat.S_ISLNK(member.external_attr >> 16):
            raise RuntimeError(
                f"Zip Slip symlink attempt detected: {member.filename}")
        planned.append((member, _member_dest(dest_path, member.filename, "Zip")))
        declared += max(0, member.file_size)
        if declared > max_bytes:
            raise RuntimeError(
                f"archive uncompressed size exceeds cap ({max_bytes} bytes)")
    written = 0
    for member, member_dest in planned:
        if member.is_dir() or member_dest == dest_path:
            member_dest.mkdir(parents=True, exist_ok=True)
            continue
        member_dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with zf.open(member) as src, open(member_dest, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise RuntimeError(
                            f"archive uncompressed size exceeds cap "
                            f"({max_bytes} bytes)")
                    dst.write(chunk)
        except BaseException:
            member_dest.unlink(missing_ok=True)
            raise
        mode = (member.external_attr >> 16) & 0o777
        if mode:
            try:
                os.chmod(member_dest, mode)
            except OSError:
                pass


def extract_tar_capped(tf, dest_path: Path,
                       max_bytes: int, max_members: int) -> None:
    """Stream-extract *tf* under *dest_path* with slip + bomb caps."""
    dest_path = Path(dest_path).resolve()
    dest_path.mkdir(parents=True, exist_ok=True)
    written = 0
    count = 0
    for member in tf:
        count += 1
        if count > max_members:
            raise RuntimeError(
                f"archive has more than {max_members} members")
        member_dest = _member_dest(dest_path, member.name, "Tar")
        if member.isdir():
            member_dest.mkdir(parents=True, exist_ok=True)
            continue
        if member.issym() or member.islnk():
            # Link targets resolve relative to the link's directory
            # (symlink) or the archive root (hardlink); either way the
            # result must stay inside dest_path.
            base = member_dest.parent if member.issym() else dest_path
            link_dest = (base / member.linkname).resolve()
            if not link_dest.is_relative_to(dest_path):
                raise RuntimeError(
                    f"Tar Slip {'symlink' if member.issym() else 'hardlink'} attempt detected: {member.linkname}")
            member_dest.parent.mkdir(parents=True, exist_ok=True)
            if member_dest.exists() or member_dest.is_symlink():
                member_dest.unlink()
            if member.issym():
                os.symlink(member.linkname, member_dest)
            else:
                os.link(link_dest, member_dest)
            continue
        if not member.isfile():
            raise RuntimeError(
                f"unsupported archive member type: {member.name}")
        if written + max(0, member.size) > max_bytes:
            raise RuntimeError(
                f"archive uncompressed size exceeds cap ({max_bytes} bytes)")
        src = tf.extractfile(member)
        if src is None:
            continue
        member_dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with src, open(member_dest, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise RuntimeError(
                            f"archive uncompressed size exceeds cap "
                            f"({max_bytes} bytes)")
                    dst.write(chunk)
        except BaseException:
            member_dest.unlink(missing_ok=True)
            raise
        try:
            os.chmod(member_dest, member.mode & 0o777)
        except OSError:
            pass


def _extract_zip(zip_path: Path, dest_dir: Path) -> bool:
    """Extract a zip archive to dest_dir with Zip Slip protection. Returns True on success."""
    try:
        with zipfile.ZipFile(str(zip_path), "r") as zf:
            extract_zip_capped(zf, Path(dest_dir),
                               _MAX_EXTRACT_BYTES, _MAX_EXTRACT_MEMBERS)
        return True
    except Exception:
        return False


def _extract_tar(tar_path: Path, dest_dir: Path) -> bool:
    """Extract a tar archive to dest_dir with Tar Slip protection. Returns True on success."""
    import tarfile
    try:
        with tarfile.open(str(tar_path), "r:*") as tf:
            extract_tar_capped(tf, Path(dest_dir),
                               _MAX_EXTRACT_BYTES, _MAX_EXTRACT_MEMBERS)
        return True
    except Exception:
        return False


class BaseTool(ABC):
    """Abstract base class for external tool wrappers."""

    TOOL_NAME: str = ""
    DISPLAY_NAME: str = ""
    INSTALL_SIZE: str = ""
    INSTALLABLE: bool = False

    def __init__(self) -> None:
        self._tools_dir = get_tools_dir()

    @abstractmethod
    def is_installed(self) -> bool:
        """Check if the tool is available (PATH or tools_dir)."""
        ...

    @abstractmethod
    def get_version(self) -> str:
        """Return the installed version string."""
        ...

    def get_path(self) -> Optional[str]:
        """Return path to the tool executable, or None if not found."""
        # Check tools_dir first
        local = self._tools_dir / self.TOOL_NAME
        if local.is_file():
            return str(local)
        local_exe = self._tools_dir / f"{self.TOOL_NAME}.exe"
        if local_exe.is_file():
            return str(local_exe)
        # Check subdirectories
        if self._tools_dir.is_dir():
            for sub in self._tools_dir.iterdir():
                if sub.is_dir():
                    for candidate in (sub / self.TOOL_NAME, sub / f"{self.TOOL_NAME}.exe"):
                        if candidate.is_file():
                            return str(candidate)
        # Check system PATH
        which = shutil.which(self.TOOL_NAME)
        return which

    def install(self, progress_cb: Optional[Callable[[str], None]] = None) -> bool:
        """Download and install the tool. Override in subclasses."""
        return False

    @abstractmethod
    def run(self, target: str, output_dir: str, timeout: int = 120,
            progress_cb: Optional[Callable[[str], None]] = None) -> List[Finding]:
        """Run the tool and return findings."""
        ...

    @abstractmethod
    def generate_command(self, target: str) -> str:
        """Return the manual command string for copy-paste."""
        ...

    def _run_subprocess(
        self, cmd: List[str], timeout: int = 120,
        cwd: Optional[str] = None,
    ) -> subprocess.CompletedProcess:
        """Run a subprocess with timeout and capture output."""
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            shell=False,
            creationflags=subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0,
        )
