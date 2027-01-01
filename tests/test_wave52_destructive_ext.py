"""Wave 52: destructive/session-ending paths with server-page
extensions (logout.jsp, signout.php, delete.aspx) must be treated
as destructive. Live root cause (AltoroJ): GET /logout.jsp kills
the operator session, but the terminator class [/\\-_] missed the
'.' before the extension, so the crawler followed it and every
later authenticated check ran logged-out."""
import pytest

from app.ripper import _RE_DESTRUCTIVE_PATH
from app.scanners.discovery import is_destructive_path
from app.scanners.endpoints import _DESTRUCTIVE_PATH_RE as EP_RE

EXT_PATHS = [
    "/altoromutual/logout.jsp",
    "/signout.php",
    "/account/log-out.aspx",
    "/admin/delete.do",
    "/users/remove.action",
    "/shutdown.cfm",
    "/logout",
    "/logout/",
    "/api/logout?next=/",
]

SAFE_PATHS = [
    "/bank/main.jsp",
    "/login.jsp",
    "/deleted-items/list",
    "/stopwatch",
    "/removal-policy.html",
]


@pytest.mark.parametrize("path", EXT_PATHS)
def test_extension_destructive_paths(path):
    from urllib.parse import urlparse
    bare = urlparse(path).path
    assert is_destructive_path(path), path
    assert _RE_DESTRUCTIVE_PATH.search(bare), path
    assert EP_RE.search(bare), path


@pytest.mark.parametrize("path", SAFE_PATHS)
def test_safe_paths_not_destructive(path):
    assert not is_destructive_path(path), path
    assert not _RE_DESTRUCTIVE_PATH.search(path), path
