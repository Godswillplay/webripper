"""Wave47 audit: scan-output residue must not pollute cwd / repo root.

Root cause of the 66 untracked ``127.0.0.1_<port>/`` dirs in the repo
root (and 4 such files accidentally tracked since wave16): the default
``output_dir`` was ``""``, and ``_sanitize_path(url, "")`` joins the
host dir straight onto cwd.  Empty output_dir must mean the established
``webripper_output/`` default (already used by automation plans and
.gitignore), never cwd.  An explicit ``"."`` is still honoured.
"""

import asyncio
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from app.models import DEFAULT_OUTPUT_DIR, RipperSettings, RipReport, resolve_output_dir
from app.report import save_report
from app.models import ReconReport
from app.ripper import WebRipper, _sanitize_path

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_default_output_dir_is_webripper_output():
    assert DEFAULT_OUTPUT_DIR == "webripper_output"
    assert RipperSettings().output_dir == "webripper_output"
    # CLI/MCP pass "" when --out-dir is omitted: that is "not supplied",
    # not "write into cwd".
    assert RipperSettings(output_dir="").output_dir == "webripper_output"
    assert RipperSettings(output_dir="   ").output_dir == "webripper_output"
    assert resolve_output_dir("") == "webripper_output"
    assert resolve_output_dir(None) == "webripper_output"


def test_explicit_output_dir_is_preserved():
    assert RipperSettings(output_dir=".").output_dir == "."
    assert RipperSettings(output_dir="/tmp/somewhere").output_dir == "/tmp/somewhere"
    assert resolve_output_dir(".") == "."


def test_sanitize_path_empty_output_dir_does_not_target_cwd():
    path = _sanitize_path("http://127.0.0.1:32901/", "")
    assert path == os.path.join(
        "webripper_output", "127.0.0.1_32901", "index.html"
    )
    # Explicit output dir unchanged.
    path = _sanitize_path("http://127.0.0.1:32901/api/users?id=5", "/tmp/out")
    assert path.startswith(os.path.join("/tmp/out", "127.0.0.1_32901"))


def test_save_report_empty_output_dir_writes_under_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    report = ReconReport(url="http://127.0.0.1:9", rip_report=RipReport(url="http://127.0.0.1:9"))
    html_path, json_path = save_report(report, "")
    assert Path(html_path) == Path("webripper_output") / "recon_report.html"
    assert Path(json_path) == Path("webripper_output") / "recon_report.json"
    assert (tmp_path / "webripper_output" / "recon_report.json").is_file()
    assert not (tmp_path / "recon_report.json").exists()
    assert not (tmp_path / "recon_report.html").exists()


def test_write_report_empty_output_dir_writes_under_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    settings = RipperSettings(url="http://127.0.0.1:9")
    settings.output_dir = ""  # mutated after construction: guard must hold
    ripper = WebRipper(settings=settings, progress_callback=lambda e: None)
    ripper._write_report(RipReport(url="http://127.0.0.1:9"))
    assert (tmp_path / "webripper_output" / "report.json").is_file()
    assert not (tmp_path / "report.json").exists()


def test_crawl_with_default_output_dir_leaves_cwd_clean(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html><body><a href='/api/users?id=5'>u</a></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        settings = RipperSettings(
            url=f"http://127.0.0.1:{port}/",
            dynamic_capture=False,
            delay=0.0,
            timeout=5,
        )
        ripper = WebRipper(settings=settings, progress_callback=lambda e: None)
        asyncio.run(ripper.run())
    finally:
        server.shutdown()
        server.server_close()

    # No host_port mirror dir (or report) in cwd root...
    assert not (tmp_path / f"127.0.0.1_{port}").exists()
    assert not (tmp_path / "report.json").exists()
    assert [p.name for p in tmp_path.iterdir()] == ["webripper_output"]
    # ...the mirror lives under the default output dir instead.
    mirrored = tmp_path / "webripper_output" / f"127.0.0.1_{port}" / "index.html"
    assert mirrored.is_file()
    assert (tmp_path / "webripper_output" / "report.json").is_file()


def test_tools_runner_empty_output_dir_resolves_to_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from app.tools.runner import _ensure_output_dir

    assert _ensure_output_dir("") == "webripper_output"
    assert (tmp_path / "webripper_output").is_dir()
    assert _ensure_output_dir(str(tmp_path / "explicit")) == str(tmp_path / "explicit")


def test_gitignore_covers_scan_residue():
    patterns = {
        line.strip()
        for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for expected in (
        "webripper_output/",
        "webripper_watch_output/",
        "/127.0.0.1_*/",
        "/localhost_*/",
        "/logs/",
        "webripper_session.db*",
        "webripper_crash.log",
    ):
        assert expected in patterns, f".gitignore missing {expected!r}"


def test_no_tracked_host_mirror_residue():
    try:
        out = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "--", "127.0.0.1_*", "localhost_*"],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return  # no git available: nothing to assert
    if out.returncode != 0:
        return
    assert out.stdout.strip() == "", f"tracked scan residue: {out.stdout}"
