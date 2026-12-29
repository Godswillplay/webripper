"""Slice 9: CLI + MCP parity for scan_access / scan_business_logic."""

from unittest.mock import MagicMock

from app.cli import build_parser, run_cli
from app.mcp.server import TOOLS, _handle_scan
from app.models import ReconReport


def test_cli_access_business_logic_flag_defaults_and_parsing():
    parser = build_parser()
    defaults = parser.parse_args(["http://127.0.0.1:8080"])
    assert defaults.scan_access is True
    assert defaults.scan_business_logic is False

    off = parser.parse_args(["http://127.0.0.1:8080", "--no-access"])
    assert off.scan_access is False

    on = parser.parse_args([
        "http://127.0.0.1:8080", "--access", "--business-logic",
    ])
    assert on.scan_access is True
    assert on.scan_business_logic is True

    # Last flag wins for the access toggle.
    assert parser.parse_args(
        ["http://127.0.0.1:8080", "--no-access", "--access"]
    ).scan_access is True
    assert parser.parse_args(
        ["http://127.0.0.1:8080", "--access", "--no-access"]
    ).scan_access is False


def test_cli_maps_access_business_logic_to_settings(tmp_path, monkeypatch):
    captured = []

    def fake_worker(settings):
        captured.append(settings)
        w = MagicMock()
        w.report = ReconReport(url=settings.url, scan_results=[])
        return w

    monkeypatch.setattr("app.worker.RipperWorker", fake_worker)

    assert run_cli(["http://127.0.0.1:8080", "--out-dir", str(tmp_path), "-q"]) == 0
    assert captured[-1].scan_access is True
    assert captured[-1].scan_business_logic is False

    assert run_cli([
        "http://127.0.0.1:8080", "--no-access", "--business-logic",
        "--out-dir", str(tmp_path), "-q",
    ]) == 0
    assert captured[-1].scan_access is False
    assert captured[-1].scan_business_logic is True


def _fake_worker_factory(captured):
    class FakeWorker:
        def __init__(self, settings):
            captured["settings"] = settings
            self.progress = MagicMock()
            self.report = ReconReport(url=settings.url, scan_results=[])

        def run(self):
            pass

    return FakeWorker


def test_mcp_exposes_access_business_logic_params():
    scan_tool = next(t for t in TOOLS if t["name"] == "webripper_scan")
    props = scan_tool["inputSchema"]["properties"]
    assert props["scan_access"]["default"] is True
    assert props["scan_business_logic"]["default"] is False


def test_mcp_business_logic_requires_authorized(monkeypatch):
    msg = _handle_scan({
        "url": "http://127.0.0.1:8080", "profile": "quick",
        "scan_business_logic": True,
    })
    assert "Refused" in msg

    # Scanner-list aliases are gated too.
    for alias in ("business_logic", "business", "logic", "access"):
        msg = _handle_scan({
            "url": "http://127.0.0.1:8080", "profile": "quick",
            "scanners": alias,
        })
        assert "Refused" in msg, alias

    captured = {}
    monkeypatch.setattr("app.worker.RipperWorker", _fake_worker_factory(captured))
    out = _handle_scan({
        "url": "http://127.0.0.1:8080", "profile": "quick",
        "scan_business_logic": True, "authorized": True,
    })
    assert "Refused" not in out
    assert captured["settings"].scan_business_logic is True
    assert captured["settings"].scan_access is True


def test_mcp_access_default_and_opt_out(monkeypatch):
    captured = {}
    monkeypatch.setattr("app.worker.RipperWorker", _fake_worker_factory(captured))

    # Default scan_access=True must not force authorization on quick profile
    # (worker skips it in quick unless explicitly listed).
    out = _handle_scan({"url": "http://127.0.0.1:8080", "profile": "quick"})
    assert "Refused" not in out
    assert captured["settings"].scan_access is True
    assert captured["settings"].scan_business_logic is False

    out = _handle_scan({
        "url": "http://127.0.0.1:8080", "profile": "quick",
        "scan_access": False,
    })
    assert "Refused" not in out
    assert captured["settings"].scan_access is False
