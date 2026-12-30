"""Round 10 lane 4: final integration audit guard.

Every specialist lane / scanner module must be reachable and consistently
named across CLI, MCP, scan-plan and report surfaces -- or be an explicit,
documented exception below.  This guard enumerates the scanner names the
code actually produces (AST scan, not a hand-maintained list) and checks
each surface against that set, so a new lane cannot silently land
unreachable (as ``api_security`` did: worker-dispatched and documented in
the README, but rejected by ``--scanners``, with no settings field, CLI
flag, MCP toggle, scan-plan family or specialist lane).

Intentional exceptions
----------------------
* ``GATED_SCANNERS`` (universal-simulation and live-redteam results) are
  not ``--scanners`` names: they are reachable only through their gated
  inputs (``--universal-input`` / ``--live-actions`` with authorization,
  allowlist and approval rails), never as a bare scanner selection.
  They still need a scan-plan family and a specialist lane so their
  findings are accounted and tagged like every other lane.
* Provided-data specialist inputs (local artifact paths) and live
  specialist targets are CLI-only inputs: MCP clients must not be able to
  point the server at arbitrary local files / live endpoints.  MCP
  instead enumerates the lanes (``list_specialist_lanes``), validates
  ``scanners`` against the same names as the CLI, and reports specialist
  coverage in scan output.
* HTML renders the specialist-coverage table only when at least one lane
  ran or was skipped (noise reduction); JSON always carries all lanes.
"""
from __future__ import annotations

import ast
import json
import pathlib
import re

APP = pathlib.Path(__file__).resolve().parent.parent / "app"

# Produced scanner names reachable only via gated inputs, not --scanners.
GATED_SCANNERS = {
    "c2_simulation", "evasion_testing", "network_posture",
    "redteam_post_exploitation",
    "live_c2", "live_cleanup", "live_credential_audit", "live_evasion",
    "live_lateral_ssh", "live_persistence", "live_privesc", "live_session",
    "chain_executor",  # gated: --chain-executor + allowlist/approval rails
}
# Non-scanner traffic sources recorded in the ledger / plan files.
LEDGER_SOURCES = {"crawler", "validator", "chains", "auth", "imported",
                  "zap", "external_tools"}


def produced_scanner_names() -> set:
    """Scanner names the code can emit: BaseScanner.name properties plus
    literal ``scanner_name=`` / ``ScanResult("name", ...)`` results."""
    names = set()
    for path in APP.rglob("*.py"):
        text = path.read_text(errors="ignore")
        names.update(re.findall(
            r'def name\(self\)[^:]*:\s*\n\s*return\s*["\']([\w\-]+)["\']', text))
        for m in re.finditer(
                r'scanner_name\s*=\s*["\']([\w\-]+)["\']'
                r'|ScanResult\(\s*["\']([\w\-]+)["\']', text):
            names.add(next(g for g in m.groups() if g))
    return names


def test_every_produced_scanner_is_cli_selectable_or_gated():
    from app.cli import _VALID_SCANNERS

    produced = produced_scanner_names()
    assert "api_security" in produced  # sanity: enumeration sees the lane
    unreachable = produced - set(_VALID_SCANNERS) - GATED_SCANNERS
    assert not unreachable, (
        f"scanners produced but not selectable via --scanners: "
        f"{sorted(unreachable)}")


def test_every_produced_scanner_has_scan_plan_family():
    from app.scan_plan import get_scanner_family

    other = sorted(n for n in produced_scanner_names()
                   if get_scanner_family(n) == "other")
    assert not other, f"scanners falling into scan-plan 'other': {other}"


def test_every_produced_scanner_belongs_to_a_specialist_lane():
    from app.specialists import default_registry

    registry = default_registry()
    unassigned = sorted(n for n in produced_scanner_names()
                        if registry.lane_for_scanner(n) is None)
    assert not unassigned, (
        f"scanners whose findings tag as lane 'unassigned': {unassigned}")


def test_api_security_wired_like_other_opt_in_scanners():
    """Regression: README promised --scanners api_security; CLI rejected it
    and no settings field / flag / MCP toggle existed."""
    import dataclasses

    from app.cli import _VALID_SCANNERS, build_parser
    from app.models import RipperSettings

    assert "api_security" in _VALID_SCANNERS
    assert "api" in _VALID_SCANNERS  # worker alias
    fields = {f.name for f in dataclasses.fields(RipperSettings)}
    assert "scan_api_security" in fields
    assert RipperSettings().to_dict()["scan_api_security"] is False
    flags = {opt for a in build_parser()._actions
             for opt in a.option_strings}
    assert "--api-security" in flags


def test_specialist_registry_surfaces_cli_mcp_scanplan_report():
    from app.cli import _VALID_SCANNERS, build_parser
    from app.mcp.server import TOOLS, process_request
    from app.models import ReconReport, ScanResult
    from app.report import generate_html_report, generate_json_report
    from app.scan_plan import get_scanner_family
    from app.specialist_registry import SPECIALIST_MODULES

    parser_flags = {opt for a in build_parser()._actions
                    for opt in a.option_strings if opt.startswith("--")}
    # MCP enumerates every lane (inputs themselves stay CLI-only, see
    # module docstring) via a real tools/call round-trip.
    assert "list_specialist_lanes" in {t["name"] for t in TOOLS}
    resp = process_request({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "list_specialist_lanes", "arguments": {}}})
    listing = resp["result"]["content"][0]["text"]
    report = ReconReport(
        url="https://example.test",
        scan_results=[ScanResult(scanner_name="database", findings=[])])
    data = json.loads(generate_json_report(report))
    html = generate_html_report(report)
    for m in SPECIALIST_MODULES:
        assert m.id in _VALID_SCANNERS, m.id
        assert all(f in parser_flags for f in m.cli_flags), m.id
        assert m.id in listing, f"{m.id} missing from MCP lane listing"
        assert get_scanner_family(m.id) != "other", m.id
        assert m.report_field in data, m.id
        # One lane ran, so the HTML coverage table lists every lane.
        assert f"<strong>{m.id}</strong>" in html, m.id
    assert data["specialist_coverage"]["summary"]["total"] == \
        len(SPECIALIST_MODULES)


def test_mcp_scan_schema_toggles_and_scanner_validation():
    from app.mcp.server import TOOLS, _handle_scan

    scan = next(t for t in TOOLS if t["name"] == "webripper_scan")
    props = scan["inputSchema"]["properties"]
    for toggle in ("scan_api_security", "scan_auth_session"):
        assert toggle in props, f"MCP schema missing {toggle}"
    # Unknown scanner names are refused, not silently filtered by worker.
    out = _handle_scan({"url": "https://example.test",
                        "scanners": "api_security,nope_scanner",
                        "authorized": True})
    assert "nope_scanner" in out and "Refused" in out or "Unknown" in out


def test_mcp_tools_all_dispatchable():
    """Every advertised MCP tool has a handler (no dead schema entries)."""
    from app.mcp.server import TOOLS, process_request

    for tool in TOOLS:
        resp = process_request({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": tool["name"], "arguments": {}}})
        text = resp["result"]["content"][0]["text"]
        assert "is not recognized" not in text, tool["name"]


def test_confidence_and_severity_normalized_consistently():
    """Lowercase/unknown confidence must not slip past == 'VERIFIED'
    checks elsewhere; severity strings already normalize in Finding."""
    from app.models import Finding, Severity

    f = Finding(severity="high", category="x", title="t", description="d",
                confidence="verified")
    assert f.severity is Severity.HIGH
    assert f.confidence == "VERIFIED"
    f.confidence = "likely"
    assert f.confidence == "LIKELY"
    f.confidence = "bogus-value"
    assert f.confidence == "POSSIBLE"
    # Normalizing at construction must not upgrade an explicit
    # non-proof tier to proof-gated.
    g = Finding(severity="HIGH", category="x", title="t", description="d",
                confidence="verified", tier="observed")
    assert g.confidence == "VERIFIED" and g.tier == "observed"


def test_no_provably_dead_private_helpers():
    """Private top-level helpers with zero references in app+tests are
    dead code; public helpers are API and exempt."""
    words = {}
    for base in (APP, APP.parent / "tests"):
        for path in base.rglob("*.py"):
            for w in re.findall(r"\b[A-Za-z_]\w+\b",
                                path.read_text(errors="ignore")):
                words[w] = words.get(w, 0) + 1
    dead = []
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(errors="ignore"))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)) \
                    and node.name.startswith("_") \
                    and not node.name.startswith("__") \
                    and words.get(node.name, 0) <= 1:
                dead.append(f"{path.relative_to(APP)}:{node.name}")
    assert not dead, f"provably dead private helpers: {dead}"
