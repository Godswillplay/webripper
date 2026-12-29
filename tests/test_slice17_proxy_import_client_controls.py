"""Slice 17: recording proxy/import, client discovery, noise, approvals."""
import asyncio
import json
import random
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.approvals import ApprovalGate, classify_action, parse_approval_policy
from app.client_discovery import analyze_client_code, analyze_source_map
from app.ledger import TrafficLedger
from app.models import FileResult, ReconReport, RipReport, RipperSettings
from app.noise import resolve_noise_profile
from app.recording_proxy import RecordingProxy
from app.scanners.client_discovery import ClientDiscoveryScanner
from app.traffic_import import import_har, import_raw_http, import_traffic_files

SECRET = "super-secret-value-12345"


def _har():
    return {"log": {"entries": [
        {
            "request": {
                "method": "POST",
                "url": f"http://127.0.0.1:8899/api/orders?token={SECRET}&page=2",
                "headers": [
                    {"name": "Authorization", "value": f"Bearer {SECRET}"},
                    {"name": "Cookie", "value": f"session={SECRET}"},
                    {"name": "Content-Type", "value": "application/json"},
                ],
                "cookies": [{"name": "session", "value": SECRET}],
                "postData": {"mimeType": "application/json",
                             "text": json.dumps({"item_id": 7, "qty": 1,
                                                 "note": SECRET})},
            },
            "response": {
                "status": 201,
                "headers": [{"name": "Set-Cookie", "value": f"s={SECRET}"},
                            {"name": "Content-Type", "value": "application/json"}],
                "content": {"mimeType": "application/json",
                            "text": json.dumps({"ok": True})},
            },
        },
        {
            "request": {
                "method": "POST", "url": "http://127.0.0.1:8899/checkout",
                "headers": [{"name": "Content-Type",
                             "value": "application/x-www-form-urlencoded"}],
                "postData": {"mimeType": "application/x-www-form-urlencoded",
                             "params": [{"name": "coupon", "value": SECRET},
                                        {"name": "qty", "value": "1"}]},
            },
            "response": {"status": 200, "headers": [],
                         "content": {"mimeType": "text/html", "text": "<p>ok</p>"}},
        },
    ]}}


def test_har_import_redacts_and_extracts_surface():
    surface = import_har(_har())
    blob = json.dumps(surface.to_dict())
    assert SECRET not in blob
    assert surface.summary()["exchanges"] == 2
    assert surface.summary()["auth_bearing_exchanges"] == 1
    first = surface.exchanges[0]
    assert first.auth_headers_present == ["Authorization", "Cookie"]
    assert first.cookie_names == ["session"]
    assert set(first.params) == {"token", "page", "item_id", "qty", "note"}
    assert "token=%5Bredacted%5D" in first.url or "token=[redacted]" in first.url
    assert surface.forms and surface.forms[0]["fields"][0]["name"] == "coupon"
    # Feeds discovery + ledger without secrets.
    rip = RipReport(url="http://127.0.0.1:8899")
    assert surface.merge_into_rip_report(rip) == 2
    assert SECRET not in json.dumps(rip.captured_requests)
    ledger = TrafficLedger()
    assert surface.record_into_ledger(ledger) == 2
    assert SECRET not in json.dumps(ledger.to_dict())


def test_raw_import_multiple_requests_and_paired_response():
    raw = (
        "GET /api/users?id=5 HTTP/1.1\r\nHost: 127.0.0.1:8899\r\n"
        f"Authorization: Bearer {SECRET}\r\n\r\n"
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
        '{"id": 5}\r\n'
        "POST /login HTTP/1.1\r\nHost: 127.0.0.1:8899\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 27\r\n\r\n"
        f"user=alice&password={SECRET[:6]}\r\n"
    )
    surface = import_raw_http(raw, default_scheme="http")
    assert SECRET not in json.dumps(surface.to_dict())
    assert len(surface.exchanges) == 2
    assert surface.exchanges[0].status == 200
    assert surface.exchanges[0].query_params == ["id"]
    assert surface.exchanges[1].form_fields == ["user", "password"]


def test_import_files_cli(tmp_path, capsys):
    from app.cli import run_cli
    har_path = tmp_path / "cap.har"
    har_path.write_text(json.dumps(_har()))
    out = tmp_path / "surface.json"
    assert run_cli(["import", str(har_path), "-o", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["summary"]["endpoints"] == 2
    assert SECRET not in out.read_text()
    assert "Imported Traffic Surface" in capsys.readouterr().out


class _Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"hello": "world"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", f"session={SECRET}")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_recording_proxy_forwards_and_redacts():
    origin = ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    origin_port = origin.server_address[1]

    async def run():
        proxy = RecordingProxy(port=0, max_requests=1)
        await proxy.start()
        try:
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", proxy.bound_port)
            writer.write((
                f"GET http://127.0.0.1:{origin_port}/api/data?q=1 HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{origin_port}\r\n"
                f"Authorization: Bearer {SECRET}\r\n"
                f"Cookie: session={SECRET}\r\n\r\n").encode())
            await writer.drain()
            response = await asyncio.wait_for(reader.read(), timeout=5)
            writer.close()
            await asyncio.wait_for(proxy._done.wait(), timeout=5)
            return proxy, response
        finally:
            await proxy.stop()

    try:
        proxy, response = asyncio.run(run())
    finally:
        origin.shutdown()
    assert b"200" in response.split(b"\r\n")[0]
    assert b"hello" in response
    blob = json.dumps(proxy.to_dict())
    assert SECRET not in blob
    assert proxy.surface.exchanges[0].status == 200
    assert proxy.surface.exchanges[0].auth_headers_present == [
        "Authorization", "Cookie"]
    assert proxy.ledger.summary()["total"] == 1


def test_proxy_refuses_non_loopback_without_opt_in():
    with pytest.raises(ValueError):
        RecordingProxy(host="0.0.0.0", port=0)
    RecordingProxy(host="0.0.0.0", port=0, allow_non_loopback=True)


JS = """
const routes = [{path: '/settings/profile'}, {path: '/admin/users/:id'}];
navigate('/checkout');
fetch('/api/orders?status=open', {method: 'POST',
  body: JSON.stringify({item_id: 1, qty: 2})});
axios.get('/api/me');
const q = gql`query GetUser { user { id } } mutation UpdateProfile { x }`;
const featureFlags = {new_checkout: true, 'beta-search': false};
if (isEnabled('dark_mode')) {}
const apiKey = "sk_live_1234567890abcdefghij";
const cfg = {client_secret: "another-secret-value-999"};
//# sourceMappingURL=app.js.map
"""


def test_client_discovery_extraction_redacts_keys():
    surface = analyze_client_code(JS, source="app.js")
    assert "/settings/profile" in surface.routes
    assert "/admin/users/:id" in surface.routes
    assert "/checkout" in surface.routes
    calls = {(c["method"], c["url"]): c for c in surface.api_calls}
    assert ("POST", "/api/orders?status=open") in calls
    assert set(calls[("POST", "/api/orders?status=open")]["params"]) >= {
        "status", "item_id", "qty"}
    assert ("GET", "/api/me") in calls
    ops = {(o["operation_type"], o["name"]) for o in surface.graphql_operations}
    assert ("query", "GetUser") in ops and ("mutation", "UpdateProfile") in ops
    assert {"new_checkout", "beta-search", "dark_mode"} <= set(surface.feature_flags)
    blob = json.dumps(surface.to_dict())
    assert "sk_live_1234567890abcdefghij" not in blob
    assert "another-secret-value-999" not in blob
    assert surface.hardcoded_keys
    assert all(k["redacted"] == "[redacted]" for k in surface.hardcoded_keys)
    assert surface.source_map_refs == ["app.js.map"]


def test_source_map_original_sources_and_page_routes():
    doc = {
        "version": 3,
        "sources": ["webpack://app/src/pages/settings/[tab].tsx",
                    "webpack://app/src/api.ts"],
        "sourcesContent": [
            "export default () => fetch('/api/settings');",
            "export const load = () => axios.post('/api/export', {format: 'csv'});",
        ],
        "mappings": "",
    }
    surface = analyze_source_map(doc, source="app.js.map")
    assert "/settings/:tab" in surface.routes
    urls = {c["url"] for c in surface.api_calls}
    assert "/api/settings" in urls and "/api/export" in urls


def test_client_scanner_feeds_endpoint_discovery(tmp_path):
    bundle = tmp_path / "app.js"
    bundle.write_text(JS)
    rip = RipReport(url="http://127.0.0.1:8899", files=[
        FileResult(url="http://127.0.0.1:8899/app.js", status=200,
                   local_path=str(bundle), content_type="application/javascript")])
    settings = RipperSettings(url="http://127.0.0.1:8899")
    result = ClientDiscoveryScanner(rip, settings).scan()
    recon = ReconReport(url=settings.url, rip_report=rip, scan_results=[result])
    from app.scanners.discovery import iter_discovered
    discovered = iter_discovered(recon, settings.url)
    paths = {d["path"] for d in discovered}
    assert "/api/orders" in paths and "/settings/profile" in paths
    key_findings = [f for f in result.findings
                    if "Hardcoded key" in f.title]
    assert key_findings
    assert "sk_live" not in json.dumps([f.to_dict() for f in result.findings])


def test_noise_profiles_never_loosen_operator_limits():
    quiet = RipperSettings(url="http://x", noise_profile="quiet", workers=9)
    assert quiet.delay >= 1.0 and quiet.workers == 1
    loud = RipperSettings(url="http://x", noise_profile="loud",
                          delay=0.25, workers=50)
    assert loud.delay == 0.25            # programme rate limit survives loud
    assert loud.workers == 20            # hard cap
    normal = RipperSettings(url="http://x", delay=0.25, workers=3)
    assert normal.delay == 0.25 and normal.workers == 3
    profile = resolve_noise_profile("quiet")
    rng = random.Random(7)
    for _ in range(50):
        assert profile.paced_delay(0.25, rng=rng) >= 1.0
    with pytest.raises(ValueError):
        resolve_noise_profile("silent")
    with pytest.raises(ValueError):
        RipperSettings(url="http://x", noise_profile="silent")


def test_ua_rotation_off_by_default():
    profile = resolve_noise_profile("normal")
    assert profile.user_agent_for(0) == profile.user_agent_for(1)
    rotating = resolve_noise_profile("normal", ua_rotation=True)
    assert rotating.user_agent_for(0) != rotating.user_agent_for(1)
    # Explicit configured UA always wins over rotation.
    assert rotating.user_agent_for(0, "MyAgent/1.0") == "MyAgent/1.0"


def test_approval_gate_policies_and_records():
    assert classify_action("secrets") == "passive"
    assert classify_action("vulns") == "active-probe"
    assert classify_action("business_logic") == "state-changing"
    assert classify_action("brand_new_scanner") == "active-probe"

    gate = ApprovalGate("state-changing=deny,active-probe=ask",
                        prompt_fn=lambda cls, name: True, decider="alice")
    assert gate.check("secrets") is True
    assert gate.check("vulns") is True
    assert gate.check("cors") is True       # cached ask answer
    assert gate.check("business_logic") is False
    data = gate.to_dict()
    assert data["summary"]["denied"] == 1
    assert data["summary"]["denied_actions"] == ["business_logic"]
    assert all(d["decider"] and d["at"] for d in data["decisions"])
    assert any(d["decider"] == "alice" for d in data["decisions"])

    # Ask without a prompt fails closed.
    headless = ApprovalGate("active-probe=ask")
    assert headless.check("vulns") is False
    assert headless.decisions[0]["decider"] == "non-interactive"

    with pytest.raises(ValueError):
        parse_approval_policy("everything=auto")
    with pytest.raises(ValueError):
        parse_approval_policy("passive=maybe")
    with pytest.raises(ValueError):
        RipperSettings(url="http://x", approval_policy="passive=maybe")


def test_cli_flags_parse():
    from app.cli import build_parser
    opts = build_parser().parse_args([
        "http://127.0.0.1:8899", "--noise", "quiet", "--ua-rotation",
        "--approval-policy", "state-changing=deny",
        "--import", "a.har", "--import", "b.txt"])
    assert opts.noise_profile == "quiet"
    assert opts.ua_rotation is True
    assert opts.import_files == ["a.har", "b.txt"]


def test_worker_gates_and_import_and_report(tmp_path):
    """Local fixture: deny active-probe, import surface, passive still runs."""
    origin = ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = origin.server_address[1]
    har_path = tmp_path / "cap.har"
    har = _har()
    har["log"]["entries"][0]["request"]["url"] = \
        f"http://127.0.0.1:{port}/api/orders?page=2"
    har_path.write_text(json.dumps(har))
    try:
        from app.worker import RipperWorker
        settings = RipperSettings(
            url=f"http://127.0.0.1:{port}",
            output_dir=str(tmp_path / "out"),
            profile="quick", depth=1, use_external_tools=False,
            enable_zap=False, dynamic_capture=False,
            active_scanners=["secrets", "client_discovery", "vulns"],
            approval_policy="active-probe=deny,state-changing=deny",
            approval_decider="tester",
            noise_profile="quiet",
            import_files=[str(har_path)],
        )
        worker = RipperWorker(settings)
        worker.run()
        report = worker.report
    finally:
        origin.shutdown()
    assert report is not None
    names = {sr.scanner_name for sr in report.scan_results}
    assert "vulns" not in names                    # denied class blocked
    assert report.noise_profile["name"] == "quiet"
    assert report.noise_profile["effective_workers"] == 1
    gates = report.approval_gates
    assert gates["summary"]["denied"] >= 1
    assert "vulns" in gates["summary"]["denied_actions"]
    assert report.imported_surface["summary"]["exchanges"] == 2
    assert SECRET not in json.dumps(report.to_dict(), default=str)
    from app.report import generate_html_report, generate_json_report
    assert "Run Controls" in generate_html_report(report)
    assert json.loads(generate_json_report(report))["approval_gates"]
