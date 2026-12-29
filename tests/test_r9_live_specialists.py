"""Round 9 lane 1: authorized live checks for cloud/mobile/container.

All transports are fakes or a localhost fixture; nothing here contacts a
real external target.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.approvals import ApprovalGate, classify_action
from app.live_specialists import LiveCheckContext, LiveResponse
from app.models import RipperSettings, RipReport


def ctx(**kw):
    kw.setdefault("authorized", True)
    kw.setdefault("allowlist", "127.0.0.1,localhost,lab.example.com")
    kw.setdefault("execute", True)
    return LiveCheckContext(**kw)


class FakeTransport:
    def __init__(self, routes):
        self.routes = routes  # path -> (status, headers, body) | callable
        self.calls = []

    def __call__(self, method, url, headers, timeout, max_bytes):
        self.calls.append((method, url, dict(headers)))
        from urllib.parse import urlparse
        path = urlparse(url).path
        route = self.routes.get(path, (404, {}, b"not found"))
        if callable(route):
            route = route(url)
        status, hdrs, body = route
        if isinstance(body, str):
            body = body.encode()
        return LiveResponse(status=status, headers=hdrs, body=body[:max_bytes],
                            url=url)


# ---------------------------------------------------------------- rails

def test_live_actions_classified_active_probe_offline_stays_passive():
    assert classify_action("live_cloud") == "active-probe"
    assert classify_action("live_mobile") == "active-probe"
    assert classify_action("live_container_k8s") == "active-probe"
    assert classify_action("cloud") == "passive"
    assert classify_action("cloud_posture") == "passive"
    assert classify_action("mobile") == "passive"
    assert classify_action("container_k8s") == "passive"


def test_dry_run_is_default_and_makes_no_requests():
    from app.cloud import analyze_cloud_live
    fake = FakeTransport({"/bucket": (200, {}, "<ListBucketResult/>")})
    result = analyze_cloud_live(
        ["http://127.0.0.1:9000/bucket"],
        ctx=ctx(execute=False), transport=fake)
    assert fake.calls == []
    assert result.findings == []
    live = result.metadata["live"]
    assert live["dry_run"] is True and live["executed"] is False
    assert live["planned_requests"] == ["GET http://127.0.0.1:9000/bucket"]
    assert live["requests_made"] == 0


@pytest.mark.parametrize("overrides,match", [
    ({"authorized": False}, "authorized"),
    ({"allowlist": ""}, "allowlist"),
    ({"allowlist": "other.example.com"}, "not in allowlist"),
    ({"approval_gate": ApprovalGate("active-probe=deny")}, "approval"),
    ({"approval_gate": ApprovalGate("active-probe=ask")}, "approval"),
])
def test_live_rails_fail_closed(overrides, match):
    from app.cloud import analyze_cloud_live
    fake = FakeTransport({"/bucket": (200, {}, "x")})
    with pytest.raises(PermissionError, match=match):
        analyze_cloud_live(["http://127.0.0.1:9000/bucket"],
                           ctx=ctx(**overrides), transport=fake)
    assert fake.calls == []


def test_kill_switch_blocks_before_any_request():
    from app.cloud import analyze_cloud_live
    from app.universal import KillSwitch, KillSwitchEngaged
    fake = FakeTransport({"/bucket": (200, {}, "x")})
    with pytest.raises(KillSwitchEngaged):
        analyze_cloud_live(["http://127.0.0.1:9000/bucket"],
                           ctx=ctx(kill_switch=KillSwitch(engaged=True)),
                           transport=fake)
    assert fake.calls == []


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://user:pass@127.0.0.1:9000/bucket",
    "http://127.0.0.1:9000/bucket?sig=secretvalue",
    "ftp://127.0.0.1/bucket",
    "http://100.100.100.200/latest/meta-data/",
])
def test_dangerous_or_credentialed_targets_rejected(url):
    from app.cloud import analyze_cloud_live
    fake = FakeTransport({})
    with pytest.raises((PermissionError, ValueError)):
        analyze_cloud_live([url], ctx=ctx(
            allowlist="127.0.0.1,169.254.169.254,metadata.google.internal,"
                      "100.100.100.200"), transport=fake)
    assert fake.calls == []


def test_redirect_off_allowlist_is_not_followed():
    from app.cloud import analyze_cloud_live
    fake = FakeTransport({
        "/bucket": (302, {"Location": "http://evil.example.net/x"}, b""),
    })
    result = analyze_cloud_live(["http://127.0.0.1:9000/bucket"],
                                ctx=ctx(), transport=fake)
    assert len(fake.calls) == 1
    assert any("redirect" in e for e in result.metadata["live"]["errors"])


def test_request_budget_bounds_lane():
    from app.container_k8s import analyze_container_live
    fake = FakeTransport({})
    result = analyze_container_live(
        ["http://127.0.0.1:2375", "http://127.0.0.1:6443"],
        ctx=ctx(max_requests=3), transport=fake)
    assert len(fake.calls) == 3
    assert result.metadata["live"]["requests_made"] == 3
    assert any("budget" in e for e in result.metadata["live"]["errors"])


def test_audit_log_records_lane_decisions():
    from app.cloud import analyze_cloud_live
    c = ctx()
    fake = FakeTransport({"/bucket": (403, {}, "denied")})
    analyze_cloud_live(["http://127.0.0.1:9000/bucket"], ctx=c,
                       transport=fake)
    actions = [e["action"] for e in c.audit.entries]
    assert "live_cloud" in actions
    assert any(e["decision"] == "executed" for e in c.audit.entries)


# ---------------------------------------------------------------- cloud

def test_cloud_public_listing_finding_without_body_leak():
    from app.cloud import analyze_cloud_live
    body = ("<ListBucketResult><Contents><Key>secret-name.txt</Key>"
            "</Contents></ListBucketResult>")
    fake = FakeTransport({"/bucket": (200, {"x-amz-request-id": "1"}, body)})
    result = analyze_cloud_live(["http://127.0.0.1:9000/bucket"],
                                ctx=ctx(), transport=fake)
    titles = [f.title for f in result.findings]
    assert any("listing" in t.lower() for t in titles)
    blob = json.dumps([f.to_dict() for f in result.findings])
    assert "secret-name.txt" not in blob
    assert result.findings[0].metadata["live"] is True
    assert result.findings[0].tier == "observed"


def test_cloud_403_is_observation_not_finding():
    from app.cloud import analyze_cloud_live
    fake = FakeTransport({"/bucket": (403, {"x-amz-request-id": "1"}, "no")})
    result = analyze_cloud_live(["http://127.0.0.1:9000/bucket"],
                                ctx=ctx(), transport=fake)
    assert result.findings == []
    assert result.metadata["live"]["checks"][0]["status"] == 403


# ---------------------------------------------------------------- mobile

def test_mobile_applink_files_validated_live():
    from app.mobile import analyze_mobile_live
    assetlinks = json.dumps([{
        "relation": ["delegate_permission/common.handle_all_urls"],
        "target": {"namespace": "android_app",
                   "package_name": "com.example.app"}}])  # no fingerprints
    aasa = json.dumps({"applinks": {"details": [
        {"appID": "TEAMID.com.example.app", "paths": ["*"]}]}})
    fake = FakeTransport({
        "/.well-known/assetlinks.json":
            (200, {"Content-Type": "application/json"}, assetlinks),
        "/.well-known/apple-app-site-association":
            (200, {"Content-Type": "application/json"}, aasa),
    })
    result = analyze_mobile_live(["https://lab.example.com"],
                                 ctx=ctx(), transport=fake)
    ids = {f.metadata.get("check_id") for f in result.findings}
    assert "mobile.live.assetlinks_no_fingerprint" in ids
    assert "mobile.live.aasa_broad_paths" in ids
    assert {c[0] for c in fake.calls} == {"GET"}


def test_mobile_missing_applink_files_and_cleartext():
    from app.mobile import analyze_mobile_live
    fake = FakeTransport({})  # 404 everywhere
    result = analyze_mobile_live(["http://127.0.0.1:8080"],
                                 ctx=ctx(), transport=fake)
    ids = {f.metadata.get("check_id") for f in result.findings}
    assert "mobile.live.applink_files_missing" in ids
    assert "mobile.live.cleartext" in ids


def test_mobile_spa_fallback_is_not_valid_assetlinks():
    from app.mobile import analyze_mobile_live
    fake = FakeTransport({
        "/.well-known/assetlinks.json":
            (200, {"Content-Type": "text/html"}, "<html>app</html>"),
        "/.well-known/apple-app-site-association":
            (200, {"Content-Type": "text/html"}, "<html>app</html>"),
    })
    result = analyze_mobile_live(["https://lab.example.com"],
                                 ctx=ctx(), transport=fake)
    ids = {f.metadata.get("check_id") for f in result.findings}
    assert "mobile.live.assetlinks_invalid" in ids
    assert "mobile.live.aasa_invalid" in ids


# ------------------------------------------------------------- container

def test_container_anonymous_docker_and_registry():
    from app.container_k8s import analyze_container_live
    fake = FakeTransport({
        "/containers/json": (200, {"Content-Type": "application/json"},
                             json.dumps([{"Id": "abc", "Names": ["/db"]}])),
        "/v2/_catalog": (200, {"Content-Type": "application/json"},
                         json.dumps({"repositories": ["secret/image"]})),
        "/version": (200, {"Content-Type": "application/json"},
                     json.dumps({"ApiVersion": "1.43", "Version": "24.0"})),
    })
    result = analyze_container_live(["http://127.0.0.1:2375"],
                                    ctx=ctx(), transport=fake)
    ids = {f.metadata.get("check_id") for f in result.findings}
    assert "container.live.docker_containers_anonymous" in ids
    assert "container.live.registry_catalog_anonymous" in ids
    assert "container.live.version_anonymous" in ids
    blob = json.dumps([f.to_dict() for f in result.findings])
    assert "secret/image" not in blob and "/db" not in blob
    # read-only: only GET, and never secret/exec endpoints
    assert {c[0] for c in fake.calls} == {"GET"}
    assert not any("secret" in c[1] or "exec" in c[1] for c in fake.calls)


def test_container_soft404_html_no_false_positives():
    from app.container_k8s import analyze_container_live
    fake = FakeTransport({})  # overridden below: 200 HTML for everything
    fake.routes = {p: (200, {"Content-Type": "text/html"}, "<html>hi</html>")
                   for p in ("/version", "/api", "/healthz", "/v2/",
                             "/v2/_catalog", "/containers/json", "/pods",
                             "/metrics")}
    result = analyze_container_live(["http://127.0.0.1:8080"],
                                    ctx=ctx(), transport=fake)
    assert result.findings == []


def test_container_kubelet_pods_anonymous():
    from app.container_k8s import analyze_container_live
    fake = FakeTransport({
        "/pods": (200, {"Content-Type": "application/json"},
                  json.dumps({"kind": "PodList", "items": [{}, {}]})),
    })
    result = analyze_container_live(["https://127.0.0.1:10250"],
                                    ctx=ctx(), transport=fake)
    ids = {f.metadata.get("check_id") for f in result.findings}
    assert "container.live.kubelet_pods_anonymous" in ids


# ------------------------------------------------- scanner / CLI wiring

def test_scanners_merge_live_and_record_denial_without_crashing():
    from app.cloud import CloudScanner
    settings = RipperSettings(
        url="", live_cloud_targets=["http://127.0.0.1:9000/bucket"],
        authorized=False, live_allowlist="127.0.0.1", live_execute=True)
    result = CloudScanner(RipReport(url=""), settings).scan()
    assert result.metadata["enabled"] is True
    assert result.metadata["live"]["denied"]
    assert result.findings == []


def test_settings_serialize_live_targets_redacted():
    settings = RipperSettings(
        url="", live_cloud_targets=["http://127.0.0.1:9000/b?sig=x"],
        live_mobile_targets=["https://lab.example.com"],
        live_container_targets=["http://127.0.0.1:2375"])
    data = settings.to_dict()
    assert "sig=x" not in json.dumps(data)
    assert data["live_mobile_targets"] == ["https://lab.example.com"]
    assert data["live_container_targets"] == ["http://127.0.0.1:2375"]


def test_cli_live_specialist_flags_parse_and_validate():
    from app.cli import build_parser, _validate_root_opts
    opts = build_parser().parse_args([
        "--live-cloud-target", "http://127.0.0.1:9000/bucket",
        "--live-mobile-target", "https://lab.example.com",
        "--live-container-target", "http://127.0.0.1:2375",
        "--authorized", "--live-allowlist", "127.0.0.1,lab.example.com"])
    assert opts.live_cloud_targets == ["http://127.0.0.1:9000/bucket"]
    assert _validate_root_opts(opts) == []
    bad = build_parser().parse_args([
        "--live-cloud-target", "http://169.254.169.254/latest/meta-data/",
        "--authorized", "--live-allowlist", "169.254.169.254"])
    assert _validate_root_opts(bad)


def test_cli_live_only_run_dry_run_report(tmp_path):
    from app.cli import run_cli as main
    out = tmp_path / "report.json"
    rc = main(["--live-container-target", "http://127.0.0.1:2375",
               "--authorized", "--live-allowlist", "127.0.0.1",
               "--json", str(out), "--quiet"])
    assert rc == 0
    data = json.loads(out.read_text())
    section = data["container_k8s"]
    assert section["live"]["dry_run"] is True
    assert section["live"]["requests_made"] == 0
    assert section["live"]["planned_requests"]


def test_localhost_fixture_end_to_end_cloud():
    from app.cloud import analyze_cloud_live

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<ListBucketResult><Contents/></ListBucketResult>"
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/bucket"
        result = analyze_cloud_live([url], ctx=ctx())  # real transport
    finally:
        server.shutdown()
    assert any("listing" in f.title.lower() for f in result.findings)
    assert result.metadata["live"]["requests_made"] == 1


def test_cli_live_report_carries_approval_decisions(tmp_path):
    from app.cli import run_cli
    out = tmp_path / "report.json"
    rc = run_cli(["--live-cloud-target", "http://127.0.0.1:9000/bucket",
                  "--authorized", "--live-allowlist", "127.0.0.1",
                  "--approval-policy", "active-probe=deny",
                  "--json", str(out), "--quiet"])
    assert rc == 0
    data = json.loads(out.read_text())
    assert data["cloud"]["live"]["denied"]
    decisions = data["approval_gates"]["decisions"]
    assert any(d["action"] == "live_cloud" and d["decision"] == "denied"
               for d in decisions)


def test_resolved_metadata_ip_blocked_for_default_transport(monkeypatch):
    import socket as socket_mod
    from app import live_specialists
    from app.cloud import analyze_cloud_live
    monkeypatch.setattr(
        socket_mod, "getaddrinfo",
        lambda *a, **k: [(socket_mod.AF_INET, socket_mod.SOCK_STREAM, 6,
                          "", ("169.254.169.254", 80))])
    result = analyze_cloud_live(["http://lab.example.com/bucket"],
                                ctx=ctx())  # default transport
    assert result.metadata["live"]["requests_made"] == 0
    assert any("metadata" in e or "link-local" in e
               for e in result.metadata["live"]["errors"])
