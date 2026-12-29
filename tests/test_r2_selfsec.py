"""Round-2 self-security regression tests: WebRipper must not be exploitable
by target-controlled data or leak operator credentials into its own output."""

import csv
import io
import json

import pytest

from app.models import Finding, ReconReport, RipReport, RipperSettings, Severity


# ---------------------------------------------------------------------------
# 1. Operator credentials must not leak into serialized settings / reports
# ---------------------------------------------------------------------------

def _secret_settings() -> RipperSettings:
    return RipperSettings(
        url="http://operator:s3cr3t-pw@example.com/app?token=abc123",
        proxy="http://proxyuser:proxypass@127.0.0.1:8080",
        auth_cookie="session=COOKIESECRET",
        auth_token="TOKENSECRET",
        custom_cookies="pref=1; session=CUSTOMCOOKIESECRET",
        custom_headers={"Authorization": "Bearer HEADERSECRET",
                        "X-Api-Key": "APIKEYSECRET", "X-Custom": "visible"},
        identity_a_cookie="session=IDENTASECRET",
        identity_a_token="IDENTATOKEN",
        identity_b_cookie="session=IDENTBSECRET",
        identity_b_token="IDENTBTOKEN",
        multi_targets=["https://user:multipass@other.example.com/"],
    )


def test_settings_to_dict_redacts_credentials():
    blob = json.dumps(_secret_settings().to_dict())
    for secret in ("s3cr3t-pw", "abc123", "proxypass", "COOKIESECRET",
                   "TOKENSECRET", "CUSTOMCOOKIESECRET", "HEADERSECRET",
                   "APIKEYSECRET", "IDENTASECRET", "IDENTATOKEN",
                   "IDENTBSECRET", "IDENTBTOKEN", "multipass"):
        assert secret not in blob, f"{secret} leaked into settings dict"
    # Non-secret config stays visible for report usefulness.
    assert "example.com" in blob
    assert "visible" in blob


def test_report_to_dict_redacts_target_userinfo():
    report = ReconReport(
        url="http://operator:s3cr3t-pw@example.com/",
        settings=_secret_settings().to_dict(),
        rip_report=RipReport(url="http://operator:s3cr3t-pw@example.com/"),
    )
    blob = report.to_json()
    assert "s3cr3t-pw" not in blob
    assert "COOKIESECRET" not in blob


def test_sanitize_path_strips_userinfo():
    from app.ripper import _sanitize_path
    path = _sanitize_path("http://operator:s3cr3t-pw@example.com/admin", "/tmp/out")
    assert "s3cr3t-pw" not in path
    assert "operator" not in path
    assert "example.com" in path


def test_history_save_scan_redacts_target_userinfo(tmp_path, monkeypatch):
    import app.history as history
    monkeypatch.setattr(history, "_get_history_dir", lambda: str(tmp_path))
    path = history.save_scan([], "http://operator:s3cr3t-pw@example.com/")
    assert "s3cr3t-pw" not in open(path, encoding="utf-8").read()


# ---------------------------------------------------------------------------
# 2. CSV formula injection from target-controlled finding fields
# ---------------------------------------------------------------------------

def test_csv_export_neutralizes_formula_cells():
    from app.renderers import render_csv
    finding = Finding(
        severity=Severity.HIGH, category="xss",
        title='=HYPERLINK("http://evil.example","click")',
        description="+2+2", evidence="@SUM(1+1)", remediation="-2+2",
        url="https://example.com/", confidence="POSSIBLE",
    )
    rows = list(csv.DictReader(io.StringIO(render_csv([finding]))))
    assert rows, "expected one CSV row"
    for field in ("title", "description", "evidence", "remediation"):
        cell = rows[0][field]
        assert not cell.startswith(("=", "+", "-", "@")), (field, cell)


# ---------------------------------------------------------------------------
# 3. AI tool runner: glued / alternate dangerous flags must be blocked
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("tool,args", [
    ("nmap", ["-oX/tmp/pwn.xml", "example.com"]),
    ("nmap", ["-iL/etc/passwd"]),
    ("nmap", ["--script-args-file=/etc/passwd", "example.com"]),
    ("sqlmap", ["-u", "https://example.com/?id=1", "--os-cmd=id"]),
    ("sqlmap", ["-u", "https://example.com/?id=1", "--eval=__import__('os')"]),
    ("nuclei", ["-u", "https://example.com", "-o", "/tmp/pwn.txt"]),
    ("nuclei", ["-u", "https://example.com", "-code"]),
    ("httpx", ["-u", "https://example.com", "-o/tmp/pwn.txt"]),
])
def test_ai_tool_runner_blocks_dangerous_flag_forms(tmp_path, tool, args):
    from app.ai.tools import AgentToolbox
    toolbox = AgentToolbox(str(tmp_path))
    # Even if the binary is absent, the flag check must fire first / the
    # command must never execute. Blocked => explicit dangerous-flag error.
    result = toolbox._tool_run_security_tool(tool, args)
    assert "Dangerous flag" in result, result


# ---------------------------------------------------------------------------
# 4. AI probe / inspect / MCP: cloud-metadata SSRF bypasses
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://2852039166/latest/meta-data/",          # decimal 169.254.169.254
    "http://0xa9fea9fe/latest/meta-data/",          # hex form
    "http://0251.0376.0251.0376/latest/meta-data/",  # octal form
    "http://metadata.google.internal./",            # trailing dot
    "http://169.254.169.254./latest/meta-data/",
    "http://[fd00:ec2::254]/latest/meta-data/",
    "file:///etc/passwd",
])
def test_ai_http_url_validation_blocks_metadata_bypasses(url):
    from app.ai.tools import AgentToolbox
    assert AgentToolbox._validate_http_url(url) is not None


def test_ai_inspect_page_rejects_non_http_and_metadata(tmp_path):
    from app.ai.tools import AgentToolbox
    toolbox = AgentToolbox(str(tmp_path))
    for url in ("file:///etc/passwd", "http://2852039166/latest/meta-data/"):
        result = toolbox._tool_inspect_web_page(url)
        assert "Error" in result, result


def test_mcp_target_validation_blocks_metadata_bypasses():
    from app.mcp.server import _validate_http_target
    assert _validate_http_target("http://2852039166/") is not None
    assert _validate_http_target("http://metadata.google.internal./") is not None
    assert _validate_http_target("https://example.com/") is None


# ---------------------------------------------------------------------------
# 5. GitHub tool installer: asset-name traversal + download URL restriction
# ---------------------------------------------------------------------------

def test_installer_asset_name_and_url_validation():
    from app.tools.installer import _safe_asset_name, _is_allowed_download_url
    assert _safe_asset_name("../../evil_windows_amd64.zip") == "evil_windows_amd64.zip"
    assert _safe_asset_name("..\\..\\evil.zip") == "evil.zip"
    assert _safe_asset_name("nuclei_3.0_linux_amd64.zip") == "nuclei_3.0_linux_amd64.zip"
    assert _is_allowed_download_url(
        "https://github.com/projectdiscovery/nuclei/releases/download/v3/nuclei.zip")
    assert _is_allowed_download_url(
        "https://objects.githubusercontent.com/github-production-release-asset/x")
    assert not _is_allowed_download_url("http://169.254.169.254/latest/meta-data/")
    assert not _is_allowed_download_url("https://evil.example.com/nuclei.zip")
    assert not _is_allowed_download_url("file:///etc/passwd")


# ---------------------------------------------------------------------------
# 6. Endpoints scope check: scheme case / protocol-relative must not bypass
# ---------------------------------------------------------------------------

def test_endpoints_scope_check_case_and_protocol_relative():
    from app.scanners.endpoints import EndpointScanner
    settings = RipperSettings(url="https://example.com/", same_origin_only=True)
    scanner = EndpointScanner(RipReport(url=settings.url), settings)
    assert scanner._is_in_scope_url("https://example.com/api") is True
    assert scanner._is_in_scope_url("/api/users") is True
    assert scanner._is_in_scope_url("HTTP://evil.example.net/api") is False
    assert scanner._is_in_scope_url("//evil.example.net/api") is False
    assert scanner._is_in_scope_url("https://evil.example.net/api") is False


# ---------------------------------------------------------------------------
# 7. External-tool positional argument injection via dash-prefixed host
# ---------------------------------------------------------------------------

def test_nmap_and_sslscan_reject_dash_host(tmp_path, monkeypatch):
    import app.tools.runner as runner
    calls = []
    monkeypatch.setattr(runner, "_find", lambda name: "/bin/true")
    monkeypatch.setattr(runner.subprocess, "run",
                        lambda *a, **k: calls.append(a) or None)
    assert runner.run_nmap("http://-oX/tmp/pwn", str(tmp_path)) == []
    assert runner.run_sslscan("http://--xml=/tmp/pwn", str(tmp_path)) == []
    assert calls == [], f"tool executed with injected args: {calls}"
