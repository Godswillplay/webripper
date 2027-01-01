"""
Comprehensive regression tests for Domain E Pass 1 fixes:
- app/tools/zap.py (zap.bat -Xmx512m env vs cmd, process tree kill, custom host, version)
- app/tools/runner.py (scheme preservation, subfinder/httpx wrappers, sqlmap quoting, run_zap 8091, nikto/nmap/nuclei fixes)
- app/tools/installer.py, base.py, detector.py (Zip symlink rejection, nested sqlmap layout, darwin/sslscan patterns)
- app/tools/burp.py (typing.Any hint, binary LF PEM write, corrupt DER rejection, context manager env restore)
- benchmarks/runner.py (compute_metrics, --live testbed suite, --format markdown/json CLI)
"""

from __future__ import annotations

import io
import json
import os
import platform
import stat
import subprocess
import typing
import zipfile
from pathlib import Path
from typing import Any, Dict
from unittest.mock import MagicMock, patch

import pytest

from app.models import Confidence, Finding, Severity
from app.tools.base import _extract_zip
from app.tools.burp import BurpManager
from app.tools.detector import _find_tool
from app.tools.installer import _get_github_asset_pattern, _safe_extract_zip
from app.tools.runner import (
    _parse_nmap_xml,
    generate_sqlmap_commands,
    gobuster_command,
    httpx_command,
    nikto_command,
    nmap_command,
    nuclei_command,
    run_all_tools,
    run_httpx,
    run_nikto,
    run_nuclei,
    run_subfinder,
    run_zap,
    sslscan_command,
    subfinder_command,
)
from app.tools.zap import ZAPManager
from benchmarks.runner import (
    BenchmarkRunner,
    compute_metrics,
    main as bench_main,
    run_benchmarks,
)


# ---------------------------------------------------------------------------
# 1. ZAPManager fixes (zap.bat -Xmx512m, tree kill, host, version)
# ---------------------------------------------------------------------------


class TestZAPBatchAndTreeKill:
    def test_start_daemon_bat_omits_xmx_from_cmd_and_sets_env(self, tmp_path, monkeypatch):
        bat = tmp_path / "zap.bat"
        bat.write_text("@echo off\n", encoding="utf-8")

        mgr = ZAPManager(host="127.0.0.2", port=8090)
        mgr.tools_dir = tmp_path
        monkeypatch.setattr(mgr, "find_zap_binary", lambda: str(bat))
        monkeypatch.setattr(mgr, "probe_zap", MagicMock(side_effect=[(False, False), (True, True)]))
        monkeypatch.setattr("app.tools.zap.platform.system", lambda: "Windows")

        captured: Dict[str, Any] = {}

        class FakeProc:
            pid = 42424

            def poll(self):
                return None

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["env"] = kwargs.get("env", {})
            captured["kwargs"] = kwargs
            return FakeProc()

        with patch("app.tools.zap.subprocess.Popen", side_effect=fake_popen):
            assert mgr.start_daemon(timeout=2.0) is True

        cmd = captured["cmd"]
        # zap.bat must be invoked via cmd.exe /c on Windows and NOT pass -Xmx512m as ZAP CLI arg
        assert cmd[0].lower().endswith("cmd.exe")
        assert cmd[1] == "/c"
        assert cmd[2] == str(bat)
        assert "-Xmx512m" not in cmd
        assert "-host" in cmd and "127.0.0.2" in cmd

        env = captured["env"]
        assert env.get("jvmopts") == "-Xmx512m"
        assert env.get("JAVA_OPTS") == "-Xmx512m"
        assert env.get("_JAVA_OPTIONS") == "-Xmx512m"
        assert mgr.proxy_url == "http://127.0.0.2:8090"

    def test_stop_daemon_kills_process_tree_on_timeout_windows(self, monkeypatch):
        mgr = ZAPManager(port=8090)
        mgr._owns_daemon = True

        fake_proc = MagicMock()
        fake_proc.pid = 98765
        # First wait times out, second wait inside _kill_process_tree succeeds
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired("zap", 1.0), 0]
        mgr._process = fake_proc

        monkeypatch.setattr(mgr, "_call_api", MagicMock(return_value={}))
        monkeypatch.setattr("app.tools.zap.platform.system", lambda: "Windows")

        run_calls = []

        def fake_run(cmd, **kwargs):
            run_calls.append(cmd)
            return MagicMock(returncode=0)

        with patch("app.tools.zap.subprocess.run", side_effect=fake_run):
            mgr.stop_daemon(timeout=1.0)

        assert any(
            c[:4] == ["taskkill", "/F", "/T", "/PID"] and c[4] == "98765"
            for c in run_calls
        )
        assert mgr._process is None
        assert mgr._owns_daemon is False

    def test_detect_zap_includes_version_key(self, tmp_path, monkeypatch):
        zap_sh = tmp_path / "zap.sh"
        zap_sh.write_text("#!/bin/sh\necho 2.15.0\n", encoding="utf-8")
        mgr = ZAPManager()
        mgr.tools_dir = tmp_path
        monkeypatch.setattr(mgr, "find_zap_binary", lambda: str(zap_sh))
        monkeypatch.setattr(mgr, "is_proxy_running", lambda timeout=0.5: False)

        info = mgr.detect_zap()
        assert info["installed"] is True
        assert info["path"] == str(zap_sh)
        assert "version" in info


# ---------------------------------------------------------------------------
# 2. runner.py fixes (scheme preservation, httpx, subfinder, sqlmap, zap, etc.)
# ---------------------------------------------------------------------------


class TestRunnerFixes:
    def test_scheme_preservation_across_commands(self):
        assert gobuster_command("http://127.0.0.1:8080/app").startswith("gobuster dir -u http://127.0.0.1:8080/app")
        assert gobuster_command("example.com").startswith("gobuster dir -u https://example.com")
        assert nuclei_command("http://127.0.0.1:8080").startswith("nuclei -u http://127.0.0.1:8080")
        assert nikto_command("http://127.0.0.1:8080") == "nikto -h http://127.0.0.1:8080"
        assert httpx_command("http://127.0.0.1:8080").startswith("httpx -u http://127.0.0.1:8080")
        assert sslscan_command("https://example.com:8443/login") == "sslscan example.com:8443"
        assert sslscan_command("https://[::1]:8443/path") == "sslscan -6 [::1]:8443"
        assert nmap_command("https://[::1]:8443/path") == "nmap -6 -sV -sC -T4 -p 8443 ::1"
        assert subfinder_command("https://app.example.com:8443/v1") == "subfinder -d app.example.com -silent"

    def test_run_subfinder_parses_jsonl_and_skips_ip(self, tmp_path):
        # 1. Skips IP targets cleanly
        with patch("app.tools.runner._find", return_value="/usr/bin/subfinder"), \
             patch("app.tools.runner.subprocess.run") as mock_run:
            res_ip = run_subfinder("http://127.0.0.1:8080", str(tmp_path))
            assert res_ip == []
            mock_run.assert_not_called()

        # 2. Parses JSONL subdomains cleanly
        def fake_subfinder(cmd, **kwargs):
            out_idx = cmd.index("-o") + 1
            out_path = Path(cmd[out_idx])
            out_path.write_text(
                '{"host":"api.example.com","source":"crtsh"}\n'
                '{"host":"api.example.com","source":"otx"}\n'
                '{"host":"dev.example.com","source":"dnsdumpster"}\n',
                encoding="utf-8",
            )
            return MagicMock(returncode=0)

        with patch("app.tools.runner._find", return_value="/usr/bin/subfinder"), \
             patch("app.tools.runner.subprocess.run", side_effect=fake_subfinder):
            findings = run_subfinder("https://example.com/path", str(tmp_path))

        assert len(findings) == 2
        assert all(f.category == "subfinder" for f in findings)
        assert {f.metadata["subdomain"] for f in findings} == {"api.example.com", "dev.example.com"}

    def test_run_httpx_parses_jsonl_preserving_http_scheme(self, tmp_path):
        captured_cmds = []

        def fake_httpx(cmd, **kwargs):
            captured_cmds.append(cmd)
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_text(
                json.dumps({
                    "url": "http://127.0.0.1:8080",
                    "status_code": 200,
                    "title": "Test App",
                    "webserver": "nginx",
                    "tech": ["Express", "Node.js"],
                }) + "\n",
                encoding="utf-8",
            )
            return MagicMock(returncode=0)

        with patch("app.tools.runner._find", return_value="/usr/bin/httpx"), \
             patch("app.tools.runner.subprocess.run", side_effect=fake_httpx):
            findings = run_httpx("http://127.0.0.1:8080", str(tmp_path))

        assert captured_cmds[0][2] == "http://127.0.0.1:8080"
        assert len(findings) == 1
        assert findings[0].category == "httpx"
        assert findings[0].metadata["status_code"] == 200
        assert findings[0].metadata["tech"] == ["Express", "Node.js"]

    def test_generate_sqlmap_commands_safe_quoting(self):
        evil_ep = 'https://target.test/search?q=1" && calc.exe #$(whoami)\r\n'
        evil_form = {
            "action": 'https://target.test/login";rm -rf /',
            "method": "POST",
            "params": "user=a&pass='`id`",
        }
        cmds = generate_sqlmap_commands([evil_ep], forms=[evil_form])
        assert len(cmds) == 2
        # Newlines/CR stripped and shlex-quoted (no unescaped double quotes breaking out)
        for cmd in cmds:
            assert "\n" not in cmd
            assert "\r" not in cmd
            assert cmd.startswith("sqlmap -u ")
        assert "--data=" in cmds[1]

    def test_run_zap_probes_fallback_port_8091_and_enforces_confidence(self, tmp_path):
        mgr_8090 = MagicMock()
        mgr_8090.detect_zap.return_value = {"installed": True, "path": "zap.sh"}
        mgr_8090.is_proxy_running.return_value = False

        mgr_8091 = MagicMock()
        mgr_8091.is_proxy_running.return_value = True
        mgr_8091.get_alerts.return_value = [
            Finding(
                severity=Severity.HIGH,
                category="zap",
                title="SQLi",
                description="test",
                confidence="VERIFIED",
            ),
            Finding(
                severity=Severity.INFO,
                category="zap",
                title="Banner",
                description="info",
                confidence="INFO",
            ),
        ]

        def fake_zap_ctor(port=8090):
            return mgr_8091 if port == 8091 else mgr_8090

        with patch("app.tools.zap.ZAPManager", side_effect=fake_zap_ctor):
            findings = run_zap("http://127.0.0.1:8000", str(tmp_path))

        mgr_8091.get_alerts.assert_called_once_with(base_url="http://127.0.0.1:8000")
        assert len(findings) == 2
        # Never VERIFIED from ZAP
        assert findings[0].confidence == "POSSIBLE"
        assert findings[1].confidence == "INFO"

    def test_run_zap_installed_but_not_running_returns_empty(self, tmp_path):
        mgr = MagicMock()
        mgr.detect_zap.return_value = {"installed": True, "path": "zap.bat"}
        mgr.is_proxy_running.return_value = False

        with patch("app.tools.zap.ZAPManager", return_value=mgr):
            findings = run_zap("https://example.com", str(tmp_path))

        assert findings == []
        mgr.get_alerts.assert_not_called()

    def test_run_nikto_missing_perl_and_list_wrapper(self, tmp_path):
        # Missing perl with .pl should return [] without crashing
        with patch("app.tools.runner._find", return_value="C:/tools/nikto.pl"), \
             patch("app.tools.runner.shutil.which", return_value=None):
            assert run_nikto("http://127.0.0.1:8080", str(tmp_path)) == []

        # List wrapper [{"host": ..., "vulnerabilities": [...]}]
        def fake_nikto(cmd, **kwargs):
            out_idx = cmd.index("-output") + 1
            Path(cmd[out_idx]).write_text(
                json.dumps([{"host": "127.0.0.1", "vulnerabilities": [{"id": "1", "msg": "Server header", "method": "GET", "url": "/"}]}]),
                encoding="utf-8",
            )
            return MagicMock(returncode=0)

        with patch("app.tools.runner._find", return_value="/usr/bin/nikto"), \
             patch("app.tools.runner.subprocess.run", side_effect=fake_nikto):
            findings = run_nikto("http://127.0.0.1:8080", str(tmp_path))
        assert len(findings) == 1
        assert findings[0].category == "nikto"

    def test_parse_nmap_xml_ignores_non_numeric_portid(self, tmp_path):
        xml_file = tmp_path / "nmap.xml"
        xml_file.write_text(
            "<nmaprun><host><address addr='127.0.0.1'/><ports>"
            "<port protocol='tcp' portid='abc'><state state='open'/></port>"
            "<port protocol='tcp' portid='80'><state state='open'/><service name='http'/></port>"
            "</ports></host></nmaprun>",
            encoding="utf-8",
        )
        findings = _parse_nmap_xml(str(xml_file), lambda _s: None)
        assert len(findings) == 1
        assert findings[0].metadata["port"] == 80

    def test_run_nuclei_extracts_cwe_id(self, tmp_path):
        def fake_nuclei(cmd, **kwargs):
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_text(
                json.dumps({
                    "template-id": "test-cwe",
                    "matched-at": "http://127.0.0.1:8080/admin",
                    "info": {
                        "name": "Exposed Panel",
                        "severity": "medium",
                        "classification": {"cwe-id": ["CWE-200"]},
                    },
                }) + "\n",
                encoding="utf-8",
            )
            return MagicMock(returncode=0)

        with patch("app.tools.runner._find", return_value="/usr/bin/nuclei"), \
             patch("app.tools.runner._has_nuclei_templates", return_value=True), \
             patch("app.tools.runner.subprocess.run", side_effect=fake_nuclei):
            findings = run_nuclei("http://127.0.0.1:8080", str(tmp_path))
        assert len(findings) == 1
        assert findings[0].metadata["cwe"] == "CWE-200"

    def test_run_all_tools_includes_httpx_subfinder_and_skip_zap(self, tmp_path):
        called = []

        def stub(name):
            def _fn(*args, **kwargs):
                called.append((name, kwargs))
                return []
            return _fn

        with patch("app.tools.runner._find", side_effect=lambda n: f"/bin/{n}" if n in ("httpx", "subfinder", "zaproxy") else None), \
             patch("app.tools.runner.run_httpx", side_effect=stub("httpx")), \
             patch("app.tools.runner.run_subfinder", side_effect=stub("subfinder")), \
             patch("app.tools.runner.run_zap", side_effect=stub("zap")):
            findings, cmds = run_all_tools(
                "http://127.0.0.1:8080",
                str(tmp_path),
                endpoints=["http://127.0.0.1:8080/item?id=1"],
                forms=[{"action": "http://127.0.0.1:8080/login", "method": "POST", "params": "u=a"}],
                timeout=300,
                skip_zap=True,
            )

        assert findings == []
        assert "httpx" in cmds and "subfinder" in cmds and "sqlmap" in cmds
        assert {name for name, _ in called} == {"httpx", "subfinder"}
        # Respects user timeout without capping to 60/120/180
        assert all(kw["timeout"] == 300 for _, kw in called)


# ---------------------------------------------------------------------------
# 3. Installer, Base, Detector fixes (Zip symlink, nested sqlmap, darwin/sslscan)
# ---------------------------------------------------------------------------


class TestInstallerAndDetectorFixes:
    def _make_symlink_zip(self, zip_path: Path) -> None:
        with zipfile.ZipFile(zip_path, "w") as zf:
            zi = zipfile.ZipInfo("evil_link")
            zi.create_system = 3  # Unix
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")

    def test_zip_symlink_rejected_in_installer_and_base(self, tmp_path):
        zpath = tmp_path / "symlink.zip"
        self._make_symlink_zip(zpath)

        out1 = tmp_path / "out_installer"
        with zipfile.ZipFile(zpath, "r") as zf:
            with pytest.raises(RuntimeError, match="symlink"):
                _safe_extract_zip(zf, str(out1))

        out2 = tmp_path / "out_base"
        assert _extract_zip(zpath, out2) is False
        assert not (out2 / "evil_link").exists()

    def test_detector_finds_nested_pip_target_sqlmap(self, tmp_path, monkeypatch):
        tools_dir = tmp_path / "tools"
        nested_bin = tools_dir / "sqlmap" / "bin" / "sqlmap"
        nested_bin.parent.mkdir(parents=True)
        nested_bin.write_text("#!/usr/bin/env python3\n", encoding="utf-8")

        monkeypatch.setattr("app.tools.detector.get_tools_dir", lambda: tools_dir)
        monkeypatch.setattr("app.tools.detector.shutil.which", lambda _n: None)

        found = _find_tool("sqlmap")
        assert found == str(nested_bin)

    def test_detector_finds_nested_module_sqlmap_py(self, tmp_path, monkeypatch):
        tools_dir = tmp_path / "tools"
        nested_py = tools_dir / "sqlmap" / "sqlmap" / "sqlmap.py"
        nested_py.parent.mkdir(parents=True)
        nested_py.write_text("print('sqlmap')\n", encoding="utf-8")

        monkeypatch.setattr("app.tools.detector.get_tools_dir", lambda: tools_dir)
        monkeypatch.setattr("app.tools.detector.shutil.which", lambda _n: None)

        found = _find_tool("sqlmap")
        assert found == str(nested_py)

    def test_github_asset_patterns_for_windows_sslscan_and_darwin(self, monkeypatch):
        monkeypatch.setattr("app.tools.installer.platform.system", lambda: "Windows")
        monkeypatch.setattr("app.tools.installer.platform.machine", lambda: "AMD64")
        assert _get_github_asset_pattern("sslscan") == "sslscan*win*64*.zip"

        monkeypatch.setattr("app.tools.installer.platform.system", lambda: "Darwin")
        monkeypatch.setattr("app.tools.installer.platform.machine", lambda: "arm64")
        assert "macOS_arm64" in _get_github_asset_pattern("nuclei")
        assert "Darwin_arm64" in _get_github_asset_pattern("gobuster")
        assert _get_github_asset_pattern("sslscan") == ""


# ---------------------------------------------------------------------------
# 4. BurpManager fixes (typing.Any, binary LF PEM, corrupt DER, context manager)
# ---------------------------------------------------------------------------


class TestBurpManagerFixes:
    def test_detect_burp_type_hint_uses_typing_any(self):
        hints = typing.get_type_hints(BurpManager.detect_burp)
        assert hints["return"] == typing.Dict[str, typing.Any]

    def test_fetch_ca_certificate_writes_lf_pem_and_rejects_corrupt_der(self, tmp_path, monkeypatch):
        monkeypatch.setenv("APPDATA", str(tmp_path))
        mgr = BurpManager(proxy_url="http://127.0.0.1:8080")

        # 1. Valid PEM with CRLF input -> written with LF only
        pem_bytes = (
            b"-----BEGIN CERTIFICATE-----\r\n"
            b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\r\n"
            b"-----END CERTIFICATE-----\r\n"
        )
        resp_ok = MagicMock()
        resp_ok.__enter__.return_value = resp_ok
        resp_ok.read.return_value = pem_bytes
        opener_ok = MagicMock()
        opener_ok.open.return_value = resp_ok

        with patch("urllib.request.build_opener", return_value=opener_ok):
            ok, cert_path = mgr.fetch_ca_certificate()

        assert ok is True
        raw_written = Path(cert_path).read_bytes()
        assert b"\r\n" not in raw_written
        assert b"-----BEGIN CERTIFICATE-----\n" in raw_written

        # 2. Non-X.509 garbage (e.g. HTML error page) must fail, not write bogus PEM
        bad_html = b"<html>502 Bad Gateway</html>" * 10
        resp_bad = MagicMock()
        resp_bad.__enter__.return_value = resp_bad
        resp_bad.read.return_value = bad_html
        opener_bad = MagicMock()
        opener_bad.open.return_value = resp_bad

        with patch("urllib.request.build_opener", return_value=opener_bad):
            ok_bad, err_msg = mgr.fetch_ca_certificate()

        assert ok_bad is False
        assert "Not a valid X.509" in err_msg

        # 3. DER conversion failure on \x30\x82 header must fail cleanly without fallback wrapping
        bad_der = b"\x30\x82" + b"\xff" * 150
        resp_der = MagicMock()
        resp_der.__enter__.return_value = resp_der
        resp_der.read.return_value = bad_der
        opener_der = MagicMock()
        opener_der.open.return_value = resp_der

        with patch("urllib.request.build_opener", return_value=opener_der), \
             patch("app.tools.burp.ssl.DER_cert_to_PEM_cert", side_effect=ValueError("bad DER")):
            ok_der, err_der = mgr.fetch_ca_certificate()

        assert ok_der is False
        assert "Invalid DER certificate" in err_der

    def test_burp_context_manager_restores_env(self, tmp_path, monkeypatch):
        monkeypatch.setenv("APPDATA", str(tmp_path))
        monkeypatch.delenv("HTTP_PROXY", raising=False)
        monkeypatch.setenv("HTTPS_PROXY", "http://orig.proxy:3128")

        mgr = BurpManager(proxy_url="http://127.0.0.1:8080")
        mgr.ca_cert_path.write_text("-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n", encoding="utf-8")

        with patch.object(mgr, "is_proxy_running", return_value=True):
            with mgr:
                assert os.environ.get("HTTP_PROXY") == "http://127.0.0.1:8080"
                assert os.environ.get("HTTPS_PROXY") == "http://127.0.0.1:8080"

        assert "HTTP_PROXY" not in os.environ
        assert os.environ.get("HTTPS_PROXY") == "http://orig.proxy:3128"


# ---------------------------------------------------------------------------
# 5. Benchmarks fixes (compute_metrics, --live, --format markdown/json)
# ---------------------------------------------------------------------------


class TestBenchmarkRunnerFixes:
    def test_compute_metrics_edge_cases(self):
        assert compute_metrics(0, 0, 0) == (1.0, 1.0, 1.0)
        assert compute_metrics(0, 0, 5) == (0.0, 0.0, 0.0)
        p, r, f1 = compute_metrics(4, 1, 1, verified=99)
        assert p == pytest.approx(0.8)
        assert r == pytest.approx(0.8)
        assert f1 == pytest.approx(0.8)

    def test_live_suite_runs_against_ephemeral_local_http_server(self):
        report = run_benchmarks(testbeds=["juice-shop"], fixture_mode=False)
        assert report.mode == "live"
        assert "juice-shop" in report.testbeds
        assert report.total_detected > 0
        assert report.total_verified > 0
        assert report.overall_f1 > 0.0

    def test_benchmark_cli_format_markdown_and_json(self, tmp_path):
        md_out = tmp_path / "BENCHMARK_TEST.md"
        rc_md = bench_main(["--output", str(md_out), "--format", "markdown", "--min-f1", "0.70", "-q"])
        assert rc_md == 0
        assert md_out.is_file()
        md_text = md_out.read_text(encoding="utf-8")
        from app import __version__
        short = ".".join(__version__.split(".")[:2])
        assert f"WebRipper Recon {short} — Benchmark Scorecard" in md_text

        json_out = tmp_path / "bench.json"
        rc_json = bench_main(["--output", str(json_out), "--format", "json", "--min-f1", "0.70", "-q"])
        assert rc_json == 0
        data = json.loads(json_out.read_text(encoding="utf-8"))
        assert data["mode"] == "fixture"
        assert data["summary"]["overall_f1"] >= 0.70
