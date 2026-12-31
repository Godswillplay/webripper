"""Round-2 CLI UX: invalid input must fail fast, clearly, and without
tracebacks or echoed credentials -- never silently ignored/mangled."""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from app.cli import build_parser, run_cli, run_wizard

SECRET = "s3cr3t-pass-value"


def _no_scan(monkeypatch):
    calls = []

    def fake_scan(url, opts, **kw):
        calls.append(url)
        return 0

    monkeypatch.setattr("app.cli._scan_target", fake_scan)
    return calls


# ---------------------------------------------------------------- targets
@pytest.mark.parametrize("target", [
    "https://example.com:99999/",
    "https://example.com:abc/",
    "https://example.com:0/",
    "https://",
    "https:///path-only",
    "https://?query=1",
    "mailto:someone@example.com",
    "ftp://example.com/",
    "javascript:alert(1)",
    "https:example.com",
    "exam ple.com",
    "https://exa mple.com/",
    "https://example.com/pa th",
    "https://[::1",
    "https:\\\\example.com",
    "",
    "   ",
])
def test_invalid_targets_rejected_without_scan(target, monkeypatch, capsys):
    calls = _no_scan(monkeypatch)
    rc = run_cli([target, "-q"]) if target else run_cli(["--url", target, "-q"])
    assert rc == 1
    assert calls == []
    err = capsys.readouterr().err
    assert "Traceback" not in err


def test_invalid_target_error_never_echoes_credentials(monkeypatch, capsys):
    _no_scan(monkeypatch)
    rc = run_cli([f"https://user:{SECRET}@example.com:99999/", "-q"])
    assert rc == 1
    out = capsys.readouterr()
    assert SECRET not in out.out + out.err


@pytest.mark.parametrize("raw,expected", [
    ("//127.0.0.1:8443/x", "https://127.0.0.1:8443/x"),
    ("example.com/path", "https://example.com/path"),
    ("localhost:8080", "https://localhost:8080"),
    ("  https://example.com/  ", "https://example.com/"),
])
def test_target_normalisation_not_mangling(raw, expected, monkeypatch):
    calls = _no_scan(monkeypatch)
    assert run_cli([raw, "-q"]) == 0
    assert calls == [expected]


def test_multi_target_banner_redacts_credentials(monkeypatch, capsys, tmp_path):
    calls = _no_scan(monkeypatch)
    urls = tmp_path / "urls.txt"
    urls.write_text(
        f"https://user:{SECRET}@example.com/\nhttps://other.example/\n",
        encoding="utf-8")
    assert run_cli(["--urls", str(urls)]) == 0
    assert len(calls) == 2
    out = capsys.readouterr()
    assert SECRET not in out.out + out.err


def test_urls_file_bad_line_fails_before_any_scan(monkeypatch, tmp_path, capsys):
    calls = _no_scan(monkeypatch)
    urls = tmp_path / "urls.txt"
    urls.write_text("https://example.com/\nmailto:a@b.example\n", encoding="utf-8")
    assert run_cli(["--urls", str(urls), "-q"]) == 1
    assert calls == []
    assert "line 2" in capsys.readouterr().err


def test_scan_target_header_redacts_credentials(tmp_path, capsys):
    from app.models import ReconReport, RipReport

    report = ReconReport(url="https://example.com", start_time="t", end_time="t",
                         rip_report=RipReport(url="https://example.com"),
                         scan_results=[])

    def mock_run(self):
        self.report = report

    with patch("app.worker.RipperWorker.run", mock_run):
        from app.cli import _scan_target
        opts = build_parser().parse_args(
            [f"https://user:{SECRET}@example.com/", "-o", str(tmp_path / "r.html")])
        _scan_target(f"https://user:{SECRET}@example.com/", opts)
    out = capsys.readouterr()
    assert SECRET not in out.out + out.err


# ---------------------------------------------------------------- numerics
@pytest.mark.parametrize("flag,value", [
    ("--depth", "-1"), ("--depth", "11"), ("--depth", "99999999999999999999"),
    ("--timeout", "0"), ("--timeout", "-5"),
    ("--delay", "-0.1"), ("--delay", "nan"), ("--delay", "inf"),
    ("--delay", "-inf"),
    ("--workers", "0"), ("--workers", "-2"), ("--workers", "10000"),
    ("--max-files", "0"), ("--max-files", "-1"),
    ("--max-pages-per-pattern", "-1"),
    ("--template-budget", "-1"),
    ("--tool-timeout", "0"), ("--tool-timeout", "-1"),
    ("--hypothesis-max", "0"),
    ("--budget-requests", "-1"),
    ("--budget-seconds", "-1"), ("--budget-seconds", "nan"),
    ("--budget-seconds", "inf"),
    ("--lease-seconds", "0"), ("--lease-seconds", "-1"),
    ("--lease-seconds", "nan"),
    ("--beacon-count", "0"), ("--beacon-count", "-1"),
    ("--beacon-interval", "-1"), ("--beacon-interval", "inf"),
    ("--beacon-jitter", "-0.1"), ("--beacon-jitter", "1.5"),
    ("--beacon-jitter", "nan"),
    ("--live-ssh-port", "0"), ("--live-ssh-port", "65536"),
    ("--live-ssh-port", "-1"),
    ("--live-c2-port", "65536"), ("--live-c2-port", "-1"),
])
def test_numeric_ranges_rejected(flag, value, monkeypatch, capsys):
    calls = _no_scan(monkeypatch)
    with pytest.raises(SystemExit) as exc:
        run_cli(["https://example.com", flag, value, "-q"])
    assert exc.value.code == 1
    assert calls == []
    assert flag in capsys.readouterr().err


@pytest.mark.parametrize("args", [
    ["retest", "x.json", "--delay", "nan"],
    ["retest", "x.json", "--timeout", "0"],
    ["history", "--limit", "0"],
    ["history", "--limit", "-3"],
    ["proxy", "--port", "99999"],
    ["proxy", "--port", "-1"],
    ["proxy", "--max-requests", "-1"],
])
def test_subcommand_numeric_ranges_rejected(args, capsys):
    with pytest.raises(SystemExit) as exc:
        run_cli(args)
    assert exc.value.code == 1


# ---------------------------------------------------------------- conflicts
@pytest.mark.parametrize("args", [
    ["https://a.example", "--url", "https://b.example"],
    ["https://a.example", "--target", "https://b.example"],
    ["--url", "https://a.example", "--target", "https://b.example"],
    ["https://a.example", "-q", "-v"],
    ["https://a.example", "--json-stream", "-v"],
    ["--plan", "p.yaml", "--retest", "r.json"],
    ["--plan", "p.yaml", "https://a.example"],
    ["--plan", "p.yaml", "--mcp"],
    ["--plan", "p.yaml", "--wizard"],
    ["--retest", "r.json", "--mcp"],
    ["--retest", "r.json", "--wizard"],
    ["--mcp", "--wizard"],
    ["--mcp", "https://a.example"],
    ["--wizard", "https://a.example"],
    ["--list-skills", "https://a.example"],
    ["--intel-query", "x", "https://a.example"],
    ["--intel-update", "--feedback-stats"],
    ["--watch", "--plan", "p.yaml"],
    ["https://a.example", "--renderer-formats", "csv"],
    ["https://a.example", "--template-severity", "high"],
    ["https://a.example", "--template-tags", "cve"],
    ["https://a.example", "--auth-probe-marker", "welcome"],
    ["https://a.example", "--sarif-all"],
    ["https://a.example", "--allow-state-changing"],
])
def test_conflicting_inputs_rejected(args, monkeypatch, capsys):
    calls = _no_scan(monkeypatch)
    assert run_cli(args) == 1
    assert calls == []
    assert capsys.readouterr().err.strip()


# ---------------------------------------------------------------- value lists
@pytest.mark.parametrize("args", [
    ["https://a.example", "--header", "NoColonHere"],
    ["https://a.example", "--header", ": value"],
    ["https://a.example", "--header", "Bad Header: value"],
    ["https://a.example", "--header", "X-Ok: a\r\nInjected: b"],
    ["https://a.example", "--scanners", "nosuchscanner"],
    ["https://a.example", "--scanners", "secrets,,headers"],
    ["https://a.example", "--scanners", ""],
    ["https://a.example", "--renderers-dir", "out", "--renderer-formats", "pdf"],
    ["https://a.example", "--renderers-dir", "out", "--renderer-formats", "csv,,github"],
    ["https://a.example", "--template-corpus", "--template-severity", "severe"],
    ["https://a.example", "--lane-budgets", "nosuchlane=10"],
    ["https://a.example", "--lane-budgets", "auth"],
    ["https://a.example", "--lane-budgets", "auth=abc"],
    ["https://a.example", "--lane-budgets", "auth=-5"],
    ["https://a.example", "--lane-budgets", "auth=10,auth=20"],
    ["https://a.example", "--approval-policy", "bogus=ask"],
    ["https://a.example", "--live-actions", "bogus"],
    ["https://a.example", "--live-persistence", "bogus"],
    ["https://a.example", "--proxy", "http://127.0.0.1:99999"],
    ["https://a.example", "--proxy", "not a url"],
])
def test_malformed_values_rejected(args, monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    calls = _no_scan(monkeypatch)
    assert run_cli([*args, "-q"]) == 1
    assert calls == []
    assert capsys.readouterr().err.strip()


def test_valid_value_lists_accepted(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    calls = _no_scan(monkeypatch)
    rc = run_cli([
        "https://a.example", "-q",
        "--header", "X-Test: 1", "--header", "X-Empty:",
        "--scanners", "secrets,headers,templates",
        "--renderers-dir", str(tmp_path / "rend"), "--renderer-formats", "csv,github",
        "--template-corpus", "--template-severity", "high,critical",
        "--lane-budgets", "auth=100,api=0",
    ])
    assert rc == 0
    assert len(calls) == 1


# ---------------------------------------------------------------- preflight
@pytest.mark.parametrize("flag", [
    "--wordlist", "--auth-contexts-file", "--browser-session",
    "--urls", "--diff", "--universal-input",
])
def test_missing_input_files_fail_preflight(flag, monkeypatch, tmp_path, capsys):
    calls = _no_scan(monkeypatch)
    missing = str(tmp_path / "missing-input")
    args = (["--urls", missing, "-q"] if flag == "--urls"
            else ["https://a.example", flag, missing, "-q"])
    assert run_cli(args) == 1
    assert calls == []
    assert "missing-input" in capsys.readouterr().err


@pytest.mark.parametrize("flag", ["--template-dir", "--skills-dir", "--snapshot-dir"])
def test_missing_input_dirs_fail_preflight(flag, monkeypatch, tmp_path):
    calls = _no_scan(monkeypatch)
    assert run_cli(["https://a.example", flag, str(tmp_path / "nope"), "-q"]) == 1
    assert calls == []


def test_import_missing_file_preflight(monkeypatch, tmp_path, capsys):
    assert run_cli(["import", str(tmp_path / "nope.har")]) == 1
    assert "nope.har" in capsys.readouterr().err


def test_directory_where_file_expected(monkeypatch, tmp_path):
    calls = _no_scan(monkeypatch)
    assert run_cli(["https://a.example", "--json", str(tmp_path), "-q"]) == 1
    assert run_cli(["https://a.example", "--sarif", str(tmp_path), "-q"]) == 1
    (tmp_path / "dir.html").mkdir()
    assert run_cli(["https://a.example", "-o", str(tmp_path / "dir.html"), "-q"]) == 1
    assert run_cli(["https://a.example", "--wordlist", str(tmp_path), "-q"]) == 1
    assert run_cli(["import", __file__, "-o", str(tmp_path)]) == 1
    assert calls == []


def test_file_where_dir_expected(monkeypatch, tmp_path):
    _no_scan(monkeypatch)
    f = tmp_path / "afile"
    f.write_text("x", encoding="utf-8")
    assert run_cli(["https://a.example", "--out-dir", str(f), "-q"]) == 1
    assert run_cli(["https://a.example", "--template-dir", str(f), "-q"]) == 1
    assert run_cli(["https://a.example", "--renderers-dir", str(f), "-q"]) == 1


def test_malformed_auth_and_browser_session_preflight(monkeypatch, tmp_path, capsys):
    calls = _no_scan(monkeypatch)
    bad_auth = tmp_path / "auth.json"
    bad_auth.write_text("{not json", encoding="utf-8")
    assert run_cli(["https://a.example", "--auth-contexts-file",
                    str(bad_auth), "-q"]) == 1
    empty_session = tmp_path / "session.json"
    empty_session.write_text("{}", encoding="utf-8")
    assert run_cli(["https://a.example", "--browser-session",
                    str(empty_session), "-q"]) == 1
    assert calls == []


def test_unknown_auth_context_name_preflight(monkeypatch, tmp_path):
    calls = _no_scan(monkeypatch)
    auth = tmp_path / "auth.json"
    auth.write_text(json.dumps({"alice": {"cookie": "session=1"}}),
                    encoding="utf-8")
    assert run_cli(["https://a.example", "--auth-contexts-file", str(auth),
                    "--auth-context", "mallory", "-q"]) == 1
    assert calls == []


def test_empty_wordlist_and_template_dir_preflight(monkeypatch, tmp_path):
    calls = _no_scan(monkeypatch)
    wl = tmp_path / "wl.txt"
    wl.write_text("\n# nothing\n", encoding="utf-8")
    assert run_cli(["https://a.example", "--wordlist", str(wl), "-q"]) == 1
    tdir = tmp_path / "templates"
    tdir.mkdir()
    assert run_cli(["https://a.example", "--template-dir", str(tdir), "-q"]) == 1
    assert calls == []


# ---------------------------------------------------------------- subcommands
@pytest.mark.parametrize("args", [
    ["plan", "validate"],
    ["plan", "validate", "/nonexistent/plan.yaml"],
    ["plan", "bogus", "x.yaml"],
    ["plan", "run", "/nonexistent/plan.yaml", "-q", "-v"],
    ["skills", "bogus"],
    ["skills", "list", "--dir", "/nonexistent/skills"],
    ["skills", "match", "--report", "/nonexistent/report.json"],
    ["history", "--engagement-db", "/nonexistent-dir-xyz/db.sqlite"],
    ["import", "/nonexistent/traffic.har"],
    ["proxy", "--host", "", "--port", "8899"],
    ["proxy", "--host", "256.256.256.256", "--port", "8899", "--max-requests", "1"],
    ["retest", "/nonexistent/report.json", "--header", "NoColon"],
    ["retest", "/nonexistent/report.json", "-q", "-v"],
])
def test_subcommand_errors_no_traceback(args, capsys):
    try:
        rc = run_cli(args)
    except SystemExit as exc:  # argparse errors exit 1, never traceback
        rc = exc.code
    assert rc == 1
    err = capsys.readouterr().err
    assert "Traceback" not in err


def test_skills_match_malformed_report_no_traceback(tmp_path, capsys):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"files": [{"url": "x", "status": "abc"}]}),
                      encoding="utf-8")
    assert run_cli(["skills", "match", "--report", str(report)]) == 1
    assert "Traceback" not in capsys.readouterr().err


def test_history_db_is_directory_no_traceback(tmp_path, capsys):
    assert run_cli(["history", "--engagement-db", str(tmp_path)]) == 1
    assert "Traceback" not in capsys.readouterr().err


def test_plan_file_is_directory_no_traceback(tmp_path, capsys):
    assert run_cli(["plan", "validate", str(tmp_path)]) == 1
    assert "Traceback" not in capsys.readouterr().err


def test_proxy_port_in_use_no_traceback(capsys):
    import socket
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    try:
        rc = run_cli(["proxy", "--port", str(sock.getsockname()[1]),
                      "--max-requests", "1", "-q"])
    finally:
        sock.close()
    assert rc == 1
    assert "Traceback" not in capsys.readouterr().err


# ---------------------------------------------------------------- help/version
def test_root_help_lists_subcommands_and_exit_codes(capsys):
    with pytest.raises(SystemExit) as exc:
        run_cli(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for sub in ("plan", "skills", "history", "import", "proxy", "retest",
                "watch", "intel"):
        assert sub in out
    assert "Exit codes" in out
    for code in ("0", "1", "2", "3", "4", "5", "6"):
        assert code in out


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        run_cli(["--version"])
    assert exc.value.code == 0
    from app import __version__
    assert __version__ in capsys.readouterr().out


# ---------------------------------------------------------------- wizard
def test_wizard_reprompts_on_invalid_answers(capsys):
    inputs = [
        "mailto:a@b.example",      # invalid target -> reprompt
        "target.local",            # target
        "9",                       # invalid profile -> reprompt
        "1",                       # quick
        "abc",                     # invalid depth -> reprompt
        "3",                       # depth
        "maybe",                   # invalid yes/no -> reprompt
        "n",                       # scenarios off
        "perhaps",                 # invalid yes/no -> reprompt
        "n",                       # tools off
        "",                        # cookie skip
        "out.html",                # output
        "dunno",                   # invalid yes/no -> reprompt
        "n",                       # auto-open off
    ]
    with patch("sys.stdin.isatty", return_value=True), \
            patch("builtins.input", side_effect=inputs), \
            patch("app.cli.run_cli", return_value=0) as mock_run:
        assert run_wizard() == 0
    called = mock_run.call_args[0][0]
    assert "https://target.local" in called
    assert "quick" in called
    assert "3" in called
    assert "--no-scenarios" in called
    assert "--no-tools" in called
    out = capsys.readouterr().out
    assert "Invalid" in out


def test_whitebox_only_ignored_flags_rejected(monkeypatch, tmp_path):
    _no_scan(monkeypatch)
    src = tmp_path / "src"
    src.mkdir()
    assert run_cli(["--source-dir", str(src), "--depth", "5", "-q"]) == 1
