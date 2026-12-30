"""Wave 7 dogfood fixes (2026-12-31 live dogfood report).

Local fixtures only, offline.  Covers: fixture-tree exclusion/tagging
(sast/privacy/supply), privacy input hygiene + self-reference guard,
cicd zero-input, supply manifest surfaces, template budget default +
truncation warning, dotenv any-of matcher, SAST sink-only checks.
"""
from __future__ import annotations

import json
from pathlib import Path

VULN_PY = (
    "from flask import request\n"
    "def v(cur):\n"
    "    cur.execute('SELECT ' + request.args.get('x'))\n"
    "API_KEY = 'sk-live-1234567890abcdef'\n"
)


def _ids(result):
    return [f.metadata.get("check_id") for f in result.findings]


# ------------------------------------------------------------------ (1)
def test_sast_excludes_fixture_trees_by_default(tmp_path):
    from app.sast_whitebox import analyze_sast_paths

    (tmp_path / "app.py").write_text(VULN_PY)
    for sub in ("tests", "fixtures", "benchmarks"):
        d = tmp_path / sub
        d.mkdir()
        (d / "planted.py").write_text(VULN_PY)
    result = analyze_sast_paths([str(tmp_path)])
    files = {f.file_path for f in result.findings}
    assert files == {"app.py"}, files
    assert result.summary["excluded_test_fixture_dirs"]
    assert result.summary["include_test_fixtures"] is False

    opted = analyze_sast_paths([str(tmp_path)], include_test_fixtures=True)
    fixture_hits = [f for f in opted.findings
                    if f.metadata.get("fixture")]
    assert fixture_hits, "opt-in must scan and tag fixture findings"
    assert opted.summary["fixture_findings"] == len(fixture_hits)
    assert opted.summary["headline_findings"] == len(
        [f for f in opted.findings if not f.metadata.get("fixture")])

    # Explicitly pointing at the fixture tree is itself the opt-in.
    direct = analyze_sast_paths([str(tmp_path / "tests")])
    assert direct.findings


def test_privacy_excludes_fixture_trees_by_default(tmp_path):
    from app.privacy import analyze_privacy_paths

    (tmp_path / "customers.csv").write_text(
        "name,email\nReal Person,real.person@company.example.org\n"
        .replace("example.org", "acme-corp.com"))
    d = tmp_path / "tests" / "fixtures"
    d.mkdir(parents=True)
    (d / "planted.csv").write_text(
        "name,email\nPlant Person,plant.person@acme-corp.com\n")
    result = analyze_privacy_paths([str(tmp_path)])
    assert result.findings
    assert all("fixtures" not in f.file_path for f in result.findings)
    assert result.summary["excluded_test_fixture_dirs"]

    opted = analyze_privacy_paths([str(tmp_path)],
                                  include_test_fixtures=True)
    assert any(f.metadata.get("fixture") for f in opted.findings)


def test_supply_excludes_fixture_manifests_by_default(tmp_path):
    from app.supply_chain import analyse_supply_chain

    (tmp_path / "requirements.txt").write_text("requests>=2.0\n")
    d = tmp_path / "tests" / "fixtures" / "supply_bad"
    d.mkdir(parents=True)
    (d / "package.json").write_text(json.dumps(
        {"dependencies": {"lodash": "4.17.20"}}))
    (d / "requirements.txt").write_text("evilpkg>=0.1\n")
    result = analyse_supply_chain(str(tmp_path), use_intel_db=False)
    assert all("fixtures" not in i.file_path for i in result.issues)
    assert all("fixtures" not in dep.source_file
               for dep in result.dependencies)
    assert result.summary()["excluded_test_fixture_files"] >= 1
    assert any(i.package == "requests" for i in result.issues)

    opted = analyse_supply_chain(str(tmp_path), use_intel_db=False,
                                 include_test_fixtures=True)
    assert any(i.metadata.get("fixture") for i in opted.issues)
    assert opted.summary()["fixture_issues"] >= 1


def test_include_test_fixtures_cli_and_settings():
    from app.cli import build_parser
    from app.models import RipperSettings

    opts = build_parser().parse_args(["--sast", ".",
                                      "--include-test-fixtures"])
    assert opts.include_test_fixtures is True
    settings = RipperSettings(url="", include_test_fixtures=True)
    assert settings.to_dict()["include_test_fixtures"] is True


# ------------------------------------------------------------------ (2)
def test_privacy_skips_git_pycache_binary_and_self_reference(tmp_path):
    from app.privacy import analyze_privacy_paths

    (tmp_path / "page.html").write_text(
        "<html><body>Contact real.person@acme-corp.com</body></html>\n")
    git = tmp_path / ".git" / "objects" / "pack"
    git.mkdir(parents=True)
    (git / "pack-abc.pack").write_bytes(
        b"\x00\x01binary pack.person@acme-corp.com\x00\xff")
    cache = tmp_path / "__pycache__"
    cache.mkdir()
    (cache / "privacy.cpython-312.pyc").write_bytes(
        b"\x00pyc.person@acme-corp.com browser fingerprinting\x00")
    (tmp_path / "blob.bin").write_bytes(
        b"\x00\x02bin.person@acme-corp.com\x00")
    # Own-detector strings: a detector module naming what it detects.
    (tmp_path / "detectors.py").write_text(
        "_FINGERPRINT_RE = re.compile(r'browser fingerprinting|"
        "canvas fingerprint')\n"
        "TITLES = ('Bulk personal-data dataset in provided data',\n"
        "          'Browser fingerprinting in provided data')\n"
        "_MAX_FILETIME = 2650467743999999999\n")
    (tmp_path / "takeover.json").write_text(
        '[{"service": "x", "fingerprint": "NXDOMAIN"}]\n')
    result = analyze_privacy_paths([str(tmp_path)])
    blob = json.dumps(result.to_dict())
    for leaked in ("pack.person", "pyc.person", "bin.person"):
        assert leaked not in blob
    kinds = {f.metadata.get("kind") for f in result.findings}
    assert "privacy-browser-fingerprinting" not in kinds
    assert "privacy-pii-payment-card" not in kinds
    assert "privacy-pii-bulk-dataset" not in kinds
    assert result.summary["skipped_binary_files"] >= 1
    assert result.summary["self_reference_lines_suppressed"] >= 1
    # Real data still found, with a directory-bearing path.
    emails = [f for f in result.findings
              if f.metadata.get("kind") == "privacy-pii-email"]
    assert emails and emails[0].file_path.endswith("page.html")


# ------------------------------------------------------------------ (3)
def test_cicd_zero_files_is_no_input_not_clean(tmp_path):
    from app.cicd_pipeline import analyze_cicd_pipeline_paths
    from app.models import ReconReport, RipReport
    from app.specialist_registry import build_specialist_coverage

    result = analyze_cicd_pipeline_paths([str(tmp_path)])
    assert result.summary["files"] == 0
    assert result.summary["status"] == "no-input"
    assert _ids(result) == ["cicd_pipeline.no_pipeline_found"]
    assert result.findings[0].severity.value == "MEDIUM"

    scan = result.to_scan_result()
    report = ReconReport(url="", rip_report=RipReport(url=""),
                         scan_results=[scan])
    assert report.risk_score != "A"
    coverage = build_specialist_coverage(
        report, settings={"cicd_pipeline_paths": [str(tmp_path)]})
    row = {r["id"]: r for r in coverage["modules"]}["cicd_pipeline"]
    assert row["status"] == "no-input", row


# ------------------------------------------------------------------ (4)
def test_supply_scans_dev_requirements_pyproject_setup(tmp_path):
    from app.supply_chain import analyse_supply_chain

    (tmp_path / "dev-requirements.txt").write_text(
        "-r requirements.txt\npytest>=8.0\n")
    (tmp_path / "requirements.txt").write_text("requests>=2.0\n")
    (tmp_path / "pyproject.toml").write_text(
        "[build-system]\nrequires = ['setuptools>=61']\n"
        "[project]\nname = 'demo'\n"
        "dependencies = ['aiohttp>=3.9', 'pinnedpkg==1.2.3']\n"
        "[project.optional-dependencies]\ndev = ['pyinstaller>=6.6']\n"
        "[tool.poetry.dependencies]\npoetrypkg = '^2.0'\n")
    (tmp_path / "setup.py").write_text(
        "from setuptools import setup\n"
        "REQUIREMENTS = ['pefile>=2023.2.7', 'rich>=13']\n"
        "setup(name='demo', install_requires=REQUIREMENTS,\n"
        "      extras_require={'x': ['capstone>=5']})\n")
    result = analyse_supply_chain(str(tmp_path), use_intel_db=False)
    matched = set(result.files_matched)
    assert {"dev-requirements.txt", "pyproject.toml",
            "setup.py"} <= matched, matched
    unpinned = {(i.package, i.file_path) for i in result.issues
                if i.kind == "requirements-unpinned"}
    for pkg, fname in (("pytest", "dev-requirements.txt"),
                       ("aiohttp", "pyproject.toml"),
                       ("pyinstaller", "pyproject.toml"),
                       ("setuptools", "pyproject.toml"),
                       ("poetrypkg", "pyproject.toml"),
                       ("pefile", "setup.py"),
                       ("rich", "setup.py"),
                       ("capstone", "setup.py")):
        assert (pkg, fname) in unpinned, (pkg, fname, unpinned)
    deps = {(d.name, d.version) for d in result.dependencies}
    assert ("pinnedpkg", "1.2.3") in deps


# ------------------------------------------------------------------ (5)
def test_template_budget_default_covers_corpus_and_warns():
    from app.cli import build_parser
    from app.models import RipperSettings
    from app.templates import load_builtin_corpus
    from app.templates.runner import TemplateRunner

    templates, _ = load_builtin_corpus()
    default = RipperSettings(url="").template_budget
    assert default >= len(templates) * 2, (default, len(templates))
    opts = build_parser().parse_args(["http://127.0.0.1",
                                      "--template-corpus"])
    assert opts.template_budget == default

    runner = TemplateRunner(settings=RipperSettings(
        url="http://127.0.0.1:9"), max_requests=1)
    report = runner.run(templates[:5], target_url="http://127.0.0.1:9")
    assert report.budget_exhausted is True
    assert report.warnings, "truncation must be loud"
    assert any("budget" in w.lower() for w in report.warnings)
    assert report.to_dict()["warnings"] == report.warnings


# ------------------------------------------------------------------ (6)
def test_dotenv_template_any_of_strong_keys():
    from app.templates import load_builtin_corpus
    from app.templates.runner import _HTTPResult, _evaluate_matchers

    templates, _ = load_builtin_corpus()
    tmpl = next(t for t in templates if t.id == "wr-exposed-dotenv")
    req = tmpl.requests[0]
    for body in ("DB_PASSWORD=hunter2\n",
                 "AWS_SECRET_ACCESS_KEY=abc\n",
                 "DATABASE_URL=postgres://x\n",
                 "APP_KEY=base64:xyz\n",
                 "SECRET_KEY=xyz\n"):
        resp = _HTTPResult(status=200, body=body)
        matched, _ = _evaluate_matchers(req.matchers,
                                       req.matchers_condition, resp)
        assert matched, body
    resp = _HTTPResult(status=200, body="hello world\n")
    matched, _ = _evaluate_matchers(req.matchers,
                                    req.matchers_condition, resp)
    assert not matched


# ------------------------------------------------------------------ (7)
def test_sast_sink_only_shell_and_tls():
    from app.sast_whitebox import analyze_sast

    src = (
        "import subprocess, ssl, requests\n"
        "def install(dr):\n"
        "    cmd = f'\"{dr.file_path}\" {dr.recommended_silent_args}'\n"
        "    subprocess.run(cmd, shell=True)\n"
        "def fetch(url):\n"
        "    ctx = ssl._create_unverified_context()\n"
        "    return requests.get(url, verify=False)\n"
    )
    result = analyze_sast({"cli.py": src})
    ids = _ids(result)
    assert "sast.shell_true_string_command" in ids, ids
    assert ids.count("sast.tls_verification_disabled") == 2, ids
    shell = next(f for f in result.findings
                 if f.metadata["check_id"]
                 == "sast.shell_true_string_command")
    assert shell.severity.value == "MEDIUM"
    assert shell.line_number == 4


def test_sast_sink_only_traps_and_scanner_exemption():
    from app.sast_whitebox import analyze_sast

    safe = (
        "import subprocess, shlex, os\n"
        "def run(name):\n"
        "    subprocess.run(['ping', name])\n"
        "    subprocess.run('ls -la', shell=True)\n"
        "    os.system('echo ' + shlex.quote(name))\n"
    )
    result = analyze_sast({"app.py": safe})
    assert "sast.shell_true_string_command" not in _ids(result)

    scanner_src = (
        "import ssl\n"
        "ctx = ssl.create_default_context()\n"
        "ctx.check_hostname = False\n"
        "ctx.verify_mode = ssl.CERT_NONE\n"
    )
    exempt = analyze_sast({"app/scanners/tls_probe.py": scanner_src})
    assert "sast.tls_verification_disabled" not in _ids(exempt)
    flagged = analyze_sast({"app/client.py": scanner_src})
    assert "sast.tls_verification_disabled" in _ids(flagged)


def test_new_checks_in_catalog():
    from app.check_catalog import list_checks

    sast = {c.id for c in list_checks("sast_whitebox")}
    assert {"sast.shell_true_string_command",
            "sast.tls_verification_disabled"} <= sast
    cicd = {c.id for c in list_checks("cicd_pipeline")}
    assert "cicd_pipeline.no_pipeline_found" in cicd
