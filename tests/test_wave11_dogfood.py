"""Wave 11 dogfood rerun FP fixes.

Measured on WebRipper/GameCleaner/Unfolder x sast/supply/cicd/privacy:
106 findings at wave11 base (was 693 pre-Wave7). Remaining FP classes:
privacy lane headlining source-tree self-reference (62), SAST argv
operator paths at HIGH (6 + 1 duplicate), supply unpinned duplicates
across manifests (14), TLS flag in governed probing code (1).
"""
import json


def _ids(result):
    return [f.metadata.get("check_id") for f in result.findings]


# ---------------------------------------------------------------- SAST
def test_sast_argv_path_is_operator_info_not_high():
    from app.sast_whitebox import analyze_sast

    src = ("import sys\n"
           "def main():\n"
           "    path = sys.argv[1]\n"
           "    return open(path).read()\n")
    result = analyze_sast({"cli.py": src})
    hits = [f for f in result.findings
            if f.metadata.get("check_id") == "sast.path_traversal_taint"]
    assert len(hits) == 1, _ids(result)
    assert hits[0].severity.value == "INFO"
    assert "request data" not in hits[0].title
    assert hits[0].metadata.get("source_kind") == "operator"


def test_sast_remote_path_stays_high():
    from app.sast_whitebox import analyze_sast

    src = ("from flask import request\n"
           "def view():\n"
           "    return open(request.args.get('f')).read()\n")
    result = analyze_sast({"app.py": src})
    hits = [f for f in result.findings
            if f.metadata.get("check_id") == "sast.path_traversal_taint"]
    assert hits and hits[0].severity.value == "HIGH"
    assert hits[0].metadata.get("source_kind") == "remote"


def test_sast_same_sink_two_argv_sources_deduped():
    from app.sast_whitebox import analyze_sast

    # Two operator sources reach one sink (dogfood: cli.py open(out_path)
    # reported twice from two sys.argv entry points).
    src = ("import sys\n"
           "def write(path):\n"
           "    with open(path, 'w') as fh:\n"
           "        fh.write('x')\n"
           "def main():\n"
           "    write(sys.argv[1])\n"
           "def other():\n"
           "    write(sys.argv[2])\n")
    result = analyze_sast({"cli.py": src})
    hits = [f for f in result.findings
            if f.metadata.get("check_id") == "sast.path_traversal_taint"]
    assert len(hits) == 1, [(f.file_path, f.line_number) for f in hits]


def test_sast_input_command_still_reported_as_info():
    from app.sast_whitebox import analyze_sast

    result = analyze_sast([{"path": "b.py", "content":
                            "import os\nos.system(input())\n"}])
    hits = [f for f in result.findings
            if f.metadata.get("check_id")
            == "sast.command_injection_taint"]
    assert hits and hits[0].severity.value == "INFO"


def test_sast_tls_governed_probing_context_exempt():
    from app.sast_whitebox import analyze_sast

    governed = (
        "import ssl\n"
        "class ChainExecutor:\n"
        "    def __init__(self, settings):\n"
        "        self.allowlist = TargetAllowlist.parse(\n"
        "            settings.scope_hosts)\n"
        "        self.kill = KillSwitch(path=settings.kill_file)\n"
        "        self.target = settings.target\n"
        "        self._ctx = ssl.create_default_context()\n"
        "        self._ctx.check_hostname = False\n"
        "        self._ctx.verify_mode = ssl.CERT_NONE\n")
    result = analyze_sast({"app/chain_executor.py": governed})
    assert "sast.tls_verification_disabled" not in _ids(result)
    # Plain client code mentioning a target is still flagged.
    plain = ("import ssl\n"
             "target = 'https://api.example.com'\n"
             "ctx = ssl.create_default_context()\n"
             "ctx.check_hostname = False\n"
             "ctx.verify_mode = ssl.CERT_NONE\n")
    flagged = analyze_sast({"app/client.py": plain})
    assert "sast.tls_verification_disabled" in _ids(flagged)


# -------------------------------------------------------------- supply
def test_supply_unpinned_deduped_across_manifests():
    from app.supply_chain import analyse_supply_chain_files

    result = analyse_supply_chain_files({
        "requirements.txt": "requests>=2.0\nflask>=3.0\n",
        "pyproject.toml": (
            "[project]\nname = 'x'\n"
            "dependencies = ['requests>=2.0']\n"),
        "setup.py": (
            "from setuptools import setup\n"
            "setup(install_requires=['flask>=3.0', 'requests>=2.1'])\n"),
    })
    unpinned = [i for i in result.issues
                if i.kind == "requirements-unpinned"]
    by_pkg = {}
    for issue in unpinned:
        by_pkg.setdefault(issue.package, []).append(issue)
    # requests>=2.0 declared twice -> one issue naming both manifests;
    # requests>=2.1 is a different spec -> separate issue.
    assert len(by_pkg["requests"]) == 2, [
        (i.evidence, i.file_path) for i in by_pkg["requests"]]
    merged = next(i for i in by_pkg["requests"]
                  if "2.0" in i.evidence)
    locations = [merged.file_path] + list(
        merged.metadata.get("also_declared_in") or [])
    assert any("pyproject.toml" in loc for loc in locations), locations
    assert any("requirements.txt" in loc for loc in locations), locations
    assert len(by_pkg["flask"]) == 1


# ------------------------------------------------------------- privacy
def test_privacy_source_tree_is_no_input_info(tmp_path):
    from app.privacy import analyze_privacy_paths

    (tmp_path / "README.md").write_text(
        "# Tool\nPrivacy lane detects session replay, emotion "
        "recognition and indefinite retention. "
        '<a href="https://example.com/x">badge</a>\n')
    (tmp_path / "LICENSE").write_text("MIT License\n")
    pkg = tmp_path / "app"
    pkg.mkdir()
    (pkg / "main.py").write_text(
        "import sys\nprint(sys.argv)\n")
    (pkg / "detectors.py").write_text(
        "NOTE = 'browser fingerprinting and session replay'\n")
    result = analyze_privacy_paths([str(tmp_path)])
    kinds = [f.metadata.get("kind") for f in result.findings]
    assert kinds == ["privacy-source-tree-input"], kinds
    assert result.findings[0].severity.value == "INFO"
    assert result.summary.get("source_tree_input") is True


def test_privacy_big_codebase_with_stray_csv_still_gated(tmp_path):
    from app.privacy import analyze_privacy_paths

    pkg = tmp_path / "app"
    (pkg / "data").mkdir(parents=True)
    for i in range(25):
        (pkg / f"mod{i}.py").write_text("print('x')\n")
    (pkg / "data" / "intel.csv").write_text(
        "name,email\nReal Person,real.person@acme-corp.com\n")
    result = analyze_privacy_paths([str(tmp_path)])
    kinds = [f.metadata.get("kind") for f in result.findings]
    assert kinds == ["privacy-source-tree-input"], kinds


def test_privacy_dataset_dir_still_analysed(tmp_path):
    from app.privacy import analyze_privacy_paths

    (tmp_path / "customers.csv").write_text(
        "name,email\nReal Person,real.person@acme-corp.com\n")
    (tmp_path / "export.py").write_text("print('export')\n")
    (tmp_path / "clean.py").write_text("print('clean')\n")
    result = analyze_privacy_paths([str(tmp_path)])
    kinds = {f.metadata.get("kind") for f in result.findings}
    assert "privacy-pii-email" in kinds, kinds
    assert "privacy-source-tree-input" not in kinds


def test_privacy_explicit_file_still_analysed(tmp_path):
    from app.privacy import analyze_privacy_paths

    page = tmp_path / "page.html"
    page.write_text(
        "<html><body>session replay enabled, contact "
        "real.person@acme-corp.com</body></html>\n")
    result = analyze_privacy_paths([str(page)])
    kinds = {f.metadata.get("kind") for f in result.findings}
    assert "privacy-pii-email" in kinds, kinds


def test_privacy_session_replay_modifier_guard():
    from app.privacy import analyze_privacy

    # Authz "two-session replay" is not session-replay tracking.
    result = analyze_privacy(
        "two-session replay (owner+stranger) calibrated\n"
        "two_session_replay_requests: 12\n")
    kinds = {f.metadata.get("kind") for f in result.findings}
    assert "privacy-session-replay" not in kinds, kinds
    real = analyze_privacy("session replay enabled via vendor SDK\n")
    kinds = {f.metadata.get("kind") for f in real.findings}
    assert "privacy-session-replay" in kinds, kinds


def test_new_privacy_check_in_catalog():
    from app.check_catalog import list_checks

    privacy = {c.id for c in list_checks("privacy")}
    assert "privacy-source-tree-input" in privacy
    json.dumps(sorted(privacy))  # serialisable sanity
