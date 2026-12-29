"""Round 10 release-readiness guards.

Packaging, versioning, entry points, package data and changelog must stay
consistent so a clean ``pip install .`` yields a working ``webripper``
console script whose ``--version`` matches the package version.
"""

import fnmatch
import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"


def _pyproject():
    path = ROOT / "pyproject.toml"
    assert path.is_file(), "pyproject.toml missing: `pip install .` cannot work"
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _norm_dep(dep: str) -> str:
    return re.sub(r"\s+", "", dep).lower()


def test_pyproject_declares_project_and_console_script():
    data = _pyproject()
    project = data["project"]
    assert project["name"] == "webripper"
    assert project["requires-python"]
    scripts = project["scripts"]
    assert scripts["webripper"] == "app.main:main"


def test_version_single_source_of_truth():
    """Distribution version must be derived from app.__version__, not copied."""
    from app import __version__

    data = _pyproject()
    assert "version" in data["project"].get("dynamic", [])
    assert "version" not in data["project"], "version duplicated in pyproject"
    dynamic = data["tool"]["setuptools"]["dynamic"]["version"]
    assert dynamic == {"attr": "app.__version__"}
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)


def test_cli_version_matches_package_version(capsys):
    from app import __version__
    from app.cli import build_parser

    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_python_m_app_entry_point_exists():
    main_py = APP / "__main__.py"
    assert main_py.is_file(), "`python -m app` has no entry point"
    text = main_py.read_text(encoding="utf-8")
    assert "main" in text


def test_dependencies_match_requirements_txt():
    data = _pyproject()
    declared = {_norm_dep(d) for d in data["project"]["dependencies"]}
    req_lines = [
        line.strip()
        for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert declared == {_norm_dep(line) for line in req_lines}


def test_direct_third_party_imports_are_declared():
    """Modules imported directly by app/ must be declared dependencies,
    not silently relied on as transitive deps of something else."""
    data = _pyproject()
    declared_names = {
        re.split(r"[<>=!~\[]", d)[0].strip().lower().replace("_", "-")
        for d in data["project"]["dependencies"]
    }
    # import name -> distribution name for direct third-party imports in app/
    direct = {
        "aiohttp": "aiohttp",
        "bs4": "beautifulsoup4",
        "brotli": "brotli",
        "packaging": "packaging",
        "playwright": "playwright",
        "yarl": "yarl",
    }
    for module, dist in direct.items():
        pattern = re.compile(rf"^\s*(?:import|from)\s+{module}\b", re.M)
        used = any(
            pattern.search(p.read_text(encoding="utf-8", errors="ignore"))
            for p in APP.rglob("*.py")
        )
        assert used, f"test stale: {module} no longer imported"
        assert dist in declared_names, f"{module} imported but {dist} not declared"


def test_package_data_covers_every_non_python_file():
    data = _pyproject()
    package_data = data["tool"]["setuptools"]["package-data"]
    patterns = []
    for pkg, pats in package_data.items():
        base = "" if pkg in ("", "*") else pkg.replace(".", "/") + "/"
        patterns.extend(base + p for p in pats)

    uncovered = []
    for path in sorted(APP.rglob("*")):
        if not path.is_file() or path.suffix == ".py":
            continue
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(ROOT).as_posix()
        if not any(fnmatch.fnmatch(rel, pat) for pat in patterns):
            uncovered.append(rel)
    assert not uncovered, f"package data would drop: {uncovered}"


def test_manifest_includes_package_data_for_sdist():
    manifest = ROOT / "MANIFEST.in"
    assert manifest.is_file(), "MANIFEST.in missing: sdist would drop data files"
    text = manifest.read_text(encoding="utf-8")
    for needle in ("templates", "intelligence", "skill_packs", "plans"):
        assert needle in text


def test_changelog_covers_current_version_and_round_9():
    from app import __version__

    changelog = ROOT / "CHANGELOG.md"
    assert changelog.is_file(), "CHANGELOG.md missing"
    text = changelog.read_text(encoding="utf-8")
    assert __version__ in text
    assert re.search(r"round\s*9", text, re.I), "changelog not up to date through round 9"
