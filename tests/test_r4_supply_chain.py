"""Round 4 Supply Chain lane tests (fixtures-only, offline).

Covers:
1. Dependency confusion detection (npm, pip/Pipfile/poetry, mixed registries,
   offline public registry catalog overlap, secret/token redaction).
2. Lockfile integrity auditing (package-lock, yarn, pnpm, requirements.txt,
   Pipfile.lock, poetry.lock, composer.lock, Gemfile.lock, go.sum, Cargo.lock,
   and manifest/lockfile drift).
3. SBOM generation (CycloneDX 1.5 JSON and SPDX 2.3 JSON with spec-compliant
   PURLs, normalized hashes, dependencies, embedded vulns, determinism).
4. Vulnerable dependency matching against offline intel (curated multi-ecosystem
   DB, embedded intel.db CISA KEV with FP guards, local advisory feed JSON,
   deduplication).
5. SupplyChainScanner, CVEScanner scoped-package FP fix, worker/CLI integration.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from app.models import FileResult, RipReport, RipperSettings, Severity

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "supply_chain"
NPM_VULN = FIXTURES / "npm_vulnerable"
NPM_CLEAN = FIXTURES / "npm_clean"
YARN_PNPM = FIXTURES / "yarn_and_pnpm"
PY_MIXED = FIXTURES / "python_mixed"
POLYGLOT = FIXTURES / "polyglot_locks"
INTEL_DIR = FIXTURES / "offline_intel"
INTEL_DB = Path(__file__).resolve().parent.parent / "app" / "intelligence" / "intel.db"


# ---------------------------------------------------------------------------
# 1. Dependency confusion
# ---------------------------------------------------------------------------

def test_npm_dependency_confusion_and_npmrc_redaction():
    from app.supply_chain import analyse_supply_chain, load_registry_catalog

    catalog = load_registry_catalog(str(INTEL_DIR / "registry_catalog.json"))
    res = analyse_supply_chain(str(NPM_VULN), registry_catalog=catalog, use_intel_db=False)
    kinds = {i.kind for i in res.issues}

    assert "npmrc-insecure-registry" in kinds
    assert "npmrc-unscoped-private-registry" in kinds
    assert "npmrc-missing-scope-registry" in kinds
    assert "npmrc-exposed-auth-token" in kinds
    assert "dependency-confusion-public-overlap" in kinds

    # Public registry overlap flags acme-internal-telemetry (1.0.0 vs public 99.0.0)
    overlap = [
        i for i in res.issues
        if i.kind == "dependency-confusion-public-overlap"
        and i.package == "acme-internal-telemetry"
    ]
    assert overlap, f"Expected overlap finding for acme-internal-telemetry, got {res.issues}"
    assert overlap[0].severity in (Severity.HIGH, Severity.CRITICAL)
    assert "99.0.0" in overlap[0].evidence

    # Secrets must be redacted everywhere (issues, SBOM, serialized dict)
    raw = json.dumps(res.to_dict())
    assert "npm_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE12" not in raw
    assert "supersecret_query_tok_12345" not in raw


def test_python_dependency_confusion_sources_and_catalog():
    from app.supply_chain import analyse_supply_chain, load_registry_catalog

    catalog = load_registry_catalog(str(INTEL_DIR / "registry_catalog.json"))
    res = analyse_supply_chain(str(PY_MIXED), registry_catalog=catalog, use_intel_db=False)
    kinds = {i.kind for i in res.issues}

    assert "pip-extra-index-url" in kinds
    assert "pip-insecure-index" in kinds
    assert "pip-trusted-host" in kinds
    assert "pipfile-multi-source" in kinds
    assert "pipfile-ssl-verify-disabled" in kinds
    assert "poetry-supplemental-source" in kinds
    assert "dependency-confusion-public-overlap" in kinds

    py_overlap = [
        i for i in res.issues
        if i.kind == "dependency-confusion-public-overlap"
        and i.package == "acme-secret-helper"
    ]
    assert py_overlap
    assert py_overlap[0].ecosystem == "pypi"


def test_clean_npm_fixture_has_zero_issues():
    from app.supply_chain import analyse_supply_chain, load_registry_catalog

    catalog = load_registry_catalog(str(INTEL_DIR / "registry_catalog.json"))
    res = analyse_supply_chain(str(NPM_CLEAN), registry_catalog=catalog, use_intel_db=False)
    assert res.issues == [], f"Expected zero issues on clean fixture, got: {[i.to_dict() for i in res.issues]}"
    assert len(res.dependencies) == 3


# ---------------------------------------------------------------------------
# 2. Lockfile integrity
# ---------------------------------------------------------------------------

def test_npm_lockfile_integrity_and_manifest_drift():
    from app.supply_chain import analyse_supply_chain

    res = analyse_supply_chain(str(NPM_VULN), use_intel_db=False)
    by_kind = {}
    for issue in res.issues:
        by_kind.setdefault(issue.kind, []).append(issue)

    assert "lockfile-missing-integrity" in by_kind
    assert any(i.package == "express" for i in by_kind["lockfile-missing-integrity"])
    # Workspace link entries must NOT be flagged for missing integrity
    assert not any(i.package == "workspace-lib" for i in by_kind["lockfile-missing-integrity"])

    assert "lockfile-weak-hash" in by_kind
    assert any(i.package == "axios" for i in by_kind["lockfile-weak-hash"])

    assert "lockfile-malformed-integrity" in by_kind
    assert [i.package for i in by_kind["lockfile-malformed-integrity"]] == ["@acme/internal-auth"]

    assert "lockfile-insecure-url" in by_kind
    assert any(i.package == "axios" for i in by_kind["lockfile-insecure-url"])

    assert "lockfile-ip-literal-host" in by_kind
    assert any(i.package == "minimist" for i in by_kind["lockfile-ip-literal-host"])

    assert "lockfile-unpinned-vcs" in by_kind
    assert any(i.package == "handlebars" for i in by_kind["lockfile-unpinned-vcs"])

    assert "manifest-lockfile-missing" in by_kind
    assert any(i.package == "missing-from-lock" for i in by_kind["manifest-lockfile-missing"])

    assert "manifest-lockfile-mismatch" in by_kind
    assert any(i.package == "drifted-pkg" for i in by_kind["manifest-lockfile-mismatch"])


def test_yarn_and_pnpm_lockfile_integrity():
    from app.supply_chain import analyse_supply_chain

    res = analyse_supply_chain(str(YARN_PNPM), use_intel_db=False)
    pairs = {(i.kind, i.package) for i in res.issues}

    # yarn.lock v1
    assert ("lockfile-missing-integrity", "jquery") in pairs
    assert ("lockfile-insecure-url", "moment") in pairs
    assert ("lockfile-weak-hash", "moment") in pairs
    assert ("lockfile-unpinned-vcs", "custom-lib") in pairs

    # pnpm-lock.yaml
    assert ("lockfile-weak-hash", "lodash") in pairs
    assert ("lockfile-insecure-url", "lodash") in pairs
    assert ("lockfile-missing-integrity", "no-hash-pkg") in pairs


def test_python_lockfile_integrity():
    from app.supply_chain import analyse_supply_chain

    res = analyse_supply_chain(str(PY_MIXED), use_intel_db=False)
    pairs = {(i.kind, i.package) for i in res.issues}
    kinds = {i.kind for i in res.issues}

    # requirements.txt
    assert "requirements-mixed-hashes" in kinds
    assert ("lockfile-weak-hash", "urllib3") in pairs
    assert ("lockfile-missing-integrity", "pyyaml") in pairs
    assert ("requirements-unpinned", "flask-cors") in pairs
    assert ("requirements-unpinned", "django") in pairs
    assert ("lockfile-unpinned-vcs", "internal-sdk") in pairs

    # Pipfile.lock
    assert ("lockfile-missing-integrity", "jinja2") in pairs
    assert ("lockfile-weak-hash", "werkzeug") in pairs

    # poetry.lock
    assert ("lockfile-missing-integrity", "unhashed-pkg") in pairs
    assert ("lockfile-weak-hash", "weak-pkg") in pairs


def test_polyglot_lockfile_integrity():
    from app.supply_chain import analyse_supply_chain

    res = analyse_supply_chain(str(POLYGLOT), use_intel_db=False)
    pairs = {(i.kind, i.package) for i in res.issues}

    # composer.lock
    assert ("lockfile-missing-integrity", "guzzlehttp/guzzle") in pairs
    assert ("lockfile-insecure-url", "guzzlehttp/guzzle") in pairs
    assert ("lockfile-unpinned-vcs", "guzzlehttp/guzzle") in pairs

    # Gemfile.lock
    assert any(i.kind == "lockfile-insecure-url" and "Gemfile.lock" in i.file_path for i in res.issues)
    assert any(i.kind == "gemfile-missing-checksums" for i in res.issues)

    # go.sum
    assert ("lockfile-malformed-integrity", "golang.org/x/net") in pairs
    assert ("gosum-missing-gomod-hash", "github.com/unpaired/pkg") in pairs

    # Cargo.lock
    assert ("lockfile-missing-integrity", "missing-sum") in pairs
    assert ("lockfile-malformed-integrity", "bad-sum") in pairs
    assert ("lockfile-unpinned-vcs", "git-unpinned") in pairs


# ---------------------------------------------------------------------------
# 3. SBOM generation (CycloneDX 1.5 & SPDX 2.3)
# ---------------------------------------------------------------------------

def test_cyclonedx_and_spdx_sbom_generation():
    from app.supply_chain import (
        analyse_supply_chain,
        build_purl,
        load_advisory_feed,
    )

    assert build_purl("npm", "@acme/internal-auth", "2.0.0") == "pkg:npm/%40acme/internal-auth@2.0.0"
    assert build_purl("pypi", "Flask_CORS", "3.0.10") == "pkg:pypi/flask-cors@3.0.10"
    assert build_purl("golang", "github.com/gin-gonic/gin", "v1.9.0") == "pkg:golang/github.com/gin-gonic/gin@v1.9.0"
    assert build_purl("cargo", "serde", "1.0.188") == "pkg:cargo/serde@1.0.188"
    assert build_purl("composer", "symfony/http-kernel", "5.4.19") == "pkg:composer/symfony/http-kernel@5.4.19"
    assert build_purl("gem", "nokogiri", "1.13.5") == "pkg:gem/nokogiri@1.13.5"

    feed = load_advisory_feed(str(INTEL_DIR / "advisory_feed.json"))
    res1 = analyse_supply_chain(str(NPM_VULN), advisory_feed=feed, use_intel_db=False)
    res2 = analyse_supply_chain(str(NPM_VULN), advisory_feed=feed, use_intel_db=False)

    cdx = res1.sbom_cyclonedx
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.5"
    assert cdx["metadata"]["component"]["name"] == "acme-web-portal"
    purls = {c["purl"] for c in cdx["components"]}
    assert "pkg:npm/lodash@4.17.15" in purls
    assert "pkg:npm/%40acme/internal-auth@2.0.0" in purls
    assert cdx["vulnerabilities"], "Expected offline vulnerabilities embedded in CycloneDX SBOM"
    vuln_ids = {v["id"] for v in cdx["vulnerabilities"]}
    assert "GHSA-fixture-0001" in vuln_ids
    # Deterministic components ordering
    assert [c["purl"] for c in res1.sbom_cyclonedx["components"]] == [
        c["purl"] for c in res2.sbom_cyclonedx["components"]
    ]
    # No leaked secrets in SBOM
    cdx_raw = json.dumps(cdx)
    assert "supersecret_query_tok_12345" not in cdx_raw
    assert "npm_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE12" not in cdx_raw

    spdx = res1.sbom_spdx
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert spdx["dataLicense"] == "CC0-1.0"
    assert spdx["SPDXID"] == "SPDXRef-DOCUMENT"
    assert spdx["packages"]
    assert any(r["relationshipType"] == "DESCRIBES" for r in spdx["relationships"])
    spdx_purls = {
        ref["referenceLocator"]
        for pkg in spdx["packages"]
        for ref in pkg.get("externalRefs", [])
        if ref.get("referenceType") == "purl"
    }
    assert "pkg:npm/lodash@4.17.15" in spdx_purls
    assert "supersecret_query_tok_12345" not in json.dumps(spdx)


# ---------------------------------------------------------------------------
# 4. Vulnerable dependency matching (offline intel)
# ---------------------------------------------------------------------------

def test_offline_vuln_matching_curated_and_advisory_feed():
    from app.supply_chain import analyse_supply_chain, load_advisory_feed

    feed = load_advisory_feed(str(INTEL_DIR / "advisory_feed.json"))

    npm_res = analyse_supply_chain(str(NPM_VULN), advisory_feed=feed, use_intel_db=False)
    npm_vulns = {i.vuln_id for i in npm_res.issues if i.kind == "vulnerable-dependency"}
    assert "CVE-2021-23337" in npm_vulns   # lodash 4.17.15
    assert "CVE-2023-45857" in npm_vulns   # axios 1.5.0
    assert "CVE-2022-24999" in npm_vulns   # express 4.17.1
    assert "CVE-2021-23369" in npm_vulns   # handlebars 4.7.6
    assert "GHSA-fixture-0001" in npm_vulns  # @acme/internal-auth 2.0.0 from feed

    py_res = analyse_supply_chain(str(PY_MIXED), advisory_feed=feed, use_intel_db=False)
    py_vulns = {i.vuln_id for i in py_res.issues if i.kind == "vulnerable-dependency"}
    assert "CVE-2023-32681" in py_vulns    # requests 2.28.0
    assert "CVE-2021-33503" in py_vulns    # urllib3 1.26.4
    assert "CVE-2020-14343" in py_vulns    # PyYAML 5.3.1 (normalized)
    assert "OSV-fixture-0002" in py_vulns  # acme-secret-helper 1.0.0 from feed (name normalized)

    # Cargo feed match
    poly_res = analyse_supply_chain(str(POLYGLOT), advisory_feed=feed, use_intel_db=False)
    poly_vulns = {i.vuln_id for i in poly_res.issues if i.kind == "vulnerable-dependency"}
    assert "CVE-2024-99003" in poly_vulns  # serde 1.0.188 from feed


def test_offline_intel_db_kev_matching_with_fp_guards(tmp_path):
    from app.supply_chain import Dependency, match_offline_vulnerabilities

    # Synthetic mini intel.db to test KEV matching deterministically + real intel.db check
    db_path = tmp_path / "mini_intel.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE cisa_kev (cve_id TEXT PRIMARY KEY, vendor TEXT, product TEXT, "
        "vuln_name TEXT, short_description TEXT, required_action TEXT, notes TEXT, "
        "cwes TEXT, date_added TEXT, tech_stack TEXT)"
    )
    conn.execute(
        "INSERT INTO cisa_kev VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "CVE-2021-44228", "Apache", "Log4j2", "Apache Log4j2 JNDI RCE",
            "Log4j2 allows RCE via JNDI lookup.", "Upgrade to 2.17.1", "",
            "CWE-917", "2021-12-10", "[]",
        ),
    )
    conn.execute(
        "INSERT INTO cisa_kev VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "CVE-2023-99999", "AcmeAppliance", "Core", "Acme Core Bug",
            "Appliance bug.", "Patch appliance", "",
            "CWE-20", "2023-01-01", "[]",
        ),
    )
    conn.commit()
    conn.close()

    deps = [
        Dependency(name="log4j-core", version="2.14.1", ecosystem="maven", group="org.apache.logging.log4j", source_file="pom.xml"),
        Dependency(name="core", version="1.0.0", ecosystem="npm", source_file="package-lock.json"),
        Dependency(name="requests", version="2.32.3", ecosystem="pypi", source_file="requirements.txt"),
    ]
    issues = match_offline_vulnerabilities(deps, intel_db_path=str(db_path), use_intel_db=True)
    assert any(i.vuln_id == "CVE-2021-44228" and i.package == "log4j-core" for i in issues)
    # Generic name "core" MUST NOT falsely match AcmeAppliance Core KEV entry
    assert not any(i.vuln_id == "CVE-2023-99999" for i in issues)

    # Also verify real bundled intel.db works offline with zero errors
    assert INTEL_DB.is_file()
    real_deps = [
        Dependency(name="struts2-core", version="2.5.30", ecosystem="maven", group="org.apache.struts", source_file="pom.xml"),
        Dependency(name="requests", version="2.32.3", ecosystem="pypi", source_file="requirements.txt"),
    ]
    real_issues = match_offline_vulnerabilities(real_deps, use_intel_db=True)
    assert any(i.package == "struts2-core" and "KEV" in i.source.upper() for i in real_issues)
    assert not any(i.package == "requests" for i in real_issues)


# ---------------------------------------------------------------------------
# 5. SupplyChainScanner, CVEScanner scoped FP fix, CLI integration
# ---------------------------------------------------------------------------

def test_supply_chain_scanner_mirrors_and_local_dir(tmp_path):
    from app.scanners.supply_chain import SupplyChainScanner

    pkg = (NPM_VULN / "package.json").read_text(encoding="utf-8")
    lock = (NPM_VULN / "package-lock.json").read_text(encoding="utf-8")
    npmrc = (NPM_VULN / ".npmrc").read_text(encoding="utf-8")

    p1 = tmp_path / "package.json"
    p2 = tmp_path / "package-lock.json"
    p3 = tmp_path / ".npmrc"
    p1.write_text(pkg, encoding="utf-8")
    p2.write_text(lock, encoding="utf-8")
    p3.write_text(npmrc, encoding="utf-8")

    report = RipReport(
        url="http://127.0.0.1:8080",
        files=[
            FileResult(url="http://127.0.0.1:8080/package.json", local_path=str(p1), status=200),
            FileResult(url="http://127.0.0.1:8080/package-lock.json", local_path=str(p2), status=200),
            FileResult(url="http://127.0.0.1:8080/.npmrc", local_path=str(p3), status=200),
        ],
    )
    settings = RipperSettings(url="http://127.0.0.1:8080", scan_supply_chain=True)
    scanner = SupplyChainScanner(report, settings)
    result = scanner.scan()

    assert result.scanner_name == "supply_chain"
    assert result.findings
    assert all(f.tier == "observed" for f in result.findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert result.metadata["sbom_cyclonedx"]["bomFormat"] == "CycloneDX"
    assert result.metadata["sbom_spdx"]["spdxVersion"] == "SPDX-2.3"
    assert "npm_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE12" not in json.dumps(result.to_dict())


def test_cves_scanner_does_not_strip_scoped_npm_package_name(tmp_path):
    from app.scanners.cves import CVEScanner

    pkg_file = tmp_path / "package.json"
    pkg_file.write_text(
        json.dumps({"dependencies": {"@evil-org/lodash": "1.0.0", "lodash": "4.17.15"}}),
        encoding="utf-8",
    )
    report = RipReport(
        url="http://127.0.0.1",
        files=[FileResult(url="http://127.0.0.1/package.json", local_path=str(pkg_file), status=200)],
    )
    techs = CVEScanner(report, RipperSettings(url="http://127.0.0.1"))._gather_detected_tech()
    assert techs.get("lodash") == "4.17.15"
    assert "@evil-org/lodash" in techs or "lodash" in techs
    # If ONLY the scoped impostor is present, it must NOT resolve as unscoped "lodash"
    pkg_only = tmp_path / "package_only" / "package.json"
    pkg_only.parent.mkdir()
    pkg_only.write_text(json.dumps({"dependencies": {"@evil-org/lodash": "1.0.0"}}), encoding="utf-8")
    report2 = RipReport(
        url="http://127.0.0.1",
        files=[FileResult(url="http://127.0.0.1/package.json", local_path=str(pkg_only), status=200)],
    )
    techs2 = CVEScanner(report2, RipperSettings(url="http://127.0.0.1"))._gather_detected_tech()
    assert "lodash" not in techs2


def test_cli_supply_chain_only_and_sbom_export(tmp_path):
    from app.cli import run_cli

    sbom_path = tmp_path / "bom.json"
    json_out = tmp_path / "report.json"
    code = run_cli([
        "--supply-chain-dir", str(NPM_VULN),
        "--sbom-format", "cyclonedx",
        "--sbom-out", str(sbom_path),
        "--registry-catalog", str(INTEL_DIR / "registry_catalog.json"),
        "--advisory-feed", str(INTEL_DIR / "advisory_feed.json"),
        "--json", str(json_out),
    ])
    assert code in (0, 2)
    assert sbom_path.is_file()
    bom = json.loads(sbom_path.read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert "supply_chain" in report
    assert report["supply_chain"]["summary"]["issues"] > 0


def test_osv_advisory_feed_and_pom_xxe_safety(tmp_path):
    from app.supply_chain import analyse_supply_chain_files

    osv_feed = [
        {
            "id": "GHSA-osv-test-1",
            "aliases": ["CVE-2024-88888"],
            "summary": "OSV range test vulnerability",
            "cvss": 8.4,
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "demo_pkg"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "1.0.0"}, {"fixed": "1.5.0"}],
                        }
                    ],
                }
            ],
        }
    ]
    pom_xxe = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        '<project><dependencies><dependency>'
        '<groupId>org.apache.logging.log4j</groupId>'
        '<artifactId>log4j-core</artifactId>'
        '<version>2.14.1</version>'
        '</dependency></dependencies></project>'
    )
    pom_clean = (
        '<project><dependencies><dependency>'
        '<groupId>org.apache.logging.log4j</groupId>'
        '<artifactId>log4j-core</artifactId>'
        '<version>2.14.1</version>'
        '</dependency></dependencies></project>'
    )
    res_xxe = analyse_supply_chain_files(
        {"pom.xml": pom_xxe, "requirements.txt": "demo-pkg==1.2.3\n"},
        advisory_feed=osv_feed,
        use_intel_db=False,
    )
    # DTD/ENTITY pom.xml refused safely
    assert not any(d.ecosystem == "maven" for d in res_xxe.dependencies)
    # OSV range match hits normalized demo-pkg 1.2.3
    assert any(i.vuln_id == "GHSA-osv-test-1" and i.fix_version == "1.5.0" for i in res_xxe.issues)

    res_pom = analyse_supply_chain_files(
        {"pom.xml": pom_clean},
        use_intel_db=True,
    )
    assert any(i.vuln_id == "CVE-2021-44228" and i.package == "log4j-core" for i in res_pom.issues)


def test_query_hashed_mirrored_lockfile_and_spdx_both_export(tmp_path):
    from app.cli import run_cli
    from app.scanners.supply_chain import SupplyChainScanner

    lock_text = (NPM_VULN / "package-lock.json").read_text(encoding="utf-8")
    p_lock = tmp_path / "package-lock__deadbeef.json"
    p_lock.write_text(lock_text, encoding="utf-8")

    report = RipReport(
        url="http://127.0.0.1:8080",
        files=[
            FileResult(
                url="http://127.0.0.1:8080/package-lock.json?v=1",
                local_path=str(p_lock),
                status=200,
            )
        ],
    )
    result = SupplyChainScanner(report, RipperSettings(url="http://127.0.0.1:8080", scan_supply_chain=True)).scan()
    assert result.metadata["summary"]["dependencies"] > 0
    assert result.metadata["summary"]["issues"] > 0

    sbom_both = tmp_path / "both.json"
    code = run_cli([
        "--supply-chain-dir", str(NPM_CLEAN),
        "--sbom-format", "both",
        "--sbom-out", str(sbom_both),
        "-q",
    ])
    assert code == 0
    payload = json.loads(sbom_both.read_text(encoding="utf-8"))
    assert payload["cyclonedx"]["bomFormat"] == "CycloneDX"
    assert payload["spdx"]["spdxVersion"] == "SPDX-2.3"
    # Clean fixture sha512 hashes normalized into both CycloneDX and SPDX
    assert all(c.get("hashes") for c in payload["cyclonedx"]["components"])
    pkgs_with_purl = [p for p in payload["spdx"]["packages"] if p.get("externalRefs")]
    assert all(p.get("checksums") for p in pkgs_with_purl)


def test_supply_chain_worker_alias_and_missing_dir(tmp_path):
    from app.supply_chain import analyse_supply_chain
    from app.worker import RipperWorker

    missing = analyse_supply_chain(str(tmp_path / "does_not_exist"))
    assert missing.errors

    # Verify CLI validates --scanners supply-chain / sbom aliases
    from app.cli import _VALID_SCANNERS, build_parser
    assert {"supply_chain", "supply-chain", "sbom", "deps"}.issubset(_VALID_SCANNERS)
    opts = build_parser().parse_args(["http://127.0.0.1:8080", "--scanners", "sbom"])
    assert opts.scanners == "sbom"

    # Verify RipperWorker accepts alias "sbom"
    settings = RipperSettings(url="http://127.0.0.1:8080", active_scanners=["sbom"])
    worker = RipperWorker(settings)
    assert worker.settings.active_scanners == ["sbom"]

