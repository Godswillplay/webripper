"""Wave 15 dogfood on NEW release artifacts (Go/Rust/Ruby).

Measured 2026-12-31 on gin v1.10.0 module zip (120 files), tokio
1.41.1 crate (518 files), activerecord 7.2.2 gem data (410 files),
x sast/supply/cicd/privacy, static only, never executed: 27
findings, 9 FP (33%), 5 duplicate noise. FP classes: SAST TLS-off
in Go *_test.go files (3/3, test code not compiled into the
artifact), go.sum missing-/go.mod-hash on graph-pruned transitive
modules absent from go.mod requires (3), cicd no-pipeline MEDIUM
on crate/gem artifacts (2), cicd HIGH secrets-to-untrusted for
the auto-scoped GITHUB_TOKEN alone (1, severity FP). Duplicate:
unpinned_action_tag per occurrence (13 for 8 distinct actions).
Missed real: Cargo.toml / *.gemspec manifests invisible to supply
(tokio 5 deps, 0 files scanned), Rust/Ruby SAST silently 0.
"""


def _ids(result):
    return [f.metadata.get("check_id") for f in result.findings]


# ---------------------------------------------------------------- SAST
def test_sast_go_test_files_excluded_in_dir_walk(tmp_path):
    from app.sast_whitebox import analyze_sast_paths

    (tmp_path / "main.go").write_text(
        "package main\nimport \"crypto/tls\"\n"
        "var c = &tls.Config{InsecureSkipVerify: true}\n")
    (tmp_path / "main_test.go").write_text(
        "package main\nimport \"crypto/tls\"\n"
        "var t = &tls.Config{InsecureSkipVerify: true}\n")
    result = analyze_sast_paths([str(tmp_path)])
    hits = [f for f in result.findings
            if f.metadata.get("check_id")
            == "sast.tls_verification_disabled"]
    assert len(hits) == 1, [(f.file_path, f.line_number)
                            for f in hits]
    assert hits[0].file_path == "main.go"
    # Explicitly naming the test file is the opt-in: still scanned.
    explicit = analyze_sast_paths([str(tmp_path / "main_test.go")])
    assert "sast.tls_verification_disabled" in _ids(explicit)
    # Opt-in flag scans test files in a walk too.
    opted = analyze_sast_paths([str(tmp_path)],
                               include_test_fixtures=True)
    assert _ids(opted).count(
        "sast.tls_verification_disabled") == 2


def test_sast_unsupported_language_is_info_not_silent_zero(tmp_path):
    from app.sast_whitebox import analyze_sast_paths

    (tmp_path / "lib.rs").write_text(
        "fn main() { unsafe { std::ptr::null::<u8>().read(); } }\n")
    (tmp_path / "app.rb").write_text("eval(params[:code])\n")
    result = analyze_sast_paths([str(tmp_path)])
    hits = [f for f in result.findings
            if f.metadata.get("check_id")
            == "sast.unsupported_language"]
    assert len(hits) == 1, _ids(result)
    assert hits[0].severity.value == "INFO"
    assert result.summary.get("unsupported_files") == 2


def test_sast_supported_tree_has_no_unsupported_finding(tmp_path):
    from app.sast_whitebox import analyze_sast_paths

    (tmp_path / "mod.py").write_text("x = 1\n")
    (tmp_path / "lib.rs").write_text("fn main() {}\n")
    result = analyze_sast_paths([str(tmp_path)])
    assert "sast.unsupported_language" not in _ids(result)
    assert result.summary.get("unsupported_files") == 1


# -------------------------------------------------------------- supply
_GO_SUM = (
    "example.com/direct v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
    "example.com/pruned v2.0.0 h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n")
_GO_MOD = ("module example.com/app\n\ngo 1.21\n\n"
           "require example.com/direct v1.0.0\n")


def test_supply_gosum_pruned_transitive_not_flagged():
    from app.supply_chain import analyse_supply_chain_files

    result = analyse_supply_chain_files(
        {"go.mod": _GO_MOD, "go.sum": _GO_SUM})
    hits = [i for i in result.issues
            if i.kind == "gosum-missing-gomod-hash"]
    # direct is in go.mod requires: missing companion is real.
    # pruned is absent from requires (graph pruning): not a finding.
    assert [i.package for i in hits] == ["example.com/direct"], [
        (i.kind, i.package) for i in result.issues]


def test_supply_gosum_without_gomod_still_flagged():
    from app.supply_chain import analyse_supply_chain_files

    result = analyse_supply_chain_files({"go.sum": _GO_SUM})
    hits = [i for i in result.issues
            if i.kind == "gosum-missing-gomod-hash"]
    assert {i.package for i in hits} == {
        "example.com/direct", "example.com/pruned"}


_CARGO_TOML = """\
[package]
name = "example-lib"
version = "1.0.0"
edition = "2021"

[dependencies]
bytes = "1.0.0"
pin-project-lite = { version = "0.2.11" }
tokio-macros = { version = "~2.4.0", optional = true }

[dev-dependencies]
criterion = "0.5"
"""


def test_supply_cargo_toml_deps_visible_bounded_ranges_quiet():
    from app.supply_chain import analyse_supply_chain_files

    result = analyse_supply_chain_files({"Cargo.toml": _CARGO_TOML})
    assert "Cargo.toml" in result.files_matched
    deps = {d.name: d for d in result.dependencies
            if d.ecosystem == "cargo"}
    assert set(deps) == {"bytes", "pin-project-lite",
                         "tokio-macros", "criterion"}, deps.keys()
    assert deps["bytes"].version == "1.0.0"
    assert deps["criterion"].dev is True
    # Bounded caret/tilde ranges in a published library crate are
    # intended resolution (crates ship no Cargo.lock): no finding.
    assert not [i for i in result.issues
                if i.kind == "manifest-range-unpinned"], [
        (i.kind, i.title) for i in result.issues]


def test_supply_cargo_toml_wildcard_and_unpinned_git_flagged():
    from app.supply_chain import analyse_supply_chain_files

    text = _CARGO_TOML.replace(
        'bytes = "1.0.0"',
        'bytes = "*"\nwild = { git = "https://github.com/x/y" }')
    result = analyse_supply_chain_files({"Cargo.toml": text})
    kinds = {(i.kind, i.severity.value) for i in result.issues}
    assert ("manifest-range-unpinned", "MEDIUM") in kinds, kinds
    assert ("manifest-unpinned-git-dependency", "MEDIUM") in kinds


def test_supply_gemspec_deps_visible():
    from app.supply_chain import analyse_supply_chain_files

    text = (
        "Gem::Specification.new do |spec|\n"
        "  spec.name = \"example\"\n"
        "  spec.add_dependency \"activesupport\", \"= 7.2.2\"\n"
        "  spec.add_dependency \"timeout\", \">= 0.4.0\"\n"
        "  spec.add_development_dependency \"rake\"\n"
        "end\n")
    result = analyse_supply_chain_files(
        {"example.gemspec": text})
    assert "example.gemspec" in result.files_matched
    deps = {d.name: d for d in result.dependencies
            if d.ecosystem == "gem"}
    assert set(deps) == {"activesupport", "timeout", "rake"}
    assert deps["activesupport"].version == "7.2.2"
    assert deps["rake"].dev is True
    # Unconstrained dev dep is the only range finding (aggregated).
    hits = [i for i in result.issues
            if i.kind == "manifest-range-unpinned"]
    assert len(hits) == 1 and "rake" in hits[0].description, [
        (i.kind, i.title) for i in result.issues]


# ---------------------------------------------------------------- cicd
def test_cicd_crate_and_gem_artifacts_no_pipeline_is_info(tmp_path):
    from app.cicd_pipeline import analyze_cicd_pipeline_paths

    crate = tmp_path / "crate"
    crate.mkdir()
    (crate / "Cargo.toml").write_text(
        "[package]\nname = \"x\"\nversion = \"1.0.0\"\n")
    gem = tmp_path / "gem"
    (gem / "lib").mkdir(parents=True)
    (gem / "lib" / "x.rb").write_text("module X; end\n")
    (gem / "MIT-LICENSE").write_text("MIT\n")
    (gem / "README.rdoc").write_text("= X\n")
    for path in (crate, gem):
        result = analyze_cicd_pipeline_paths([str(path)])
        hits = [f for f in result.findings
                if f.metadata.get("check_id")
                == "cicd_pipeline.no_pipeline_found"]
        assert hits and hits[0].severity.value == "INFO", (
            path, [(f.metadata.get("check_id"), f.severity.value)
                   for f in result.findings])


def test_cicd_unpinned_tag_aggregated_across_workflows(tmp_path):
    from app.cicd_pipeline import analyze_cicd_pipeline_paths

    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    body = ("name: ci\non: push\npermissions:\n  contents: read\n"
            "jobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v4\n")
    (wf / "a.yml").write_text(body)
    (wf / "b.yml").write_text(body)
    result = analyze_cicd_pipeline_paths([str(tmp_path)])
    hits = [f for f in result.findings
            if f.metadata.get("check_id")
            == "cicd_pipeline.unpinned_action_tag"]
    assert len(hits) == 1, [(f.title, f.file_path) for f in hits]
    assert hits[0].metadata.get("occurrences") == 2


def test_cicd_github_token_only_is_medium_other_secret_high():
    from app.cicd_pipeline import analyze_cicd_pipeline

    def run(secret):
        text = ("name: release\non: push\npermissions:\n"
                "  contents: write\njobs:\n  b:\n"
                "    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: goreleaser/goreleaser-action@v5\n"
                "        with:\n"
                f"          token: ${{{{ secrets.{secret} }}}}\n")
        result = analyze_cicd_pipeline(text, source="release.yml")
        return [f for f in result.findings
                if f.metadata.get("check_id")
                == "cicd_pipeline.secrets_to_untrusted_action"]

    token_only = run("GITHUB_TOKEN")
    assert token_only and \
        token_only[0].severity.value == "MEDIUM", [
            (f.title, f.severity.value) for f in token_only]
    other = run("DEPLOY_KEY")
    assert other and other[0].severity.value == "HIGH"
