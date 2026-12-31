"""Wave 13: mobile D4 (corpus discovery + version differential) and
the npm range-unpinned supply FN fix.

Offline, synthetic snapshots only.  Discovery is corpus-seeded: it
finds relationships inside supplied artifacts, never crawls stores.
"""
from __future__ import annotations

import json


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _app(pkg, signer="aa" * 32, **over):
    snap = {
        "package_id": pkg, "platform": "android",
        "version_name": "1.0", "version_code": "10",
        "min_sdk": 26, "target_sdk": 34,
        "permissions": ["android.permission.INTERNET"],
        "exported_components": [],
        "url_schemes": [], "associated_domains": [],
        "discovered_urls": [], "sdk_inventory": [],
        "signing": {"schemes": ["v2", "v3"],
                    "certificates": [{"fingerprint": signer}]},
        "network_config": {"uses_cleartext_traffic": False,
                           "pinned_domains": [], "cleartext_domains": []},
        "posture": {"debuggable": False, "allow_backup": False,
                    "test_only": False},
    }
    snap.update(over)
    return snap


# ------------------------------------------------------------- discovery
def test_discovery_corpus_graph_and_collisions():
    from app.mobile import discover_mobile_corpus

    corpus = [
        _app("com.acme.wallet", url_schemes=["acmewallet://pay"],
             associated_domains=["wallet.acme.example"],
             discovered_urls=["https://api.acme.example/v1",
                              "https://wallet.acme.example/login"]),
        _app("com.acme.wa11et", signer="bb" * 32,
             url_schemes=["acmewallet://pay"],
             associated_domains=["wallet.acme.example"],
             discovered_urls=["https://collect.evil.invalid/login",
                              "http://legacy.acme.example/api"]),
        _app("com.acme.wallet", signer="cc" * 32, version_code="9"),
    ]
    findings, inventory = discover_mobile_corpus(corpus)
    found = _ids(findings)
    assert "mobile.discovery.lookalike_package_id" in found
    assert "mobile.discovery.scheme_collision" in found
    assert "mobile.discovery.applink_domain_multiple_signers" in found
    assert "mobile.discovery.same_package_multiple_signers" in found
    assert "mobile.discovery.credential_endpoint_foreign_host" in found
    assert "mobile.discovery.cleartext_endpoint_discovered" in found
    assert inventory["packages"] == ["com.acme.wa11et",
                                     "com.acme.wallet"]
    assert inventory["intel_version"]
    assert all(f.tier == "observed" for f in findings)


def test_discovery_family_outlier_sdk_skew_authority_component():
    from app.mobile import discover_mobile_corpus

    signer = "dd" * 32
    corpus = [
        _app("com.acme.one", signer=signer,
             permissions=["android.permission.READ_SMS"],
             exported_components=[{
                 "name": "com.acme.SyncProvider", "type": "provider",
                 "permission": "",
                 "authorities": "com.acme.provider"}],
             sdk_inventory=[{"name": "TrackerX", "version": "2.1.0",
                             "tracker": True}]),
        _app("com.acme.two", signer=signer,
             exported_components=[{
                 "name": "com.acme.SyncProvider", "type": "provider",
                 "permission": "",
                 "authorities": "com.acme.provider"}],
             sdk_inventory=[{"name": "TrackerX", "version": "4.0.0",
                             "tracker": True}]),
        _app("com.acme.three", signer=signer),
    ]
    findings, _ = discover_mobile_corpus(corpus)
    found = _ids(findings)
    assert "mobile.discovery.permission_outlier_in_family" in found
    assert "mobile.discovery.sdk_version_skew" in found
    assert "mobile.discovery.provider_authority_collision" in found
    assert "mobile.discovery.exported_component_collision" in found


def test_discovery_clean_family_and_generic_schemes_no_findings():
    from app.mobile import discover_mobile_corpus

    signer = "ee" * 32
    corpus = [
        _app("com.acme.alpha", signer=signer,
             url_schemes=["mailto://", "https://acme.example"],
             associated_domains=["acme.example"],
             discovered_urls=["https://api.acme.example/login"]),
        _app("com.acme.alphas", signer=signer,
             url_schemes=["tel://"],
             associated_domains=["acme.example"],
             discovered_urls=["https://acme.example/oauth/callback"]),
    ]
    findings, _ = discover_mobile_corpus(corpus)
    assert [f for f in findings if f.severity.value != "INFO"] == []


def test_discovery_from_artifact_paths(tmp_path):
    from app.mobile import discover_mobile_corpus

    manifest = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
        ' package="{pkg}"><uses-sdk android:minSdkVersion="26"'
        ' android:targetSdkVersion="34"/>'
        '<application android:label="x">'
        '<activity android:name=".Main" android:exported="true">'
        '<intent-filter><data android:scheme="acmepay"/>'
        '</intent-filter></activity></application></manifest>')
    paths = []
    for pkg in ("com.acme.pay", "com.other.pay"):
        d = tmp_path / pkg
        d.mkdir()
        (d / "AndroidManifest.xml").write_text(
            manifest.format(pkg=pkg))
        paths.append(str(d))
    findings, inventory = discover_mobile_corpus(paths)
    assert "mobile.discovery.scheme_collision" in _ids(findings)
    assert inventory["apps"] == 2


# ----------------------------------------------------------- differential
def _baseline():
    return _app(
        "com.acme.wallet", version_name="2.0",
        exported_components=[{
            "name": "com.acme.SyncService", "type": "service",
            "permission": "com.acme.permission.SYNC"}],
        associated_domains=["wallet.acme.example"],
        discovered_urls=["https://api.acme.example/v1"],
        sdk_inventory=[{"name": "NetKit", "version": "3.2.0",
                        "tracker": False}],
        network_config={"uses_cleartext_traffic": False,
                        "pinned_domains": ["api.acme.example"],
                        "cleartext_domains": []})


def test_differential_regressions():
    from app.mobile import analyze_mobile_differential

    current = _app(
        "com.acme.wallet", signer="ff" * 32, version_name="2.1",
        min_sdk=23, target_sdk=31,
        permissions=["android.permission.INTERNET",
                     "android.permission.READ_SMS"],
        exported_components=[
            {"name": "com.acme.SyncService", "type": "service",
             "permission": ""},
            {"name": "com.acme.DebugProvider", "type": "provider",
             "permission": "", "authorities": "com.acme.debug"}],
        url_schemes=["acmewallet://pay"],
        associated_domains=[],
        discovered_urls=["https://api.acme.example/v1",
                         "http://legacy.acme.example/api",
                         "https://ads.tracker.invalid/collect"],
        sdk_inventory=[{"name": "NetKit", "version": "2.9.0",
                        "tracker": False},
                       {"name": "AdMax", "version": "1.0.0",
                        "tracker": True}],
        signing={"schemes": ["v1"],
                 "certificates": [{"fingerprint": "ff" * 32}]},
        network_config={"uses_cleartext_traffic": True,
                        "pinned_domains": [],
                        "cleartext_domains": ["legacy.acme.example"]},
        posture={"debuggable": True, "allow_backup": True,
                 "test_only": False})
    findings, summary = analyze_mobile_differential(_baseline(), current)
    found = _ids(findings)
    expected = {
        "mobile.diff.new_exported_component",
        "mobile.diff.component_guard_removed",
        "mobile.diff.new_dangerous_permission",
        "mobile.diff.target_sdk_downgrade",
        "mobile.diff.min_sdk_downgrade",
        "mobile.diff.signing_certificate_changed",
        "mobile.diff.signing_scheme_downgrade",
        "mobile.diff.new_cleartext_endpoint",
        "mobile.diff.new_third_party_host",
        "mobile.diff.new_tracker_sdk",
        "mobile.diff.sdk_version_downgrade",
        "mobile.diff.new_custom_url_scheme",
        "mobile.diff.network_security_weakened",
        "mobile.diff.debuggable_or_testonly_enabled",
        "mobile.diff.allow_backup_enabled",
        "mobile.diff.applink_domain_removed",
    }
    assert expected <= found, expected - found
    assert summary["regressions"] == len(findings)


def test_differential_identical_and_improvement_silent():
    from app.mobile import analyze_mobile_differential

    base = _baseline()
    findings, _ = analyze_mobile_differential(base, _baseline())
    assert findings == []
    improved = _baseline()
    improved["target_sdk"] = 35
    improved["sdk_inventory"] = [{"name": "NetKit", "version": "3.3.0",
                                  "tracker": False}]
    findings, _ = analyze_mobile_differential(base, improved)
    assert findings == []


def test_differential_signer_rotation_lineage_silent():
    from app.mobile import analyze_mobile_differential

    current = _baseline()
    current["signing"] = {
        "schemes": ["v2", "v3"], "rotation_lineage": True,
        "certificates": [{"fingerprint": "99" * 32}]}
    findings, _ = analyze_mobile_differential(_baseline(), current)
    assert "mobile.diff.signing_certificate_changed" not in _ids(findings)


# ------------------------------------------------------------------- npm
def _supply(files):
    from app.supply_chain import analyse_supply_chain_files
    return analyse_supply_chain_files(files)


def _range_issues(result):
    return [i for i in result.issues
            if i.kind == "manifest-range-unpinned"]


def test_npm_unbounded_and_wide_ranges_flagged_aggregated():
    manifest = {"name": "app", "private": True, "dependencies": {
        "a": "*", "b": "latest", "c": ">=2.0.0", "d": "1.x",
        "e": "^1.2.3 || ^2.0.0", "f": "next", "g": "1.2.3"}}
    result = _supply({"package.json": json.dumps(manifest)})
    issues = _range_issues(result)
    medium = [i for i in issues if i.severity.value == "MEDIUM"]
    assert len(medium) == 1
    assert medium[0].metadata["aggregated_count"] == 6
    assert not any(p.startswith("g@")
                   for p in medium[0].metadata["packages"])


def test_npm_caret_app_without_lockfile_low_aggregated():
    manifest = {"name": "app", "private": True, "dependencies": {
        "a": "^1.2.3", "b": "~2.0.0", "c": "1.2.x"},
        "peerDependencies": {"p": "^3.0.0"}}
    result = _supply({"package.json": json.dumps(manifest)})
    issues = _range_issues(result)
    assert len(issues) == 1
    assert issues[0].severity.value == "LOW"
    assert issues[0].metadata["aggregated_count"] == 3


def test_npm_library_caret_ranges_clean_dogfood_shape():
    # axios-tarball shape: published library, caret deps + devDeps,
    # no lockfile in the tarball.  Must stay clean (dogfood FP gate).
    manifest = {
        "name": "axios", "version": "1.13.2", "main": "index.js",
        "module": "index.js",
        "exports": {".": {"default": "./index.js"}},
        "dependencies": {"follow-redirects": "^1.15.6",
                         "form-data": "^4.0.4",
                         "proxy-from-env": "^1.1.0"},
        "devDependencies": {"mocha": "^10.0.0", "eslint": "^8.0.0"}}
    result = _supply({"package.json": json.dumps(manifest)})
    assert _range_issues(result) == []


def test_npm_locked_app_and_exact_pins_clean():
    manifest = {"name": "app", "private": True,
                "dependencies": {"a": "^1.2.3", "b": "2.0.0"}}
    lock = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "^1.2.3", "b": "2.0.0"}},
        "node_modules/a": {
            "version": "1.2.9",
            "resolved": "https://registry.npmjs.org/a/-/a-1.2.9.tgz",
            "integrity": "sha512-" + "A" * 86 + "=="},
        "node_modules/b": {
            "version": "2.0.0",
            "resolved": "https://registry.npmjs.org/b/-/b-2.0.0.tgz",
            "integrity": "sha512-" + "B" * 86 + "=="}}}
    result = _supply({"package.json": json.dumps(manifest),
                      "package-lock.json": json.dumps(lock)})
    assert _range_issues(result) == []


def test_npm_workspace_ancestor_lockfile_covers_member():
    result = _supply({
        "package-lock.json": json.dumps(
            {"lockfileVersion": 3, "packages": {}}),
        "packages/web/package.json": json.dumps(
            {"name": "web", "private": True,
             "dependencies": {"a": "^1.2.3"}})})
    assert _range_issues(result) == []


def test_npm_spec_classification():
    from app.supply_chain import _npm_spec_class

    assert _npm_spec_class("1.2.3") == "exact"
    assert _npm_spec_class("^1.2.3") == "bounded"
    assert _npm_spec_class(">=1.0.0 <2.0.0") == "bounded"
    assert _npm_spec_class("1.x") == "wide"
    assert _npm_spec_class("*") == "unbounded"
    assert _npm_spec_class("latest") == "unbounded"
    assert _npm_spec_class("workspace:*") == "non_registry"
