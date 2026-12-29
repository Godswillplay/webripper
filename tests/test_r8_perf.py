"""Round-8 performance/robustness bounds for rounds 4-7 specialist modules.

Large synthetic fixtures with generous timing bounds (post-fix runs are
typically >10x under the bound) plus deterministic truncation assertions.
"""
import time
from datetime import datetime, timedelta, timezone

import pytest

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _timed(fn, bound):
    start = time.perf_counter()
    result = fn()
    elapsed = time.perf_counter() - start
    assert elapsed < bound, f"took {elapsed:.2f}s (bound {bound}s)"
    return result


def _deep(depth=5000):
    root, cur = {}, None
    cur = root
    for _ in range(depth):
        cur["a"] = {}
        cur = cur["a"]
    cur["x"] = "1"
    return root


# --- supply_chain: advisory x dependency must be indexed, not quadratic ---

def test_supply_advisory_matching_is_indexed():
    from app.supply_chain import Dependency, match_offline_vulnerabilities
    deps = [Dependency(name=f"pkg-{i}", version="1.0.0", ecosystem="npm")
            for i in range(3000)]
    feed = [{"id": f"CVE-{i}", "ecosystem": "npm", "package": f"other-{i}",
             "vulnerable_range": "<2.0.0"} for i in range(3000)]
    feed.append({"id": "CVE-HIT", "ecosystem": "npm", "package": "pkg-42",
                 "vulnerable_range": "<2.0.0", "fixed_version": "2.0.0"})
    issues = _timed(lambda: match_offline_vulnerabilities(
        deps, advisory_feed=feed, use_intel_db=False), 3.0)
    assert [i.vuln_id for i in issues] == ["CVE-HIT"]


def test_supply_loaders_reject_oversize_and_files_bounded(tmp_path):
    from app.supply_chain import (analyse_supply_chain_files,
                                  load_advisory_feed, load_registry_catalog)
    big = tmp_path / "big.json"
    big.write_text("[" + " " * (17 * 1024 * 1024) + "]")
    with pytest.raises(ValueError):
        load_advisory_feed(str(big))
    with pytest.raises(ValueError):
        load_registry_catalog(str(big))
    files = {f"d{i}/requirements.txt": "requests==2.0\n" for i in range(5000)}
    result = analyse_supply_chain_files(files, use_intel_db=False)
    assert result.files_scanned <= 2000
    assert len(result.files_matched) <= 2000


# --- forensics: correlate + window clusters must not be quadratic ---

def test_forensics_correlate_indexed():
    from app.forensics import ForensicEvent, correlate_events
    evs = [ForensicEvent(kind="download", ts=BASE, source="x", line_no=i,
                         actor=f"a{i}", host=f"h{i}", message="dl",
                         fields={"file": "x.exe"}) for i in range(4000)]
    evs += [ForensicEvent(kind="exec", ts=BASE + timedelta(seconds=60),
                          source="x", line_no=i, actor=f"b{i}", host=f"g{i}",
                          message="run", fields={}) for i in range(4000)]
    assert _timed(lambda: correlate_events(evs), 3.0) == []
    # semantics preserved: earliest in-window exec with same actor/host wins
    evs.append(ForensicEvent(kind="exec", ts=BASE + timedelta(seconds=30),
                             source="x", line_no=1, actor="a7", host="zz",
                             message="run x.exe", fields={}))
    hits = correlate_events(evs)
    assert len(hits) == 1 and hits[0].metadata["actor"] == "a7"


def test_forensics_window_clusters_two_pointer():
    from app.forensics import ForensicEvent, _window_clusters
    evs = [ForensicEvent(kind="auth_failure",
                         ts=BASE + timedelta(seconds=i), source="x",
                         line_no=i, actor="a", src_ip="", host="",
                         message="m", fields={}) for i in range(20000)]
    clusters = _timed(lambda: _window_clusters(evs, 10000, 20000), 3.0)
    assert clusters == []


def test_forensics_extract_iocs_bounded():
    from app.forensics import extract_iocs
    text = "\n".join(f"host{i}.example{i}.com" for i in range(20000))
    iocs = _timed(lambda: extract_iocs(text), 5.0)
    assert len(iocs) <= 10000


# --- network_ad: AD graph path materialisation bounded ---

def test_ad_graph_chain_bounded():
    from app.network_ad import analyze_ad_graph
    n = 2500
    nodes = [{"id": f"n{i}"} for i in range(n)] + \
        [{"id": "Domain Admins", "high_value": True}]
    edges = [{"source": f"n{i}",
              "target": f"n{i + 1}" if i + 1 < n else "Domain Admins",
              "type": "MemberOf"} for i in range(n)]
    result = _timed(lambda: analyze_ad_graph(
        {"nodes": nodes, "edges": edges}), 3.0)
    assert result["paths_truncated"] is True
    assert result["paths_total"] == n
    assert sum(p["length"] for p in result["paths"]) <= 200_000
    assert result["paths"][0]["length"] == 1  # shortest first


def test_network_ad_hosts_bounded():
    from app.network_ad import analyze_network_ad_data
    hosts = [{"host": f"h{i}", "smb": {"smb1_enabled": True}}
             for i in range(10000)]
    result = _timed(lambda: analyze_network_ad_data(None, {"hosts": hosts}),
                    5.0)
    assert result.metadata["hosts"] <= 5000
    assert len(result.findings) <= 10000


# --- container_k8s: compose line hints + List doc lines + depth ---

def test_container_compose_many_services():
    from app.container_k8s import analyze_container_k8s_text
    svc = "\n".join(f"  svc{i}:\n    image: nginx:1.25" for i in range(1500))
    findings = _timed(lambda: analyze_container_k8s_text(
        "docker-compose.yml", "services:\n" + svc + "\n"), 4.0)
    assert isinstance(findings, list)


def test_container_k8s_list_many_items():
    from app.container_k8s import analyze_container_k8s_text
    items = "\n".join(
        f"  - apiVersion: v1\n    kind: ConfigMap\n    metadata:\n"
        f"      name: cm{i}\n    data:\n      k: v" for i in range(2000))
    text = "apiVersion: v1\nkind: ConfigMapList\nitems:\n" + items + "\n"
    _timed(lambda: analyze_container_k8s_text("k8s.yaml", text), 4.0)


def test_container_deep_list_and_files_bounded():
    from app.container_k8s import (analyze_container_k8s_files,
                                   analyze_container_k8s_text)
    doc = {"kind": "ConfigMap", "metadata": {"name": "x"}}
    for _ in range(3000):
        doc = {"kind": "ConfigMapList", "items": [doc]}
    import json
    # must not raise RecursionError however the parser handles depth
    analyze_container_k8s_text("k8s.json", json.dumps(doc))
    files = {f"f{i}.yaml": "kind: ConfigMap\nmetadata:\n  name: x\n"
             for i in range(5000)}
    analysis = analyze_container_k8s_files(files)
    assert analysis.files_examined <= 2000
    assert analysis.truncated is True


# --- cloud: findings cap, oversize snapshot files, terraform regex bound ---

def test_cloud_findings_capped_and_snapshot_oversize_skipped(tmp_path):
    from app.cloud import analyze_cloud_data, analyze_cloud_snapshot
    buckets = [{"name": f"b{i}", "acl": "public-read"} for i in range(10000)]
    result = _timed(lambda: analyze_cloud_data(
        None, {"aws": {"s3_buckets": buckets}}), 5.0)
    assert 0 < len(result.findings) <= 5000
    (tmp_path / "big.tf").write_text(
        "# pad\n" * 800_000 +
        'resource "google_storage_bucket_iam_member" "x" {\n'
        '  bucket = "b"\n  role = "roles/storage.admin"\n'
        '  member = "allUsers"\n}\n')
    snap = analyze_cloud_snapshot(None, str(tmp_path))
    assert snap.findings == []
    assert snap.metadata.get("skipped_files", 0) >= 1


def test_cloud_terraform_unclosed_blocks_not_quadratic():
    from app.cloud import analyze_cloud_data  # noqa: F401  (import sanity)
    from app.cloud import _analyze_terraform
    text = ('resource "aws_s3_bucket_public_access_block" "x" {\n'
            * 20000)
    findings = []
    _timed(lambda: _analyze_terraform(findings, text, "x.tf"), 3.0)
    assert findings == []


# --- mobile: findings/urls capped, url dedupe not quadratic ---

def test_mobile_many_urls_bounded(tmp_path):
    from app.mobile import analyze_mobile_artifact
    (tmp_path / "bundle.js").write_text("\n".join(
        f"http://host{i}.internal.corp/path" for i in range(20000)))
    result = _timed(lambda: analyze_mobile_artifact(str(tmp_path)), 5.0)
    assert len(result.discovered_urls) <= 5000
    assert len(result.findings) <= 5000


# --- crypto_tls: PEM/chain/source bounds ---

def test_crypto_pem_and_chain_bounded():
    from app.crypto_tls import analyze_certificate_chain, parse_pem_certificates
    pem = ("-----BEGIN CERTIFICATE-----\n"
           "MIICUDCCAbmgAwIBAgIUIIU9iQmsEqLg8O5rhrMZZQqehiswDQYJKoZIhvcNAQEL\n"
           "BQAwJzEWMBQGA1UEAwwNKi5leGFtcGxlLmNvbTENMAsGA1UECgwEVGVzdDAeFw0y\n"
           "NjEyMjkyMjAzMjZaFw0zNjEyMjYyMjAzMjZaMCcxFjAUBgNVBAMMDSouZXhhbXBs\n"
           "ZS5jb20xDTALBgNVBAoMBFRlc3QwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGB\n"
           "AKVpIbCTTzI7s3GXnKFz8dsiBQ0AUZwnbNH8VAsl8DUITUI/dNsJEDqvXt83+z/V\n"
           "aZhb3BqCXksNL4YIcYyD2a9v7Xx5gIMN6beD1Hpcl5+AReNK5NErna4rbNkldMNf\n"
           "QLWuBOeZ+ZyNnG3X1NgOukzdiVRT1/uZ7A5mX+BByDA9AgMBAAGjeTB3MB0GA1Ud\n"
           "DgQWBBS6quNnNlHly/9owjkf7LVV7eO4bjAfBgNVHSMEGDAWgBS6quNnNlHly/9o\n"
           "wjkf7LVV7eO4bjAkBgNVHREEHTAbgg0qLmV4YW1wbGUuY29tggpvdGhlci50ZXN0\n"
           "MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADgYEAB/mhgllieaLNcXKP\n"
           "m0owTojEFf+2yz6zc0fVuxgx35vP6qZjJRL9QnoByaag69q8KC/+q2vZ2+Vs1V1g\n"
           "MBxl2WZTpyP18ACVtUe8cytn+qw5zztJsa5TlCYshJAgYvcpVb9n6KRiNmylvvQq\n"
           "Qvf3IQCxU5F+iRjk82LwkavYSYE=\n"
           "-----END CERTIFICATE-----\n")
    assert len(parse_pem_certificates(pem * 300)) <= 128
    certs = [{"subject": f"CN=c{i}", "issuer": f"CN=c{i + 1}",
              "is_ca": True} for i in range(5000)]
    _timed(lambda: analyze_certificate_chain(certs), 3.0)


def test_crypto_source_huge_line_bounded():
    from app.crypto_tls import analyze_source_crypto
    src = "x = '" + "A" * 2_000_000 + "'\n" + "verify = False\n" * 50000
    findings = _timed(lambda: analyze_source_crypto(src, "a.py"), 5.0)
    assert len(findings) <= 5000


# --- osint: lookalike scoring must cache owned/candidate profiles ---

def test_osint_lookalikes_fast_enough():
    from app.osint_defense import analyze_lookalikes
    owned = [f"brand{i}.com" for i in range(50)]
    cands = [f"cand{i}.com" for i in range(2000)] + ["brand0-login.com"]
    findings, scored = _timed(lambda: analyze_lookalikes(owned, cands), 3.0)
    assert any(s["candidate"] == "brand0-login.com" for s in scored)


# --- web3: unclosed function headers must not rescan to EOF each time ---

def test_web3_unclosed_functions_not_quadratic():
    from app.web3 import analyze_contract_source
    src = "contract C {\n" + "function f( " * 20000
    _timed(lambda: analyze_contract_source(src), 3.0)


# --- deep nesting: no RecursionError from flatten/clean helpers ---

def test_deep_nesting_no_recursion_error():
    from app.database import analyze_database
    from app.email_security import analyze_email_security
    from app.iot_ot import analyze_iot_ot
    from app.osint_defense import analyze_osint_defense
    from app.physical import analyze_physical
    from app.privacy import analyze_privacy
    from app.web3 import analyze_web3
    from app.wireless import analyze_wireless
    deep = _deep()
    analyze_physical(deep)
    analyze_privacy(deep)
    analyze_database(deep)
    analyze_email_security({"chat": deep})
    analyze_web3({"wallet": deep})
    analyze_iot_ot({"mqtt_config": deep})
    analyze_wireless({"zigbee": deep})
    analyze_osint_defense({"exposure": deep})


# --- path walkers: input paths + errors bounded, walk pruned at cap ---

def test_path_walkers_bounded_errors():
    from app.database import analyze_database_paths
    from app.email_security import analyze_email_security_paths
    from app.forensics import analyze_forensics_paths
    from app.iot_ot import analyze_iot_ot_paths
    from app.osint_defense import analyze_osint_defense_paths
    from app.physical import analyze_physical_paths
    from app.privacy import analyze_privacy_paths
    from app.web3 import analyze_web3_paths
    from app.wireless import analyze_wireless_paths
    missing = [f"/nonexistent-r8/{i}" for i in range(3000)]
    for fn in (analyze_forensics_paths, analyze_iot_ot_paths,
               analyze_wireless_paths, analyze_osint_defense_paths,
               analyze_physical_paths, analyze_privacy_paths,
               analyze_web3_paths, analyze_database_paths,
               analyze_email_security_paths):
        result = fn(missing)
        assert len(result.errors) <= 300, fn.__name__


def test_path_walker_prunes_after_cap(tmp_path, monkeypatch):
    import os as _os
    from app.physical import MAX_FILES, analyze_physical_paths
    first = tmp_path / "a_first"
    first.mkdir()
    for i in range(MAX_FILES):
        (first / f"f{i}.txt").write_text("hello\n")
    for d in range(20):
        sub = tmp_path / f"z{d:02d}"
        sub.mkdir()
        (sub / "x.txt").write_text("hello\n")
    walked = []
    real_walk = _os.walk

    def counting_walk(top, *a, **kw):
        for root, dirs, names in real_walk(top, *a, **kw):
            walked.append(root)
            yield root, dirs, names

    monkeypatch.setattr(_os, "walk", counting_walk)
    result = analyze_physical_paths([str(tmp_path)])
    assert result.summary["files"] == MAX_FILES
    # root + first subdir only; the 20 later dirs are never visited
    assert len(walked) <= 3
