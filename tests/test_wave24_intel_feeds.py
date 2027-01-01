"""Wave 24 intel feed repairs.

Root causes covered:
- HackerOne/Nuclei feed URLs pointed at a nonexistent
  ``webripper/intel-feed`` repository (404), so those sources could
  never refresh and always fell back offline.
- A flat 5s fetch timeout timed out on multi-MB feeds.
- EPSS ``limit=100000`` was silently clamped by the API to 10,000 in
  CVE-ID order, storing an arbitrary low-score page; same-date stale
  rows also survived pruning.
- Empty H1/Nuclei payloads were reported as successful updates.
"""

import io
import sqlite3
import zipfile

from app.intelligence import updater
from app.intelligence.updater import (
    EPSS_FEED_URL,
    HACKERONE_FEED_URL,
    NUCLEI_FEED_URL,
    ensure_intel_schema,
    ingest_epss_delta,
    ingest_nuclei_delta,
    update_intel,
)


def test_feed_urls_are_real_upstreams():
    assert "intel-feed" not in HACKERONE_FEED_URL
    assert "intel-feed" not in NUCLEI_FEED_URL
    assert HACKERONE_FEED_URL == "https://hackerone.com/graphql"
    assert "projectdiscovery/nuclei-templates" in NUCLEI_FEED_URL
    # API caps limit at 10000; descending sort stores the top scores.
    assert "limit=10000" in EPSS_FEED_URL
    assert "sort=-epss" in EPSS_FEED_URL


def _h1_graphql_payload():
    node = {
        "cwe": "CWE-79: Improper Neutralization of Input",
        "votes": 42,
        "total_awarded_amount": "1500.0",
        "team": {"handle": "acme", "name": "Acme Corp"},
        "report": {
            "title": "Stored XSS in profile",
            "url": "https://hackerone.com/reports/1234567",
            "disclosed_at": "2026-12-31T00:00:00Z",
        },
    }
    return {"data": {"search": {"total_count": 2, "nodes": [node, node]}}}


def test_h1_graphql_payload_ingests_with_bundled_id_form(tmp_path):
    db = tmp_path / "intel.db"
    res = update_intel(
        db_path=db, offline=False,
        custom_fetcher=lambda url: _h1_graphql_payload(),
        sources=["hackerone"])
    assert res["sources"]["hackerone"]["status"] == "updated"
    assert res["deltas"]["h1_disclosures"] == 1  # duplicate node deduped
    conn = sqlite3.connect(str(db))
    row = conn.execute(
        "SELECT id, program, upvotes, bounty, vuln_type, cwe "
        "FROM h1_disclosures").fetchone()
    conn.close()
    assert row == ("H1-1234567", "Acme Corp", 42, 1500.0,
                   "Improper Neutralization of Input", "CWE-79")


def _nuclei_archive():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(
            "nuclei-templates-main/http/exposures/acme-env.yaml",
            "id: acme-env-exposure\n"
            "info:\n"
            "  name: Acme .env Exposure\n"
            "  severity: high\n"
            "  description: Leaks APP_KEY\n"
            "  tags: exposure,env\n"
            "  classification:\n"
            "    cwe-id: CWE-538\n"
            "    cvss-score: 7.5\n"
            "http:\n"
            "  - method: GET\n"
            "    path:\n"
            "      - \"{{BaseURL}}/.env.acme\"\n"
            "    matchers:\n"
            "      - type: word\n"
            "        words:\n"
            "          - \"APP_KEY=\"\n"
            "      - type: status\n"
            "        status:\n"
            "          - 200\n")
        archive.writestr(
            "nuclei-templates-main/dns/acme-takeover.yaml",
            "id: acme-dns-takeover\n"
            "info:\n"
            "  name: Acme DNS Takeover\n"
            "  severity: medium\n"
            "  tags: [dns, takeover]\n"
            "dns:\n"
            "  - name: \"{{FQDN}}\"\n"
            "    type: CNAME\n")
        archive.writestr(
            "nuclei-templates-main/http/broken.yaml",
            "id: [unclosed\n  bad: : :\n")
        archive.writestr(
            "nuclei-templates-main/helpers/ignored.yaml",
            "id: helper-template\ninfo:\n  name: Helper\n")
        archive.writestr("nuclei-templates-main/README.md", "# templates\n")
    return buf.getvalue()


def test_nuclei_archive_parses_yaml_and_counts_failures(tmp_path):
    db = tmp_path / "intel.db"
    res = update_intel(
        db_path=db, offline=False,
        custom_fetcher=lambda url: _nuclei_archive(),
        sources=["nuclei"])
    report = res["sources"]["nuclei"]
    assert report["status"] == "updated"
    assert report["records_processed"] == 2
    assert report["parse_failures"] == 1  # broken.yaml, helpers skipped
    assert report["removed_stale"] == 0  # parse failure disables pruning
    conn = sqlite3.connect(str(db))
    row = conn.execute(
        "SELECT severity, cwe, cvss, method, path, matcher, status, "
        "file_path FROM nuclei_templates WHERE id='acme-env-exposure'"
    ).fetchone()
    assert row == ("high", "CWE-538", "7.5", "GET", "{{BaseURL}}/.env.acme",
                   "APP_KEY=", 200, "http/exposures/acme-env.yaml")
    # Eligible template became a canary scenario; dns template did not.
    canaries = [r[0] for r in conn.execute(
        "SELECT id FROM scenarios WHERE id LIKE 'NUC-%'")]
    conn.close()
    assert canaries == ["NUC-acme-env-exposure"]


def test_nuclei_full_archive_prunes_removed_templates(tmp_path, monkeypatch):
    monkeypatch.setattr(updater, "_NUCLEI_FULL_SNAPSHOT_MIN_ROWS", 2)
    db = tmp_path / "intel.db"
    conn = sqlite3.connect(str(db))
    ensure_intel_schema(conn)
    ingest_nuclei_delta(conn, [{
        "id": "stale-template", "name": "Stale", "severity": "high",
        "method": "GET", "path": "{{BaseURL}}/stale",
        "matcher": "stale-marker", "status": 200}])
    conn.commit()
    conn.close()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for tid in ("fresh-one", "fresh-two"):
            archive.writestr(
                f"nuclei-templates-main/http/{tid}.yaml",
                f"id: {tid}\ninfo:\n  name: {tid}\n  severity: low\n")
    res = update_intel(
        db_path=db, offline=False,
        custom_fetcher=lambda url: buf.getvalue(), sources=["nuclei"])
    assert res["sources"]["nuclei"]["removed_stale"] == 1
    conn = sqlite3.connect(str(db))
    ids = {r[0] for r in conn.execute("SELECT id FROM nuclei_templates")}
    canaries = {r[0] for r in conn.execute(
        "SELECT id FROM scenarios WHERE id LIKE 'NUC-%'")}
    fts = {r[0] for r in conn.execute(
        "SELECT ref_id FROM intel_fts WHERE source='nuclei'")}
    conn.close()
    assert ids == {"fresh-one", "fresh-two"}
    assert canaries == set()  # stale canary pruned with its template
    assert fts == ids


def test_epss_snapshot_prunes_same_date_stale_rows(tmp_path):
    db = tmp_path / "intel.db"
    conn = sqlite3.connect(str(db))
    ensure_intel_schema(conn)
    # Row from an earlier unsorted page, same score date as the new feed.
    ingest_epss_delta(conn, [{"cve": "CVE-2024-9999", "epss": 0.001,
                              "percentile": 0.01, "date": "2026-12-31"}])
    conn.commit()
    conn.close()
    feed = [{"cve": f"CVE-2024-{2000 + i}", "epss": 0.9,
             "percentile": 0.99, "date": "2026-12-31"} for i in range(120)]
    res = update_intel(
        db_path=db, offline=False,
        custom_fetcher=lambda url: {"data": feed}, sources=["epss"])
    assert res["sources"]["epss"]["pruned_stale"] == 1
    assert res["table_counts"]["epss_scores"] == 120


def test_empty_h1_and_nuclei_payloads_fall_back(tmp_path):
    db = tmp_path / "intel.db"
    res = update_intel(
        db_path=db, offline=False, custom_fetcher=lambda url: {},
        sources=["hackerone", "nuclei"])
    assert res["sources"]["hackerone"]["status"] == "offline_fallback"
    assert res["sources"]["nuclei"]["status"] == "offline_fallback"
    assert res["table_counts"]["h1_disclosures"] == 0
    assert res["table_counts"]["nuclei_templates"] == 0


def test_per_source_default_timeouts(tmp_path):
    seen = {}

    def fetcher(url, timeout=None):
        seen[url] = timeout
        if "cisa" in url:
            return {"vulnerabilities": [{
                "cveID": "CVE-2026-10001", "vendorProject": "Acme",
                "product": "Gateway", "vulnerabilityName": "Bypass",
                "dateAdded": "2026-12-31"}]}
        if "hackerone" in url:
            return _h1_graphql_payload()
        if "nuclei" in url:
            return _nuclei_archive()
        return {"data": [{"cve": "CVE-2026-10001", "epss": 0.9,
                          "percentile": 0.99, "date": "2026-12-31"}]}

    res = update_intel(db_path=tmp_path / "intel.db", offline=False,
                       custom_fetcher=fetcher)
    assert all(s["status"] == "updated" for s in res["sources"].values())
    assert seen[HACKERONE_FEED_URL] == 20.0
    assert seen[NUCLEI_FEED_URL] == 90.0
    assert seen[EPSS_FEED_URL] == 30.0
    kev_url = next(u for u in seen if "cisa" in u)
    assert seen[kev_url] == 30.0


def test_nuclei_refresh_keeps_fts_for_now_ineligible_canary(tmp_path):
    db = tmp_path / "intel.db"
    conn = sqlite3.connect(str(db))
    ensure_intel_schema(conn)
    ingest_nuclei_delta(conn, [{
        "id": "was-eligible", "name": "Was Eligible", "severity": "high",
        "method": "GET", "path": "{{BaseURL}}/was",
        "matcher": "was-marker", "status": 200}])
    conn.commit()
    # Same template now info severity: no longer a canary, but its
    # existing scenario + FTS rows must stay in sync (verify --deep).
    ingest_nuclei_delta(conn, [{
        "id": "was-eligible", "name": "Was Eligible", "severity": "info",
        "method": "GET", "path": "{{BaseURL}}/was",
        "matcher": "was-marker", "status": 200}])
    conn.commit()
    scenarios = conn.execute("SELECT COUNT(*) FROM scenarios").fetchone()[0]
    fts = conn.execute("SELECT COUNT(*) FROM scenarios_fts").fetchone()[0]
    conn.close()
    assert scenarios == fts == 1


def test_nuclei_archive_fallback_bom_and_non_template(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        # YAML the subset parser rejects (bad sequence indentation),
        # but with a plain id/info header.
        archive.writestr(
            "nuclei-templates-main/http/panel.yaml",
            "id: acme-panel\n"
            "info:\n"
            "  name: Acme Panel\n"
            "  severity: info\n"
            "  tags: panel,acme\n"
            "http:\n"
            "  - method: GET\n"
            "            - type: word\n")
        # BOM-prefixed template parses normally.
        archive.writestr(
            "nuclei-templates-main/http/bom.yaml",
            "\ufeffid: bom-template\n"
            "info:\n"
            "  name: BOM Template\n"
            "  severity: low\n")
        # Non-template YAML is skipped, not a parse failure.
        archive.writestr(
            "nuclei-templates-main/http/mapping.yml",
            "mapping:\n  - tech: acme\n")
        archive.writestr(
            "nuclei-templates-main/.pre-commit-config.yml",
            "repos: []\n")
    res = update_intel(
        db_path=tmp_path / "intel.db", offline=False,
        custom_fetcher=lambda url: buf.getvalue(), sources=["nuclei"])
    report = res["sources"]["nuclei"]
    assert report["status"] == "updated"
    assert report["records_processed"] == 2
    assert report["parse_failures"] == 0
    assert report["fallback_parsed"] == 1
