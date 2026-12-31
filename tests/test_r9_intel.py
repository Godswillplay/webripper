"""Round 9 lane 4: offline intel enrichment (EPSS/KEV prioritization,
stale-intel handling, local intel DB integrity). Local fixtures only."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from app.intelligence.enrichment import (
    extract_cve_ids,
    intel_priority,
    load_cve_intel,
)
from app.intelligence.updater import (
    check_intel_freshness,
    ensure_intel_schema,
    get_intel_metadata,
    ingest_cisa_kev_delta,
    ingest_epss_delta,
    stamp_intel_version,
    update_intel,
    verify_intel_db,
)
from app.models import Finding, ReconReport, ScanResult, Severity
from app.report import build_findings_summary, generate_html_report, generate_json_report

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)

KEV_ROWS = [
    {"cveID": "CVE-2024-1111", "vendorProject": "Acme", "product": "Widget",
     "vulnerabilityName": "Widget RCE", "dateAdded": "2026-12-01",
     "dueDate": "2026-12-22", "knownRansomwareCampaignUse": "Known",
     "shortDescription": "rce", "requiredAction": "patch", "cwes": ["CWE-94"]},
    {"cveID": "CVE-2024-2222", "vendorProject": "Acme", "product": "Gadget",
     "vulnerabilityName": "Gadget XSS", "dateAdded": "2026-12-10",
     "dueDate": "2027-01-10", "knownRansomwareCampaignUse": "Unknown",
     "shortDescription": "xss", "requiredAction": "patch", "cwes": ["CWE-79"]},
]
EPSS_ROWS = [
    {"cve": "CVE-2024-1111", "epss": "0.90000", "percentile": "0.99000", "date": "2026-12-29"},
    {"cve": "CVE-2024-3333", "epss": 0.001, "percentile": 0.10, "date": "2026-12-29"},
]


def make_db(tmp_path, stamp=True):
    db = tmp_path / "intel.db"
    conn = sqlite3.connect(str(db))
    ensure_intel_schema(conn)
    ingest_cisa_kev_delta(conn, KEV_ROWS)
    ingest_epss_delta(conn, EPSS_ROWS)
    conn.commit()
    if stamp:
        stamp_intel_version(conn, version="test", source_status="live_updated")
    conn.close()
    return db


# --- ingestion validation -------------------------------------------------

def test_kev_ingest_validates_and_stores_due_ransomware(tmp_path):
    db = tmp_path / "i.db"
    conn = sqlite3.connect(str(db)); ensure_intel_schema(conn)
    n = ingest_cisa_kev_delta(conn, KEV_ROWS + [
        {"cveID": "not-a-cve", "vendorProject": "X", "product": "Y"},
        {"cveID": "CVE-2024-1111", "vendorProject": "Acme", "product": "Widget",
         "vulnerabilityName": "dup", "dateAdded": "2026-12-01"},
        {"cveID": "", "vendorProject": "X", "product": "Y"},
    ])
    conn.commit()
    assert n == 2
    row = conn.execute(
        "SELECT due_date, ransomware FROM cisa_kev WHERE cve_id='CVE-2024-1111'").fetchone()
    assert row == ("2026-12-22", "Known")
    conn.close()


def test_epss_ingest_validates_ranges_and_dedups(tmp_path):
    db = tmp_path / "i.db"
    conn = sqlite3.connect(str(db)); ensure_intel_schema(conn)
    n = ingest_epss_delta(conn, EPSS_ROWS + [
        {"cve": "CVE-2024-4444", "epss": 1.5, "percentile": 0.5, "date": "2026-12-29"},
        {"cve": "CVE-2024-5555", "epss": 0.5, "percentile": -0.1, "date": "2026-12-29"},
        {"cve": "bogus", "epss": 0.5, "percentile": 0.5, "date": "2026-12-29"},
        {"cve": "CVE-2024-6666", "epss": "nan", "percentile": 0.5, "date": "2026-12-29"},
        {"cve": "CVE-2024-1111", "epss": 0.95, "percentile": 0.995, "date": "2026-12-29"},
    ])
    conn.commit()
    assert n == 2
    assert conn.execute("SELECT epss FROM epss_scores WHERE cve_id='CVE-2024-1111'").fetchone()[0] == pytest.approx(0.95)
    conn.close()


def test_update_intel_epss_source_via_fetcher(tmp_path):
    db = tmp_path / "i.db"
    def fetcher(url):
        if "epss" in url or "first.org" in url:
            return {"data": EPSS_ROWS}
        if "cisa" in url:
            return {"vulnerabilities": KEV_ROWS}
        return {}
    res = update_intel(db_path=db, offline=False, custom_fetcher=fetcher,
                       sources=["cisa_kev", "epss"])
    assert res["deltas"]["epss_scores"] == 2
    assert res["sources"]["epss"]["status"] == "updated"
    intel = load_cve_intel(["CVE-2024-1111"], db_path=db)
    assert intel["CVE-2024-1111"]["kev"] is True
    assert intel["CVE-2024-1111"]["epss"] == pytest.approx(0.9)
    assert intel["CVE-2024-1111"]["ransomware"] is True


# --- enrichment / priority --------------------------------------------------

def test_extract_cve_ids_from_metadata_and_title():
    f = Finding(Severity.HIGH, "cves", "CVE-2024-1111 and cve-2024-2222 dup CVE-2024-1111",
                "d", metadata={"cve_ids": ["CVE-2024-3333", "junk"]})
    assert extract_cve_ids(f) == ["CVE-2024-3333", "CVE-2024-1111", "CVE-2024-2222"]
    assert extract_cve_ids(Finding(Severity.LOW, "x", "no cve here", "d")) == []


def test_load_cve_intel_missing_and_corrupt_db(tmp_path):
    assert load_cve_intel(["CVE-2024-1111"], db_path=tmp_path / "nope.db") == {}
    assert not (tmp_path / "nope.db").exists()  # read-only: never creates
    bad = tmp_path / "bad.db"; bad.write_bytes(b"not sqlite at all" * 10)
    assert load_cve_intel(["CVE-2024-1111"], db_path=bad) == {}


def test_priority_kev_epss_outranks_severity_alone():
    kev_epss = intel_priority("MEDIUM", [{"kev": True, "ransomware": True, "epss": 0.9}])
    high_plain = intel_priority("HIGH", [])
    low_epss = intel_priority("LOW", [{"kev": False, "epss": 0.001}])
    assert kev_epss["score"] > high_plain["score"] > low_epss["score"]
    assert kev_epss["band"] == "P1"
    assert any("KEV" in r for r in kev_epss["reasons"])
    assert 0 <= low_epss["score"] <= 100


def test_summary_prioritizes_kev_epss_within_confidence(tmp_path, monkeypatch):
    db = make_db(tmp_path)
    monkeypatch.setenv("WEBRIPPER_INTEL_DB", str(db))
    findings = [
        Finding(Severity.HIGH, "vulns", "Plain high", "d", confidence="POSSIBLE"),
        Finding(Severity.MEDIUM, "cves", "CVE-2024-1111 Widget RCE", "d",
                confidence="POSSIBLE", metadata={"cve_id": "CVE-2024-1111"}),
        Finding(Severity.LOW, "cves", "CVE-2024-3333 minor", "d",
                confidence="POSSIBLE", metadata={"cve_id": "CVE-2024-3333"}),
    ]
    summary = build_findings_summary(findings)
    titles = [e["title"] for e in summary["groups"]["POSSIBLE"]]
    assert titles[0].startswith("CVE-2024-1111")
    top = summary["groups"]["POSSIBLE"][0]
    assert top["intel"]["kev"] is True
    assert top["intel"]["epss"] == pytest.approx(0.9)
    assert top["priority"]["band"] == "P1"
    assert summary["intel_counts"]["kev"] == 1
    assert summary["intel_counts"]["epss_scored"] == 2
    # severity/confidence untouched, source not mutated
    assert findings[1].severity == Severity.MEDIUM
    assert "intel" not in findings[1].metadata


# --- stale handling ---------------------------------------------------------

def test_offline_update_does_not_mask_staleness(tmp_path):
    db = make_db(tmp_path, stamp=False)
    conn = sqlite3.connect(str(db))
    old = (NOW - timedelta(days=40)).isoformat()
    conn.execute("INSERT INTO intel_version (version, updated_at, table_counts, source_status, details)"
                 " VALUES ('old', ?, '{}', 'live_updated', '{}')", (old,))
    conn.commit(); conn.close()
    update_intel(db_path=db, offline=True, version="offline-restamp")
    res = check_intel_freshness(db_path=db, max_age_days=14, now=NOW)
    assert res["stale"] is True
    assert res["age_days"] >= 40


def test_freshness_future_timestamp_is_unverifiable(tmp_path):
    db = make_db(tmp_path)
    res = check_intel_freshness(db_path=db, max_age_days=14,
                                now=datetime.now(timezone.utc) - timedelta(days=30))
    assert res["stale"] is True
    assert "future" in (res["warning"] or "").lower()


def test_freshness_and_metadata_survive_corrupt_db(tmp_path):
    bad = tmp_path / "bad.db"; bad.write_bytes(b"\x00garbage" * 64)
    res = check_intel_freshness(db_path=bad, now=NOW)
    assert res["stale"] is True and res["warning"]
    meta = get_intel_metadata(bad)  # must not raise
    assert meta["total_records"] == 0


def test_freshness_flags_stale_epss(tmp_path):
    db = make_db(tmp_path)
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE epss_scores SET score_date='2026-11-01'")
    conn.commit(); conn.close()
    res = check_intel_freshness(db_path=db, max_age_days=14,
                                now=datetime.now(timezone.utc))
    assert res["epss_stale"] is True
    assert res["stale"] is True


# --- integrity --------------------------------------------------------------

def test_verify_healthy_db(tmp_path):
    db = make_db(tmp_path)
    res = verify_intel_db(db_path=db, now=datetime.now(timezone.utc))
    assert res["ok"] is True, res["issues"]
    assert res["counts"]["cisa_kev"] == 2
    assert res["counts"]["epss_scores"] == 2


def test_verify_detects_corrupt_missing_and_drift(tmp_path):
    bad = tmp_path / "bad.db"; bad.write_bytes(b"junk" * 100)
    assert verify_intel_db(db_path=bad, now=NOW)["ok"] is False
    assert verify_intel_db(db_path=tmp_path / "missing.db", now=NOW)["ok"] is False

    db = make_db(tmp_path)
    conn = sqlite3.connect(str(db))
    conn.execute("INSERT INTO epss_scores VALUES ('CVE-2024-9999', 7.5, 0.5, '2026-12-29')")
    conn.execute("DELETE FROM intel_fts WHERE source='cisa_kev' AND ref_id='CVE-2024-1111'")
    conn.commit(); conn.close()
    res = verify_intel_db(db_path=db, now=datetime.now(timezone.utc))
    assert res["ok"] is False
    checks = {i["check"] for i in res["issues"] if i["severity"] == "error"}
    assert "epss_range" in checks
    assert "fts_drift" in checks


def test_verify_legacy_db_without_epss_is_warning_not_error(tmp_path):
    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db)); ensure_intel_schema(conn)
    ingest_cisa_kev_delta(conn, KEV_ROWS); conn.commit()
    stamp_intel_version(conn, version="legacy", source_status="live_updated")
    conn.execute("DROP TABLE epss_scores")  # simulate pre-EPSS legacy DB
    conn.commit(); conn.close()
    res = verify_intel_db(db_path=db, now=datetime.now(timezone.utc))
    assert res["ok"] is True, res["issues"]
    assert any(i["check"] == "epss_missing" for i in res["issues"])


# --- report integration -----------------------------------------------------

def _report():
    return ReconReport(url="https://example.com", scan_results=[
        ScanResult(scanner_name="cves", findings=[
            Finding(Severity.MEDIUM, "cves", "CVE-2024-1111 Widget RCE", "d",
                    confidence="POSSIBLE", metadata={"cve_id": "CVE-2024-1111"}),
        ])])


def test_report_json_html_carry_intel_and_stale_warning(tmp_path, monkeypatch):
    db = make_db(tmp_path, stamp=False)
    conn = sqlite3.connect(str(db))
    old = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat()
    conn.execute("INSERT INTO intel_version (version, updated_at, table_counts, source_status, details)"
                 " VALUES ('old', ?, '{}', 'live_updated', '{}')", (old,))
    conn.commit(); conn.close()
    monkeypatch.setenv("WEBRIPPER_INTEL_DB", str(db))
    monkeypatch.setattr("urllib.request.urlopen",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))
    data = json.loads(generate_json_report(_report()))
    assert data["intel"]["stale"] is True
    assert data["intel"]["warning"]
    assert str(tmp_path) not in json.dumps(data["intel"])  # no local path leak
    finding = data["scans"][0]["findings"][0]
    assert finding["intel"]["kev"] is True
    assert finding["priority"]["band"] == "P1"
    html = generate_html_report(_report())
    assert "KEV" in html and "EPSS" in html
    assert "stale" in html.lower()


def test_report_survives_corrupt_intel_db(tmp_path, monkeypatch):
    bad = tmp_path / "bad.db"; bad.write_bytes(b"junk" * 100)
    monkeypatch.setenv("WEBRIPPER_INTEL_DB", str(bad))
    data = json.loads(generate_json_report(_report()))  # strict JSON, no raise
    assert data["intel"]["stale"] is True
    assert data["scans"][0]["findings"][0]["title"].startswith("CVE-2024-1111")


def test_cli_intel_verify(tmp_path, capsys):
    from app.cli import run_cli
    db = make_db(tmp_path)
    assert run_cli(["intel", "verify", "--db", str(db), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    bad = tmp_path / "bad.db"; bad.write_bytes(b"junk" * 100)
    assert run_cli(["intel", "verify", "--db", str(bad)]) == 1


# --- wave14: KEV snapshot sync / snapshot pruning ---------------------------

def _kev_catalog(n, start=3000, date_added="2026-12-30"):
    return [{
        "cveID": f"CVE-2024-{start + i}", "vendorProject": "Acme",
        "product": "Widget", "vulnerabilityName": f"Widget flaw {i}",
        "dateAdded": date_added, "dueDate": "2027-01-20",
        "knownRansomwareCampaignUse": "Unknown",
        "shortDescription": "flaw", "requiredAction": "patch",
        "cwes": ["CWE-79"],
    } for i in range(n)]


def test_update_syncs_kev_json_snapshot_with_db(tmp_path):
    db = tmp_path / "intel.db"
    catalog = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.12.30",
        "dateReleased": "2026-12-30T17:00:00.000Z",
        "count": 999,  # wrong on purpose: writer reconciles to list length
        "vulnerabilities": KEV_ROWS,
    }
    res = update_intel(db_path=db, offline=False,
                       custom_fetcher=lambda url: catalog,
                       sources=["cisa_kev"])
    snap = res["sources"]["cisa_kev"]["snapshot"]
    assert snap["status"] == "written" and snap["count"] == 2
    snapshot = tmp_path / "data" / "cisa_kev.json"
    payload = json.loads(snapshot.read_text(encoding="utf-8"))
    assert payload["catalogVersion"] == "2026.12.30"
    assert payload["dateReleased"] == "2026-12-30T17:00:00.000Z"
    assert payload["count"] == len(payload["vulnerabilities"]) == 2
    assert not (tmp_path / "data" / "cisa_kev.json.tmp").exists()
    fresh = check_intel_freshness(db_path=db, kev_json_path=snapshot, now=NOW)
    assert fresh["kev_json_count"] == fresh["kev_db_count"] == 2
    assert fresh["kev_json_drift"] is False
    # update_intel stamps data_as_of from the wall clock; verify at/after
    # that stamp so this does not become a future-timestamp warning once
    # the real date passes the fixed NOW above.
    verify_now = max(NOW, datetime.now(timezone.utc) + timedelta(days=1))
    assert verify_intel_db(db_path=db, now=verify_now)["issues"] == []


def test_verify_warns_and_freshness_labels_db_when_snapshot_drifts(tmp_path):
    db = make_db(tmp_path)  # 2 KEV rows, stamped fresh
    data_dir = tmp_path / "data"; data_dir.mkdir()
    snapshot = data_dir / "cisa_kev.json"
    snapshot.write_text(json.dumps({
        "catalogVersion": "2026.11.20",
        "dateReleased": "2026-11-20T17:48:39.1516Z",
        "count": 1, "vulnerabilities": KEV_ROWS[:1],
    }), encoding="utf-8")
    res = verify_intel_db(db_path=db, now=NOW)
    assert res["ok"] is True  # drift is a warning, not corruption
    assert any(i["check"] == "kev_json_drift" and i["severity"] == "warning"
               for i in res["issues"])
    # Stale warning must label the DB's newest KEV row, not the lagging
    # snapshot catalog version.
    fresh = check_intel_freshness(
        db_path=db, kev_json_path=snapshot, max_age_days=14,
        now=NOW + timedelta(days=60))
    assert fresh["kev_json_drift"] is True
    assert "2026-12-10" in (fresh["warning"] or "")
    assert "2026.11.20" not in (fresh["warning"] or "")


def test_full_kev_catalog_prunes_removed_entries_small_delta_does_not(tmp_path):
    db = tmp_path / "intel.db"
    conn = sqlite3.connect(str(db)); ensure_intel_schema(conn)
    ingest_cisa_kev_delta(conn, KEV_ROWS + _kev_catalog(120))
    conn.commit(); conn.close()
    # Full snapshot (>=100) without KEV_ROWS: removed entries + FTS go.
    catalog = {"catalogVersion": "2026.12.30",
               "dateReleased": "2026-12-30T17:00:00.000Z",
               "count": 120, "vulnerabilities": _kev_catalog(120)}
    res = update_intel(db_path=db, offline=False,
                       custom_fetcher=lambda url: catalog,
                       sources=["cisa_kev"])
    assert res["sources"]["cisa_kev"]["removed_stale"] == 2
    assert res["table_counts"]["cisa_kev"] == 120
    conn = sqlite3.connect(str(db))
    assert conn.execute(
        "SELECT COUNT(*) FROM intel_fts WHERE source='cisa_kev'"
    ).fetchone()[0] == 120
    conn.close()
    # Small delta payload never prunes the rest of the catalog.
    res = update_intel(db_path=db, offline=False,
                       custom_fetcher=lambda url: {"vulnerabilities": KEV_ROWS},
                       sources=["cisa_kev"])
    assert res["sources"]["cisa_kev"]["removed_stale"] == 0
    assert res["table_counts"]["cisa_kev"] == 122


def test_full_epss_feed_prunes_older_dated_scores_small_delta_does_not(tmp_path):
    db = tmp_path / "intel.db"
    conn = sqlite3.connect(str(db)); ensure_intel_schema(conn)
    ingest_epss_delta(conn, EPSS_ROWS)  # dated 2026-12-29
    conn.commit(); conn.close()
    feed = [{"cve": f"CVE-2024-{2000 + i}", "epss": 0.01,
             "percentile": 0.5, "date": "2026-12-30"} for i in range(120)]
    res = update_intel(db_path=db, offline=False,
                       custom_fetcher=lambda url: {"data": feed},
                       sources=["epss"])
    assert res["sources"]["epss"]["pruned_stale"] == 2
    assert res["table_counts"]["epss_scores"] == 120
    # Small newer delta must not wipe the snapshot.
    res = update_intel(
        db_path=db, offline=False,
        custom_fetcher=lambda url: {"data": [
            {"cve": "CVE-2024-1111", "epss": 0.9, "percentile": 0.99,
             "date": "2026-12-31"}]},
        sources=["epss"])
    assert res["sources"]["epss"]["pruned_stale"] == 0
    assert res["table_counts"]["epss_scores"] == 121


def test_bundled_kev_snapshot_in_sync_with_bundled_db():
    # Guards the header-lag regression: bundled JSON must describe the
    # same catalog the bundled DB was refreshed from.
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent / "app" / "intelligence"
    payload = json.loads((root / "data" / "cisa_kev.json").read_text(
        encoding="utf-8"))
    conn = sqlite3.connect(f"file:{root / 'intel.db'}?mode=ro", uri=True)
    try:
        db_count, db_latest = conn.execute(
            "SELECT COUNT(*), MAX(date_added) FROM cisa_kev").fetchone()
        epss_dates = [r[0] for r in conn.execute(
            "SELECT DISTINCT score_date FROM epss_scores")]
    finally:
        conn.close()
    assert payload["count"] == len(payload["vulnerabilities"]) == db_count
    assert payload["dateReleased"][:10] >= db_latest
    assert {v["cveID"] for v in payload["vulnerabilities"]}  # non-empty
    # EPSS is a single-date snapshot, not an accumulation of stale rows.
    assert len(epss_dates) == 1
