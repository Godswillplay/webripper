"""Wave57 lane B: exchange-bound evidence.

A proof-gated VERIFIED HTTP finding must bind to real ledger exchange
IDs, with its evidence receipt verbatim in (or hash-identical to) a
bound exchange.  Unbound claims downgrade at ledger finalization and
in any report that carries the exchange ledger; reports without a
ledger flag the binding as unverified instead of silently implying it.
"""
from __future__ import annotations

import hashlib
import json

from app.ledger import TrafficLedger, bind_finding_exchanges
from app.models import Finding, ReconReport, ScanResult, Severity
from app.report import (
    build_findings_summary, generate_html_report, generate_json_report)
from app.sarif import build_sarif_dict
from app.validation.negative_control import silent_control
from app.validation.receipt import enforce_receipt_gate, verify_exchange_binding

QUOTE = "You have an error in your SQL syntax near ''"


def _verified(**kw):
    meta = {
        "evidence_quote": QUOTE,
        # Merged truth kernel: VERIFIED also needs a silent negative
        # control (wave57 negctl lane), not just exchange binding.
        "negative_control": silent_control("benign_value", status_code=200),
        "proof": {
            "validator": "sqli",
            "request": {"method": "GET", "url": "http://t.test/search?q=1'"},
            "response": {"status": 500,
                         "body_snippet": f"<html>Error: {QUOTE}</html>"},
            "observed_delta": "SQL error appeared",
        },
    }
    meta.update(kw.pop("metadata", {}) or {})
    return Finding(severity=Severity.HIGH, category="vulns",
                   title=kw.pop("title", "SQLi"), description="d",
                   evidence=QUOTE, url=kw.pop("url", "http://t.test/search?q=1"),
                   confidence="VERIFIED", metadata=meta, **kw)


def _recon(findings, ledger=None):
    recon = ReconReport(url="http://t.test/")
    recon.scan_results = [ScanResult(scanner_name="vulns", findings=findings)]
    if ledger is not None:
        recon.exchange_ledger = ledger.to_dict()
    return recon


def test_receipt_quote_auto_binds_to_ledger_exchange():
    ledger = TrafficLedger()
    rid = ledger.record(method="GET", url="http://t.test/search?q=1'",
                        status=500, source="vulns",
                        response_body=f"<html>Error: {QUOTE}</html>".encode())
    f = _verified()
    recon = _recon([f])
    assert bind_finding_exchanges(recon, ledger) == 1
    assert f.confidence == "VERIFIED"
    assert f.metadata["exchange_ids"] == [rid]
    assert f.metadata["exchange_bound"] is True
    assert f.metadata["exchange_binding"] == "receipt"


def test_url_match_alone_does_not_save_unbound_verified():
    # Old behaviour attached any same-URL exchange and kept VERIFIED
    # even though the quoted receipt is in no recorded exchange.
    ledger = TrafficLedger()
    ledger.record(method="GET", url="http://t.test/search?q=1", status=200,
                  source="vulns", response_body=b"<html>all fine</html>")
    f = _verified()
    bind_finding_exchanges(_recon([f]), ledger)
    assert f.confidence == "POSSIBLE"
    assert f.metadata["exchange_bound"] is False
    assert f.metadata["downgrade_reason"] == "unbound_exchange"
    assert not f.metadata.get("exchange_ids")
    assert f.metadata.get("associated_exchange_ids")  # debug trail kept


def test_forged_exchange_id_downgrades_and_is_preserved():
    ledger = TrafficLedger()
    ledger.record(method="GET", url="http://t.test/", status=200,
                  response_body=b"home")
    f = _verified(metadata={"exchange_ids": ["tx-999999"]})
    bind_finding_exchanges(_recon([f]), ledger)
    assert f.confidence == "POSSIBLE"
    assert f.metadata["downgrade_reason"] == "unknown_exchange_id"
    assert f.metadata["invalid_exchange_ids"] == ["tx-999999"]
    assert not f.metadata.get("exchange_ids")


def test_claimed_exchange_on_other_host_does_not_bind_receipt():
    ledger = TrafficLedger()
    rid = ledger.record(method="GET", url="http://other.test/x", status=500,
                        response_body=b"unrelated")
    f = _verified(metadata={"exchange_ids": [rid]})
    bind_finding_exchanges(_recon([f]), ledger)
    assert f.confidence == "POSSIBLE"
    assert f.metadata["downgrade_reason"] == "evidence_not_in_bound_exchange"


def test_claimed_exchange_covers_deep_quote_beyond_snippet():
    # Ledger snippets cap at 512 chars; a quote deep in the body is
    # verbatim in the captured receipt and the producing lane claimed
    # the exact exchange (same host + status) -> bound, kind=claimed.
    body = (b"x" * 2000) + QUOTE.encode()
    ledger = TrafficLedger()
    rid = ledger.record(method="GET", url="http://t.test/search?q=1'",
                        status=500, source="vulns", response_body=body)
    assert QUOTE not in ledger.rows[0].body_snippet
    f = _verified(metadata={"exchange_ids": [rid]})
    bind_finding_exchanges(_recon([f]), ledger)
    assert f.confidence == "VERIFIED"
    assert f.metadata["exchange_bound"] is True
    assert f.metadata["exchange_binding"] == "claimed"


def test_body_hash_binds_without_claimed_id():
    body = (b"y" * 2000) + QUOTE.encode()
    ledger = TrafficLedger()
    rid = ledger.record(method="GET", url="http://t.test/search?q=1'",
                        status=500, response_body=body)
    f = _verified()
    f.metadata["proof"]["response"]["body_hash"] = \
        hashlib.sha256(body).hexdigest()
    bind_finding_exchanges(_recon([f]), ledger)
    assert f.confidence == "VERIFIED"
    assert f.metadata["exchange_ids"] == [rid]
    assert f.metadata["exchange_binding"] == "receipt"


def test_header_quote_binds():
    ledger = TrafficLedger()
    rid = ledger.record(
        method="GET", url="http://t.test/api/me", status=200,
        response_body=b"{}",
        response_headers={"Access-Control-Allow-Origin": "https://evil.test"})
    f = Finding(severity=Severity.HIGH, category="cors", title="CORS",
                description="d",
                evidence="Access-Control-Allow-Origin: https://evil.test",
                url="http://t.test/api/me", confidence="VERIFIED",
                metadata={"proof": {
                    "validator": "cors",
                    "response": {"status": 200, "headers": {
                        "Access-Control-Allow-Origin": "https://evil.test"}},
                    "observed_delta": "reflected"}})
    bind_finding_exchanges(_recon([f]), ledger)
    assert f.confidence == "VERIFIED"
    assert f.metadata["exchange_ids"] == [rid]


def test_proof_only_differential_needs_claimed_exchange():
    def diff_finding(ids=None):
        meta = {"proof": {"validator": "timing",
                          "request": {"url": "http://t.test/slow"},
                          "response": {"status": 200},
                          "observed_delta": "probe 5.1s vs baseline 0.1s"}}
        if ids:
            meta["exchange_ids"] = ids
        return Finding(severity=Severity.HIGH, category="vulns",
                       title="Blind timing", description="d",
                       evidence="probe delayed", url="http://t.test/slow",
                       confidence="VERIFIED", metadata=meta)

    ledger = TrafficLedger()
    rid = ledger.record(method="GET", url="http://t.test/slow", status=200,
                        response_body=b"ok")
    bound = diff_finding([rid])
    bind_finding_exchanges(_recon([bound]), ledger)
    assert bound.confidence == "VERIFIED"
    assert bound.metadata["exchange_bound"] is True

    unbound = diff_finding()
    bind_finding_exchanges(_recon([unbound]), ledger)
    assert unbound.confidence == "POSSIBLE"
    assert unbound.metadata["downgrade_reason"] == "unbound_exchange"


def test_non_http_and_simulated_verified_are_exempt():
    ledger = TrafficLedger()
    ledger.record(method="GET", url="http://t.test/", status=200,
                  response_body=b"home")
    static = Finding(severity=Severity.HIGH, category="secrets",
                     title="Key in file", description="d", evidence="AKIA...",
                     file_path="app/config.py", confidence="VERIFIED",
                     metadata={"proof": {"validator": "whitebox",
                                         "observed_delta": "key literal"}})
    sim = _verified(title="Simulated SQLi")
    sim.tier = "simulated"
    bind_finding_exchanges(_recon([static, sim]), ledger)
    assert static.confidence == "VERIFIED"
    assert static.metadata["exchange_bound"] is None
    assert sim.confidence == "VERIFIED"
    assert sim.metadata["exchange_bound"] is None


def test_case_mismatch_quote_does_not_bind():
    ledger = TrafficLedger()
    ledger.record(method="GET", url="http://t.test/search?q=1'", status=500,
                  response_body=QUOTE.upper().encode())
    f = _verified()
    bound, reason, ids, _kind = verify_exchange_binding(f, ledger.rows)
    assert bound is False and ids == []
    bind_finding_exchanges(_recon([f]), ledger)
    assert f.confidence == "POSSIBLE"


def test_receipt_gate_with_exchanges_enforces_binding():
    ledger = TrafficLedger()
    ledger.record(method="GET", url="http://t.test/", status=200,
                  response_body=b"home")
    f = _verified()
    # Without a ledger the historic receipt gate is unchanged.
    assert enforce_receipt_gate(_verified(), mutate=False)[0] == "VERIFIED"
    eff, reason, _ = enforce_receipt_gate(f, mutate=True,
                                          exchanges=ledger.rows)
    assert eff == "POSSIBLE" and reason == "unbound_exchange"
    assert f.metadata["exchange_bound"] is False


def test_report_with_ledger_downgrades_and_flags_unbound():
    ledger = TrafficLedger()
    rid = ledger.record(method="GET", url="http://t.test/search?q=1'",
                        status=500,
                        response_body=f"Error: {QUOTE}".encode())
    bound = _verified(title="Bound SQLi")
    unbound = _verified(title="Unbound SQLi", url="http://t.test/other")
    unbound.metadata["evidence_quote"] = "root:x:0:0:root:/root:/bin/bash"
    unbound.metadata["proof"]["response"]["body_snippet"] = \
        "root:x:0:0:root:/root:/bin/bash"
    unbound.evidence = "root:x:0:0:root:/root:/bin/bash"
    recon = _recon([bound, unbound], ledger)

    data = json.loads(generate_json_report(recon))
    by_title = {f["title"]: f for f in data["scans"][0]["findings"]}
    assert by_title["Bound SQLi"]["confidence"] == "VERIFIED"
    assert by_title["Bound SQLi"]["exchange_bound"] is True
    assert by_title["Bound SQLi"]["exchange_ids"] == [rid]
    assert by_title["Unbound SQLi"]["confidence"] == "POSSIBLE"
    assert by_title["Unbound SQLi"]["exchange_bound"] is False
    assert by_title["Unbound SQLi"]["downgrade_reason"] == "unbound_exchange"
    summary = data["findings_summary"]
    assert summary["counts_by_confidence"]["VERIFIED"] == 1
    assert summary["exchange_unbound_count"] == 1
    # Reporting never mutates the source findings.
    assert unbound.confidence == "VERIFIED"

    html = generate_html_report(recon)
    assert "Exchange-bound evidence: bound (receipt)" in html
    assert "Downgraded from VERIFIED (unbound_exchange)" in html

    sarif = build_sarif_dict(recon)
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["properties"]["exchangeBound"] is True
    assert results[0]["properties"]["exchangeIds"] == [rid]


def test_report_without_ledger_flags_unverified_binding():
    summary = build_findings_summary([_verified()])
    entry = summary["groups"]["VERIFIED"][0]
    assert entry["exchange_bound"] is False
    assert entry["exchange_binding"] == "unverified_no_ledger"


def test_worker_finalize_enforces_binding():
    from app.models import RipperSettings
    from app.worker import RipperWorker

    ledger = TrafficLedger()
    ledger.record(method="GET", url="http://t.test/", status=200,
                  response_body=b"home")
    f = _verified()
    recon = _recon([f])
    worker = RipperWorker(RipperSettings(url="http://t.test/"))
    worker._traffic_ledger = ledger
    worker._finalize_ledgers(recon)
    assert f.confidence == "POSSIBLE"
    assert f.metadata["exchange_bound"] is False
    assert recon.exchange_ledger["summary"]["total"] == 1
