"""Slice 11: exchange ledger + coverage ledger (clean-room design)."""
import asyncio
import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import aiohttp
import pytest

from app.ledger import (
    OutcomeMatrix, TrafficLedger, aiohttp_trace_configs,
    bind_finding_exchanges, build_outcome_matrix, ledger_context,
    redact_headers, redact_url,
)
from app.models import Finding, ReconReport, RipReport, ScanResult, Severity
from app.report import generate_html_report, generate_json_report
from app.validation.base import BaseValidator
from app.models import RipperSettings


@pytest.fixture()
def server():
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = b"hello ledger world"
            self.send_response(200 if self.path != "/boom" else 500)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Set-Cookie", "session=topsecretvalue")
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_redaction():
    assert redact_headers({"Authorization": "Bearer abc", "X-Ok": "1"}) == {
        "Authorization": "[redacted]", "X-Ok": "1"}
    url = redact_url("http://user:pw@example.com/x?token=abc&q=hi#frag")
    assert "pw" not in url and "abc" not in url and "q=hi" in url


def test_traffic_ledger_caps_and_hash():
    ledger = TrafficLedger(max_rows=2)
    body = b"x" * 5000
    rid = ledger.record(method="GET", url="http://a.test/", status=200,
                        response_body=body, source="unit",
                        request_headers={"Cookie": "session=zzz"})
    assert rid == "tx-000001"
    row = ledger.rows[0]
    assert row.body_sha256 == hashlib.sha256(body).hexdigest()
    assert len(row.body_snippet) <= 512
    assert row.request_headers["Cookie"] == "[redacted]"
    ledger.record(method="GET", url="http://a.test/2", status=404)
    assert ledger.record(method="GET", url="http://a.test/3", status=200) is None
    summary = ledger.summary()
    assert summary["total"] == 2 and summary["dropped_over_cap"] == 1
    assert summary["by_status"] == {"2xx": 1, "4xx": 1}


def test_aiohttp_and_validator_recording(server):
    ledger = TrafficLedger()

    async def fetch():
        async with aiohttp.ClientSession(
                trace_configs=aiohttp_trace_configs()) as session:
            async with session.get(server + "/ok") as resp:
                await resp.text()

    with ledger_context(ledger, "unit-scanner"):
        asyncio.run(fetch())
        BaseValidator(RipperSettings()).send_request(
            server + "/ok", headers={"Authorization": "Bearer secret-token"})
    rows = ledger.rows
    assert len(rows) == 2
    assert all(r.status == 200 and r.body_sha256 for r in rows)
    assert rows[0].source == "unit-scanner"
    dumped = json.dumps(ledger.to_dict())
    assert "secret-token" not in dumped and "topsecretvalue" not in dumped


def test_outcome_matrix_precedence_and_summary():
    matrix = OutcomeMatrix()
    matrix.record("http://a.test/x", "cors", "skipped", reason="not run")
    matrix.record("http://a.test/x", "cors", "tested-clean")
    matrix.record("http://a.test/x", "cors", "finding", finding_title="Bad CORS")
    matrix.record("http://a.test/x", "cors", "tested-clean")  # cannot erase
    matrix.record("http://a.test/y", "cors", "inconclusive", reason="500s")
    summary = matrix.summary()
    assert summary["counts"]["finding"] == 1
    assert summary["counts"]["inconclusive"] == 1
    assert summary["coverage_percent"] == 100.0
    assert matrix.rows[0].finding_titles == ["Bad CORS"]


def _recon(server):
    finding = Finding(severity=Severity.HIGH, category="cors",
                      title="Bad CORS", description="d",
                      url=server + "/ok", confidence="POSSIBLE")
    recon = ReconReport(url=server + "/")
    recon.rip_report = RipReport(url=server + "/", pages=[server + "/", server + "/ok"])
    recon.scan_results = [
        ScanResult(scanner_name="cors", findings=[finding]),
        ScanResult(scanner_name="headers", findings=[]),
    ]
    return recon, finding


def test_build_coverage_and_bind(server):
    ledger = TrafficLedger()
    ledger.record(method="GET", url=server + "/ok", status=200, source="cors",
                  response_body=b"hello")
    ledger.record(method="GET", url=server + "/", status=200, source="headers",
                  response_body=b"home")
    ledger.record(method="GET", url=server + "/ok", status=500, source="headers",
                  response_body=b"err")
    recon, finding = _recon(server)
    assert bind_finding_exchanges(recon, ledger) == 1
    assert finding.metadata["exchange_ids"]
    assert finding.to_dict()["exchange_ids"] == finding.metadata["exchange_ids"]

    matrix = build_outcome_matrix(recon, ledger)
    by_pair = {(r.endpoint, r.family): r.outcome for r in matrix.rows}
    assert by_pair[(server + "/ok", "cors")] == "finding"
    assert by_pair[(server + "/", "cors")] == "skipped"
    assert by_pair[(server + "/", "headers")] == "tested-clean"
    assert by_pair[(server + "/ok", "headers")] == "inconclusive"
    summary = matrix.summary()
    assert summary["total_pairs"] == 4 and summary["tested_pairs"] == 3


def test_report_sections(server):
    ledger = TrafficLedger()
    ledger.record(method="GET", url=server + "/ok", status=200, source="cors",
                  response_body=b"hello ledger world")
    ledger.record(method="GET", url=server + "/", status=200, source="headers",
                  response_body=b"home")
    recon, finding = _recon(server)
    bind_finding_exchanges(recon, ledger)
    recon.exchange_ledger = ledger.to_dict()
    recon.coverage_ledger = build_outcome_matrix(recon, ledger).to_dict()

    data = json.loads(generate_json_report(recon))
    assert data["exchange_ledger"]["summary"]["total"] == 2
    assert data["coverage_ledger"]["summary"]["total_pairs"] == 4
    assert data["findings_summary"]["groups"]["POSSIBLE"][0]["exchange_ids"]

    html = generate_html_report(recon)
    assert 'id="ledgers"' in html
    assert "Negative results" in html
    assert "tx-000001" in html
