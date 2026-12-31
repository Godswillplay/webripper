"""Wave14 JUICE UNION: typed-column trap.

Generic shape: a LIKE-search over a 10-column table where one column
holds JSON text that the handler parses per row (``json.loads`` on any
string value). An all-marker UNION row puts the marker in that column,
the parse throws, and the endpoint answers 500 -- so a scanner that
only confirms column count via marker reflection never converts, even
though the column-count error oracle fired for every wrong count.
The fix must use the error oracle for the count, NULL/typed fillers,
and a single reflecting marker position. Credential proof must be a
row count only: no email/password values are ever requested.
Hardened twin (parameterized) must stay silent. 127.0.0.1 only.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from app.models import (
    Finding, ReconReport, RipperSettings, RipReport, ScanResult, Severity,
)

COLS = ["id", "name", "description", "price", "deluxePrice", "image",
        "alternateImages", "createdAt", "updatedAt", "deletedAt"]


def _db():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE Users (id INTEGER, email TEXT, "
               "password TEXT, role TEXT, deletedAt TEXT)")
    db.executemany(
        "INSERT INTO Users VALUES (?,?,?,?,NULL)",
        [(1, "admin@example.test",
          hashlib.md5(b"admin123").hexdigest(), "admin"),
         (2, "jim@example.test",
          hashlib.md5(b"ncc-1701").hexdigest(), "customer")])
    db.execute(
        "CREATE TABLE Products (id INTEGER, name TEXT, "
        "description TEXT, price REAL, deluxePrice REAL, image TEXT, "
        "alternateImages TEXT, createdAt TEXT, updatedAt TEXT, "
        "deletedAt TEXT)")
    db.executemany(
        "INSERT INTO Products VALUES (?,?,?,?,?,?,?,?,?,NULL)",
        [(1, "apple juice", "tasty", 1.99, None, "apple.jpg",
          '["a.jpg"]', "2026-01-01", "2026-01-01"),
         (2, "banana bread", "baked", 2.99, None, "banana.jpg",
          None, "2026-01-01", "2026-01-01")])
    return db


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits = None
    lock = threading.Lock()
    hardened = False
    schema_trap = False

    def log_message(self, *a):
        pass

    def handle_error(self, request, client_address):
        pass

    def _send(self, status, body, ctype="application/json"):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        p = urlparse(self.path)
        path = unquote(p.path)
        with self.lock:
            self.hits.append(self.path)
        if path == "/robots.txt":
            return self._send(404, "nope", "text/plain")
        if path == "/rest/products/search":
            q = parse_qs(p.query).get("q", [""])[0][:200]
            db = _db()
            try:
                if self.hardened:
                    rows = db.execute(
                        "SELECT * FROM Products WHERE ((name LIKE ? OR "
                        "description LIKE ?) AND deletedAt IS NULL) "
                        "ORDER BY name",
                        (f"%{q}%", f"%{q}%")).fetchall()
                else:
                    rows = db.execute(
                        "SELECT * FROM Products WHERE ((name LIKE "
                        f"'%{q}%' OR description LIKE '%{q}%') "
                        "AND deletedAt IS NULL) ORDER BY name").fetchall()
            except sqlite3.Error as exc:
                return self._send(500, json.dumps(
                    {"error": f"SQLITE_ERROR: {exc}"}))
            data = []
            for r in rows:
                row = dict(zip(COLS, r))
                # Optional second trap (live shape): name/description
                # pass through a transform (i18n-style) that throws
                # on schema text, though a short marker reflects.
                if self.schema_trap and any(
                        isinstance(row[k], str)
                        and "CREATE TABLE" in row[k]
                        for k in ("name", "description")):
                    return self._send(500, json.dumps(
                        {"error": "Unexpected path: " + self.path}))
                # Typed-column trap: JSON text column parsed per row;
                # a non-JSON string value throws -> 500.
                if isinstance(row["alternateImages"], str):
                    try:
                        row["alternateImages"] = json.loads(
                            row["alternateImages"])
                    except ValueError:
                        return self._send(500, json.dumps(
                            {"error": "Unexpected path: " + self.path}))
                data.append(row)
            return self._send(200, json.dumps({"data": data}))
        if path.startswith(("/api/", "/rest/")):
            return self._send(404, json.dumps({"error": "not found"}))
        return self._send(200, "<html>shop</html>", "text/html")


@pytest.fixture(params=[False, True], ids=["vuln", "hardened"])
def server(request):
    _Handler.hits = []
    _Handler.hardened = request.param
    _Handler.schema_trap = False
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", request.param
    srv.shutdown()
    srv.server_close()


def _run(base):
    from app.scanners.cold_proof import ColdProofScanner

    paths = [("/rest/products/search",
              {"method": "DELETE", "params": ["id", "name", "q"]})]
    findings = [Finding(severity=Severity.INFO, category="endpoints",
                        title=p, description="discovered", url=base + p,
                        confidence="INFO", metadata=dict(m))
                for p, m in paths]
    recon = ReconReport(url=base)
    recon.scan_results = [ScanResult(scanner_name="endpoints",
                                     findings=findings)]
    settings = RipperSettings(url=base, timeout=5)
    settings.scan_api_security = True  # isolate union probes
    scanner = ColdProofScanner(RipReport(url=base), settings, recon=recon)
    scanner._recon = recon
    return scanner.scan()


def test_union_typed_column_trap(server):
    base, hardened = server
    result = _run(base)
    verified = [f for f in result.findings if f.confidence == "VERIFIED"]
    vtitles = " | ".join(f.title for f in verified)
    if hardened:
        assert not verified, vtitles
        return
    assert "Database Schema" in vtitles, vtitles
    assert "Credential" in vtitles, vtitles
    schema = next(f for f in verified if "Database Schema" in f.title)
    assert schema.metadata["union_columns"] == 10
    assert "Users" in schema.metadata["tables"]
    assert "Products" in schema.metadata["tables"]
    # No credential values requested or quoted anywhere.
    blob = json.dumps([f.metadata for f in result.findings]) + \
        " ".join(f.evidence + f.description for f in result.findings)
    assert "admin@example.test" not in blob
    assert hashlib.md5(b"admin123").hexdigest() not in blob
    assert not any("password" in h.lower().split("union")[-1]
                   and "select" in h.lower()
                   for h in _Handler.hits
                   if "from%20users" in h.lower()
                   or "from users" in unquote(h).lower()), _Handler.hits
    for f in verified:
        proof = f.metadata.get("proof") or {}
        quote = proof.get("evidence_quote")
        snippet = (proof.get("response") or {}).get("body_snippet", "")
        assert quote and quote in snippet, f.title
    assert len(_Handler.hits) <= 45, _Handler.hits


def test_union_schema_position_trap():
    # Marker reflects at name (position 1) but schema text there and
    # at description 500s; the schema walk must move to a later
    # position and still convert, count-only credential proof incl.
    _Handler.hits = []
    _Handler.hardened = False
    _Handler.schema_trap = True
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        result = _run(f"http://127.0.0.1:{srv.server_address[1]}")
    finally:
        srv.shutdown()
        srv.server_close()
        _Handler.schema_trap = False
    verified = [f for f in result.findings if f.confidence == "VERIFIED"]
    vtitles = " | ".join(f.title for f in verified)
    assert "Database Schema" in vtitles, vtitles
    assert "Credential" in vtitles, vtitles
    schema = next(f for f in verified if "Database Schema" in f.title)
    assert schema.metadata["union_columns"] == 10
    assert schema.metadata["union_position"] not in (1, 2)
    assert len(_Handler.hits) <= 45, _Handler.hits
