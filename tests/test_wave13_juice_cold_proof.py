"""Wave13 JUICE: cold proof conversion round 2.

Generic shapes only: a JSON login whose query interpolates the email
(SQLi auth bypass), a LIKE-search endpoint UNION-extractable to schema
+ credential rows, and a templated API path parameter reflecting its
input. A hardened twin (parameterized queries, encoded reflection)
must stay silent. Local 127.0.0.1 ephemeral ports only.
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

TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MX0.signaturepart"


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
    db.execute("CREATE TABLE Products (id INTEGER, name TEXT, "
               "description TEXT, price REAL, deletedAt TEXT)")
    db.executemany("INSERT INTO Products VALUES (?,?,?,?,NULL)",
                   [(1, "apple juice", "tasty", 1.99),
                    (2, "banana bread", "baked", 2.99)])
    return db


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits = None
    lock = threading.Lock()
    hardened = False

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
            q = parse_qs(p.query).get("q", [""])[0]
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
            cols = ["id", "name", "description", "price", "deletedAt"]
            return self._send(200, json.dumps({"data": [
                dict(zip(cols, r)) for r in rows]}))
        if path.startswith("/rest/track-order/"):
            oid = path.rsplit("/", 1)[-1]
            if self.hardened:
                oid = oid.replace("<", "&lt;").replace(">", "&gt;")
            return self._send(200, json.dumps(
                {"status": "success", "data": [{"orderId": oid}]}))
        if path.startswith(("/api/", "/rest/")):
            return self._send(404, json.dumps({"error": "not found"}))
        return self._send(200, "<html>shop</html>", "text/html")

    def do_POST(self):
        p = urlparse(self.path)
        path = unquote(p.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        with self.lock:
            self.hits.append(self.path)
        if path == "/rest/user/login":
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                body = {}
            email = str(body.get("email") or "")
            pw = hashlib.md5(
                str(body.get("password") or "").encode()).hexdigest()
            db = _db()
            try:
                if self.hardened:
                    row = db.execute(
                        "SELECT * FROM Users WHERE email = ? AND "
                        "password = ? AND deletedAt IS NULL",
                        (email, pw)).fetchone()
                else:
                    row = db.execute(
                        "SELECT * FROM Users WHERE email = "
                        f"'{email}' AND password = '{pw}' "
                        "AND deletedAt IS NULL").fetchone()
            except sqlite3.Error as exc:
                return self._send(500, json.dumps(
                    {"error": f"SQLITE_ERROR: {exc}"}))
            if row:
                return self._send(200, json.dumps(
                    {"authentication": {"token": TOKEN, "bid": row[0]}}))
            return self._send(401, json.dumps(
                {"error": "Invalid email or password."}))
        return self._send(404, json.dumps({"error": "not found"}))


@pytest.fixture(params=[False, True], ids=["vuln", "hardened"])
def server(request):
    _Handler.hits = []
    _Handler.hardened = request.param
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", request.param
    srv.shutdown()
    srv.server_close()


def _run(base):
    from app.scanners.cold_proof import ColdProofScanner

    # Real bundle-discovery shape: SPA client routes first, garbage
    # method labels and polluted param lists on the API endpoints.
    paths = [
        ("/login", {"method": "ROUTE",
                    "params": ["username", "password"]}),
        ("/search", {"method": "ROUTE", "params": ["q"]}),
        ("/rest/products/search", {"method": "DELETE",
                                   "params": ["id", "name", "q"]}),
        ("/rest/user/login", {"method": "DELETE",
                              "params": ["x", "y", "username",
                                         "password"]}),
        ("/rest/track-order/:id", {"method": "GET"}),
        ("/api/Users/:id", {"method": "GET"}),
    ]
    findings = [Finding(severity=Severity.INFO, category="endpoints",
                        title=p, description="discovered", url=base + p,
                        confidence="INFO", metadata=dict(m))
                for p, m in paths]
    recon = ReconReport(url=base)
    recon.scan_results = [ScanResult(scanner_name="endpoints",
                                     findings=findings)]
    settings = RipperSettings(url=base, timeout=5)
    settings.scan_api_security = True  # isolate new probes
    scanner = ColdProofScanner(RipReport(url=base), settings, recon=recon)
    scanner._recon = recon
    return scanner.scan()


def test_cold_proof_login_sqli_union_and_reflection(server):
    base, hardened = server
    result = _run(base)
    titles = [f.title for f in result.findings]
    verified = [f for f in result.findings if f.confidence == "VERIFIED"]
    vtitles = " | ".join(f.title for f in verified)
    if hardened:
        assert not verified, vtitles
        assert not any("Reflection" in t or "Reflected" in t
                       for t in titles), titles
        return
    assert "Authentication Bypass" in vtitles, titles
    assert "Database Schema" in vtitles, titles
    assert "Credential" in vtitles, titles
    # JSON reflection is LIKELY, never VERIFIED XSS.
    refl = [f for f in result.findings if "Reflect" in f.title]
    assert refl and all(f.confidence == "LIKELY" for f in refl), titles
    # Secrets never quoted: token + password hashes redacted.
    blob = json.dumps([f.metadata for f in result.findings]) + \
        " ".join(f.evidence for f in result.findings)
    assert TOKEN not in blob
    assert hashlib.md5(b"admin123").hexdigest() not in blob
    assert "admin@example.test" not in blob
    for f in verified:
        proof = f.metadata.get("proof") or {}
        assert proof, f.title
        quote = proof.get("evidence_quote")
        snippet = (proof.get("response") or {}).get("body_snippet", "")
        assert quote and quote in snippet, f.title
    assert len(_Handler.hits) <= 60, _Handler.hits
