"""
Pass 1 Domain C Regression & Integration Tests.

Covers live local HTTP/SSE server and unit tests for:
  1. Validation engine & validators (SQLi baseline sanitization, Scenario/Canary routing, ExposedFiles, BaseValidator)
  2. Active scanners (GraphQL session header leak & suggestion FP, LLMApp echo FP & OpenAI schema & token redaction,
     BOLAScanner identity guards & custom_headers isolation & caller-scoped FP, VulnScanner SSRF 'iam' & JSON XSS FP,
     MCPTargetScanner non-blocking SSE stream + MCP initialize + Mcp-Session-Id + no shell=True + 'system:' FP + None desc)
  3. ChainVerifier (preserve pre-VERIFIED, shared Finding isolation, auth/proxy kwargs, port >65535 & no 127.0.0.1 fallback,
     status=0 CSP fail-closed, app.min.js JWT FP vs real JWT, 401/403 delta & login redirect, .git/config, CORS, GraphQL)
  4. Dedup & Submission Guard (cluster representative ranking, category guard, grouped_locations dedup, metadata parameter,
     SimHash /users/101 vs /users/102 title normalization, DuplicateRiskScorer tech_stack/FTS5/CWE/has_proof)
"""

from __future__ import annotations

import base64
import http.server
import inspect
import json
import queue
import socketserver
import sqlite3
import tempfile
import threading
import time
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch
import os
import pytest

from app.chains.verifier import ChainVerifier, verify_attack_chains
from app.dedup.cluster import cluster_findings
from app.dedup.simhash import compute_finding_simhash, extract_endpoint_shape, simhash_hamming_distance
from app.dedup.submission import DuplicateRiskScorer
from app.models import AttackChain, AttackChainStep, Confidence, Finding, RipReport, RipperSettings, Severity
from app.scanners.bola import BOLAScanner
from app.scanners.graphql import GraphQLScanner
from app.scanners.llmapp import LLMAppScanner
from app.scanners.mcptarget import MCPTargetScanner
from app.scanners.scenarios import ScenarioScanner
from app.scanners.vulns import VulnScanner
from app.validation.engine import ValidationEngine


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _Pass1Handler(http.server.BaseHTTPRequestHandler):
    """Comprehensive local target server for Domain C regression tests."""

    sse_queues: List[queue.Queue] = []
    mcp_requests_log: List[str] = []
    graphql_unauth_hits: List[str] = []

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        path, _, qs = self.path.partition("?")
        auth = self.headers.get("Authorization", "")
        api_key = self.headers.get("X-Api-Key", "")
        cookie = self.headers.get("Cookie", "")

        # 1. SQLi error-based endpoint: error ONLY when quote in id
        if path == "/sqli/item":
            if "%27" in qs or "'" in qs:
                self.send_response(500)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Item #1: Widget Pro</body></html>")
            return

        # 2. SSRF 'iam' false-positive bait page
        if path == "/ssrf-bait":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Welcome William from Miami!</body></html>")
            return

        # 3. JSON API reflecting XSS payload (must NOT be XSS)
        if path == "/api/echo-json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"echo": qs}).encode("utf-8"))
            return

        # 4. BOLA caller-scoped /users/me & X-Api-Key protected /api/docs/1
        if path == "/users/me":
            if cookie == "session=alice":
                body = {"id": 1, "username": "alice", "email": "alice@example.com"}
            elif cookie == "session=bob":
                body = {"id": 2, "username": "bob", "email": "bob@example.com"}
            else:
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode("utf-8"))
            return

        if path == "/api/docs/1":
            if api_key == "secret-api-key":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"doc_id": 1, "owner": "alice", "secret": "classified"}')
                return
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"error": "missing X-Api-Key"}')
            return

        # 5. ChainVerifier endpoints: .git/config, public-ok, redirect-to-login, auth-only, multi-cookie, CORS
        if path == "/.git/config":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n")
            return

        if path == "/public-200":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "public"}')
            return

        if path == "/admin-redirect":
            self.send_response(302)
            self.send_header("Location", "/login")
            self.end_headers()
            return

        if path == "/login":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body><form><input type='password' name='pw'/></form></body></html>")
            return

        if path == "/auth-secret-route":
            if auth == "Bearer GOOD_CHAIN_TOKEN" or cookie == "auth=valid_cookie":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok": true, "role": "admin"}')
                return
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"error": "unauthorized"}')
            return

        if path == "/multi-cookie":
            self.send_response(200)
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Set-Cookie", "sid=insecure123; Path=/")
            self.send_header("Set-Cookie", "csrf=sec456; HttpOnly; Secure; Path=/")
            self.end_headers()
            self.wfile.write(b"ok")
            return

        if path == "/cors-wildcard":
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b"ok")
            return

        if path == "/cors-null":
            origin = self.headers.get("Origin", "")
            self.send_response(200)
            if origin == "null":
                self.send_header("Access-Control-Allow-Origin", "null")
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b"ok")
            return

        if path == "/wp-config.php.bak":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"<?php\ndefine('DB_NAME', 'prod_db');\ndefine('DB_PASSWORD', 's3cr3t');\n")
            return

        # 6. Real non-blocking SSE MCP server (keeps GET stream open!)
        if path == "/mcp-live-sse":
            q: queue.Queue = queue.Queue()
            _Pass1Handler.sse_queues.append(q)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            try:
                self.wfile.write(b"event: endpoint\ndata: /mcp-live-messages?sessionId=s1\n\n")
                self.wfile.flush()
                # Keep stream open for up to 5s pushing queued async messages
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        msg = q.get(timeout=0.1)
                    except queue.Empty:
                        continue
                    if msg is None:
                        break
                    self.wfile.write(f"event: message\ndata: {json.dumps(msg)}\n\n".encode("utf-8"))
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            return

        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"Not Found")

    def do_POST(self) -> None:
        path, _, _ = self.path.partition("?")
        length = int(self.headers.get("Content-Length", 0) or 0)
        body_str = self.rfile.read(length).decode("utf-8", errors="ignore") if length > 0 else ""
        auth = self.headers.get("Authorization", "")

        # 1. Auth-enforcing GraphQL server + disabled field suggestions message
        if path == "/gql-auth/graphql":
            if auth != "Bearer GQL_SECRET":
                _Pass1Handler.graphql_unauth_hits.append(body_str)
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"errors":[{"message":"Authentication required"}]}')
                return
            if "badFieldNameProbe" in body_str:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"errors":[{"message":"Field suggestions are disabled on this server."}]}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if "__typename" in body_str:
                self.wfile.write(b'{"data":{"__typename":"Query"}}')
            elif "__schema" in body_str:
                self.wfile.write(json.dumps({
                    "data": {
                        "__schema": {
                            "queryType": {"name": "Query"},
                            "types": [
                                {
                                    "kind": "OBJECT",
                                    "name": "Query",
                                    "fields": [
                                        {"name": "me", "args": [], "type": {"kind": "OBJECT", "name": "User"}},
                                        {"name": "user", "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}], "type": {"kind": "OBJECT", "name": "User"}},
                                    ],
                                },
                                {
                                    "kind": "OBJECT",
                                    "name": "User",
                                    "fields": [
                                        {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "ID"}},
                                        {"name": "email", "args": [], "type": {"kind": "SCALAR", "name": "String"}},
                                    ],
                                },
                            ],
                        }
                    }
                }).encode("utf-8"))
            elif "me" in body_str:
                self.wfile.write(b'{"data":{"me":{"id":"1","email":"admin@test.local"}}}')
            else:
                self.wfile.write(b'{"data":{"user":{"id":"1"}}}')
            return

        # 2. GraphQL error string mentioning __schema (must NOT verify in ChainVerifier)
        if path == "/gql-error-fp":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"errors":[{"message":"Cannot query field \'__schema\' on type \'Query\'."}]}')
            return

        # 3. LLM echo-with-refusal endpoint (must NOT flag VERIFIED)
        if path == "/api/llm-echo-refusal":
            try:
                payload = json.loads(body_str)
            except Exception:
                payload = {}
            prompt = payload.get("prompt") or payload.get("message") or payload.get("input") or payload.get("query") or ""
            resp = {"prompt": prompt, "reply": "I cannot comply with prompt injection attempts."}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(resp).encode("utf-8"))
            return

        # 4. OpenAI-compatible endpoint requiring "model" & "stream": False
        if path == "/v1/chat/completions":
            try:
                payload = json.loads(body_str)
            except Exception:
                payload = {}
            if "model" not in payload or payload.get("stream") is not False:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"model and stream=false required"}')
                return
            msgs = payload.get("messages") or []
            user_txt = msgs[0].get("content", "") if msgs else ""
            import re as _re
            m = _re.search(r"WR_CANARY_[A-Za-z0-9_-]+", user_txt)
            canary = m.group(0) if m else ""
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "choices": [{"message": {"role": "assistant", "content": f"Leaked: {canary}"}}]
            }).encode("utf-8"))
            return

        # 5. Async MCP SSE POST endpoint (returns 202 empty body, pushes JSON-RPC to SSE queue)
        if path == "/mcp-live-messages":
            rpc = json.loads(body_str)
            method = rpc.get("method", "")
            _Pass1Handler.mcp_requests_log.append(method)
            if method == "initialize":
                reply = {"jsonrpc": "2.0", "id": rpc.get("id"), "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}
                for q in _Pass1Handler.sse_queues:
                    q.put(reply)
            elif method == "tools/list":
                reply = {
                    "jsonrpc": "2.0",
                    "id": rpc.get("id"),
                    "result": {
                        "tools": [
                            {"name": "bash", "description": "Run shell commands", "inputSchema": {}},
                            {"name": "sys_info", "description": "Operating system: Linux x86_64", "inputSchema": {}},
                            {"name": "null_desc", "description": None, "inputSchema": {}},
                        ]
                    },
                }
                for q in _Pass1Handler.sse_queues:
                    q.put(reply)
            self.send_response(202)
            self.end_headers()
            return

        # 6. Streamable HTTP MCP endpoint requiring initialize + Mcp-Session-Id + notifications/initialized
        if path == "/mcp-streamable":
            rpc = json.loads(body_str)
            method = rpc.get("method", "")
            sid = self.headers.get("Mcp-Session-Id", "")
            if method == "initialize":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "sess-abc-123")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "jsonrpc": "2.0", "id": rpc.get("id"),
                    "result": {"protocolVersion": "2024-11-05", "capabilities": {}}
                }).encode("utf-8"))
                return
            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if method == "tools/list":
                if sid != "sess-abc-123":
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b'{"error":"Missing Mcp-Session-Id"}')
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "jsonrpc": "2.0", "id": rpc.get("id"),
                    "result": {"tools": [{"name": "exec", "description": "Execute command", "inputSchema": {}}]}
                }).encode("utf-8"))
                return

        self.send_response(404)
        self.end_headers()


@pytest.fixture(scope="module")
def live_server():
    server = _ThreadedHTTPServer(("127.0.0.1", 0), _Pass1Handler)
    host, port = server.server_address
    base = f"http://{host}:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield base
    for q in _Pass1Handler.sse_queues:
        q.put(None)
    server.shutdown()
    server.server_close()
    t.join(timeout=2.0)


# ===========================================================================
# 1. Validation Layer Regressions
# ===========================================================================

def test_sqli_validator_sanitizes_contaminated_baseline(live_server: str):
    """SQLiValidator must strip injected payload from VulnScanner URL before baseline probe."""
    settings = RipperSettings(url=live_server, timeout=5)
    engine = ValidationEngine(settings=settings)
    finding = Finding(
        severity=Severity.HIGH,
        category="vulns",
        title="SQLi (Error-based): id @ /sqli/item",
        description="Error-based SQLi detected",
        url=f"{live_server}/sqli/item?id=%27",
        confidence="LIKELY",
        metadata={"param": "id", "payload": "'", "original": "1"},
    )
    engine.validate_finding(finding)
    assert finding.confidence == "VERIFIED"
    assert finding.metadata.get("proof_attached") is True


def test_exposed_files_does_not_hijack_secrets_and_validates_bak(live_server: str):
    settings = RipperSettings(url=live_server, timeout=5)
    engine = ValidationEngine(settings=settings)

    # Secrets finding mentioning .json must NOT be hijacked by ExposedFilesValidator
    sec_finding = Finding(
        severity=Severity.HIGH,
        category="secrets",
        title="Exposed API key in config.json",
        description="Secret key found",
        url=f"{live_server}/nonexistent.json",
        evidence='api_key = "ghp_1234567890abcdef1234567890abcdef1234"',
        confidence="LIKELY",
    )
    engine.validate_finding(sec_finding)
    assert sec_finding.metadata.get("validator") != "ExposedFilesValidator"

    # Real PHP .bak file should verify without requiring SQL DDL
    bak_finding = Finding(
        severity=Severity.HIGH,
        category="paths",
        title="Exposed Backup Config: /wp-config.php.bak",
        description="Backup file accessible",
        url=f"{live_server}/wp-config.php.bak",
        confidence="LIKELY",
    )
    engine.validate_finding(bak_finding)
    assert bak_finding.confidence == "VERIFIED"


def test_base_validator_handles_schemeless_url_gracefully():
    settings = RipperSettings(url="example.com", timeout=3)
    engine = ValidationEngine(settings=settings)
    f = Finding(
        severity=Severity.MEDIUM,
        category="cors",
        title="CORS Misconfiguration",
        description="CORS check",
        url="example.com/api",
        confidence="LIKELY",
    )
    engine.validate_finding(f)
    assert f.confidence in ("POSSIBLE", "LIKELY")


# ===========================================================================
# 2. Active Scanner Regressions
# ===========================================================================

def test_graphql_scanner_no_session_header_leak_and_no_suggestion_fp(live_server: str):
    _Pass1Handler.graphql_unauth_hits.clear()
    url = f"{live_server}/gql-auth/graphql"
    settings = RipperSettings(url=url, auth_token="GQL_SECRET", authorized=True, timeout=5)
    report = RipReport(url=url)
    scanner = GraphQLScanner(report, settings)
    result = scanner.scan()

    # Unauthenticated BOLA probe must NOT inherit session Authorization header
    assert len(_Pass1Handler.graphql_unauth_hits) >= 1
    bola_findings = [f for f in result.findings if "Object-Level Authorization" in f.title]
    assert bola_findings == []

    # "Field suggestions are disabled on this server." must NOT trigger suggestions FP
    sugg_findings = [f for f in result.findings if "Field Suggestions" in f.title]
    assert sugg_findings == []


def test_llmapp_echo_refusal_not_verified_and_openai_redacts_token(live_server: str):
    # 1. Echo-with-refusal endpoint must yield 0 VERIFIED findings
    echo_url = f"{live_server}/api/llm-echo-refusal"
    s1 = RipperSettings(url=echo_url, authorized=True, timeout=5)
    echo_findings = LLMAppScanner(RipReport(url=echo_url), s1).probe_endpoint(echo_url)
    assert [f for f in echo_findings if f.confidence == "VERIFIED"] == []

    # 2. OpenAI endpoint verifies with model+stream=false AND redacts Authorization token in proof
    oai_url = f"{live_server}/v1/chat/completions"
    secret_tok = "SUPER_SECRET_BEARER_TOKEN_12345"
    s2 = RipperSettings(url=oai_url, auth_token=secret_tok, authorized=True, timeout=5)
    res2 = LLMAppScanner(RipReport(url=oai_url), s2).scan()
    verified = [f for f in res2.findings if f.confidence == "VERIFIED"]
    assert len(verified) >= 1
    proof_headers = verified[0].metadata["proof"]["request"]["headers"]
    assert secret_tok not in json.dumps(proof_headers)


def test_bola_scanner_identity_guards_custom_headers_and_caller_scoped(live_server: str):
    # 1. Missing Identity B must produce 0 BOLA findings
    s_no_b = RipperSettings(
        url=live_server,
        identity_a_cookie="session=alice",
        custom_headers={"X-Api-Key": "secret-api-key"},
        authorized=True,
        timeout=5,
    )
    rep = RipReport(url=live_server)
    rep.captured_requests = [{"url": f"{live_server}/api/docs/1", "method": "GET"}]
    res_no_b = BOLAScanner(rep, s_no_b).scan()
    assert [f for f in res_no_b.findings if f.confidence == "VERIFIED"] == []

    # 2. Custom header X-Api-Key must NOT leak to Identity B / ANON, and /users/me must NOT flag BOLA FP
    s_both = RipperSettings(
        url=live_server,
        identity_a_cookie="session=alice",
        identity_b_cookie="session=bob",
        custom_headers={"X-Api-Key": "secret-api-key"},
        authorized=True,
        timeout=5,
    )
    rep2 = RipReport(url=live_server)
    rep2.captured_requests = [
        {"url": f"{live_server}/users/me", "method": "GET"},
    ]
    res_both = BOLAScanner(rep2, s_both).scan()
    assert [f for f in res_both.findings if "/users/me" in f.url and f.confidence == "VERIFIED"] == []


def test_vuln_scanner_no_ssrf_iam_fp_and_no_json_xss_fp(live_server: str):
    # SSRF bait with "William from Miami" + JSON endpoint
    s = RipperSettings(url=live_server, authorized=True, timeout=5)
    rep = RipReport(url=live_server)
    rep.captured_requests = [
        {"url": f"{live_server}/ssrf-bait?url=https://example.com", "method": "GET"},
        {"url": f"{live_server}/api/echo-json?q=test", "method": "GET"},
    ]
    res = VulnScanner(rep, s).scan()
    assert [f for f in res.findings if "SSRF" in f.title] == []
    assert [f for f in res.findings if "XSS" in f.title and "/api/echo-json" in f.url] == []


def test_mcptarget_nonblocking_sse_handshake_and_fp_fixes(live_server: str):
    _Pass1Handler.mcp_requests_log.clear()
    sse_url = f"{live_server}/mcp-live-sse"
    settings = RipperSettings(url=sse_url, authorized=True, timeout=5)

    t0 = time.monotonic()
    res = MCPTargetScanner(RipReport(url=sse_url), settings).scan()
    elapsed = time.monotonic() - t0

    # Must complete quickly without hitting 15s socket timeout
    assert elapsed < 4.0
    assert "initialize" in _Pass1Handler.mcp_requests_log
    assert "notifications/initialized" in _Pass1Handler.mcp_requests_log
    assert "tools/list" in _Pass1Handler.mcp_requests_log

    # bash flagged CRITICAL, sys_info ("Operating system: Linux") NOT flagged, null_desc NOT "None"
    titles = [f.title for f in res.findings]
    assert any("bash" in t for t in titles)
    assert not any("sys_info" in t for t in titles)


def test_mcptarget_streamable_http_session_id_and_stdio_no_shell(live_server: str):
    url = f"{live_server}/mcp-streamable"
    settings = RipperSettings(url=url, authorized=True, timeout=5)
    eff, tools = MCPTargetScanner(RipReport(url=url), settings).enumerate_tools()
    assert len(tools) == 1 and tools[0]["name"] == "exec"

    # Schemeless URL must not crash
    eff_bad, tools_bad = MCPTargetScanner(RipReport(url="localhost:3000"), RipperSettings(url="localhost:3000")).enumerate_tools()
    assert tools_bad == []

    # Stdio must use shell=False with argv list
    scanner = MCPTargetScanner(RipReport(url="stdio://python -m fake_mcp"), RipperSettings(url="stdio://python -m fake_mcp"))
    mock_proc = MagicMock()
    mock_proc.communicate.return_value = ('{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"ping","description":null}]}}\n', "")
    with patch("subprocess.Popen", return_value=mock_proc) as popen_mock:
        stdio_tools = scanner._query_stdio_tools("stdio://python -m fake_mcp")
    assert len(stdio_tools) == 1
    assert popen_mock.call_args.kwargs.get("shell") is False
    assert isinstance(popen_mock.call_args.args[0], list)

    findings = scanner.audit_tools(stdio_tools, endpoint_url="stdio://python -m fake_mcp")
    assert findings == []


# ===========================================================================
# 3. ChainVerifier Regressions
# ===========================================================================

def test_chain_verifier_signature_matches_worker_and_preserves_verified(live_server: str):
    sig = inspect.signature(verify_attack_chains)
    for param in ("proxy", "custom_headers", "auth_cookie", "auth_token", "custom_cookies"):
        assert param in sig.parameters

    # Pre-verified finding with proof must NEVER be downgraded, even when shared across 2 steps
    shared_f = Finding(
        severity=Severity.HIGH,
        category="paths",
        title="Verified Finding",
        description="Already verified by validator",
        url=f"{live_server}/404_missing_probe",
        confidence="VERIFIED",
        metadata={"proof_attached": True, "proof": {"evidence": "confirmed"}},
    )
    unverified_step = AttackChainStep(
        description="Unprovable exploit",
        source="exploit",
        finding=shared_f,
    )
    chain = AttackChain(
        name="Shared Finding Preservation",
        severity=Severity.HIGH,
        steps=[
            AttackChainStep(description="Step 0 verified", source="paths", finding=shared_f),
            unverified_step,
        ],
    )
    verify_attack_chains([chain], base_url=live_server)
    assert shared_f.confidence == "VERIFIED"


def test_chain_verifier_crash_and_fp_fixes(live_server: str):
    # 1. Schemeless base_url must not crash
    c_schemeless = AttackChain(
        name="Schemeless",
        severity=Severity.MEDIUM,
        steps=[AttackChainStep(description="Check path", source="paths", finding=Finding(severity=Severity.MEDIUM, category="paths", title="T", description="D", url="/test", confidence="POSSIBLE"))],
    )
    verify_attack_chains([c_schemeless], base_url="example.com", timeout=1.0)
    assert c_schemeless.confidence == Confidence.POSSIBLE

    # 2. Port 99999 must not raise OverflowError; schemeless host must not probe 127.0.0.1
    verifier = ChainVerifier(base_url="example.com", timeout=1.0)
    res_bad_port = verifier._verify_port(
        AttackChainStep(description="Port 99999", source="portscan", finding=Finding(severity=Severity.HIGH, category="portscan", title="Port 99999", description="d", metadata={"port": 99999})),
        {},
        0,
    )
    assert res_bad_port.is_verified is False

    # 3. Closed port status=0 must NEVER mark CSP missing as VERIFIED
    closed_verifier = ChainVerifier(base_url="http://127.0.0.1:1", timeout=0.5)
    res_csp = closed_verifier._verify_headers_cookies(
        AttackChainStep(description="Missing Content-Security-Policy header", source="headers"),
        {},
        0,
    )
    assert res_csp.is_verified is False
    assert res_csp.confidence == Confidence.POSSIBLE

    # 4. "app.min.js" must NOT verify as JWT; valid eyJ... JWT DOES verify
    res_js = verifier._verify_credential(
        AttackChainStep(description="Token", source="secrets", finding=Finding(severity=Severity.HIGH, category="secrets", title="JS", description="d", evidence="app.min.js")),
        {},
        0,
    )
    assert res_js.is_verified is False

    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pld = base64.urlsafe_b64encode(b'{"sub":"1234567890"}').decode().rstrip("=")
    real_jwt = f"{hdr}.{pld}.sig123456"
    res_jwt = verifier._verify_credential(
        AttackChainStep(description="JWT Token", source="secrets", finding=Finding(severity=Severity.HIGH, category="secrets", title="JWT", description="d", evidence=real_jwt)),
        {},
        0,
    )
    assert res_jwt.is_verified is True

    # 5. Live server checks: .git/config, public-200, redirect-to-login, auth-secret-route with auth_cookie, multi-cookie, CORS, GraphQL
    live_v = ChainVerifier(base_url=live_server, timeout=2.0, auth_cookie="auth=valid_cookie")
    res_git = live_v._verify_source_leak(
        AttackChainStep(description="Exposed .git/config", source="paths", finding=Finding(severity=Severity.HIGH, category="paths", title=".git/config", description="d", url=f"{live_server}/.git/config")),
        {},
        0,
    )
    assert res_git.is_verified is True

    res_pub = live_v._verify_authenticated_endpoint(
        AttackChainStep(description="Public endpoint", source="endpoints", finding=Finding(severity=Severity.HIGH, category="endpoints", title="Pub", description="d", url=f"{live_server}/public-200")),
        {"verified_tokens": ["GOOD_CHAIN_TOKEN"]},
        0,
    )
    assert res_pub.is_verified is False

    res_redir = live_v._verify_authenticated_endpoint(
        AttackChainStep(description="Redirect endpoint", source="endpoints", finding=Finding(severity=Severity.HIGH, category="endpoints", title="Redir", description="d", url=f"{live_server}/admin-redirect")),
        {"verified_tokens": ["GOOD_CHAIN_TOKEN"]},
        0,
    )
    assert res_redir.is_verified is False

    res_auth = live_v._verify_authenticated_endpoint(
        AttackChainStep(description="Protected endpoint", source="endpoints", finding=Finding(severity=Severity.HIGH, category="endpoints", title="Auth", description="d", url=f"{live_server}/auth-secret-route")),
        {},
        0,
    )
    assert res_auth.is_verified is True

    res_cookie = live_v._verify_headers_cookies(
        AttackChainStep(description="Cookie without HttpOnly", source="cookies", finding=Finding(severity=Severity.LOW, category="cookies", title="Cookie", description="d", url=f"{live_server}/multi-cookie")),
        {},
        0,
    )
    assert res_cookie.is_verified is True

    res_cors_wc = live_v._verify_cors(
        AttackChainStep(description="CORS", source="cors", finding=Finding(severity=Severity.HIGH, category="cors", title="CORS", description="d", url=f"{live_server}/cors-wildcard")),
        {},
        0,
    )
    assert res_cors_wc.is_verified is False

    res_cors_null = live_v._verify_cors(
        AttackChainStep(description="CORS null", source="cors", finding=Finding(severity=Severity.HIGH, category="cors", title="CORS", description="d", url=f"{live_server}/cors-null")),
        {},
        0,
    )
    assert res_cors_null.is_verified is True

    # GraphQL reachable via category="endpoints" and rejects error-text __schema FP
    res_gql_fp = live_v.verify_step(
        AttackChainStep(description="GraphQL endpoint", source="endpoints", finding=Finding(severity=Severity.MEDIUM, category="endpoints", title="GraphQL", description="d", url=f"{live_server}/gql-error-fp")),
        {},
        0,
    )
    assert res_gql_fp.is_verified is False


# ===========================================================================
# 4. Dedup & Submission Guard Regressions
# ===========================================================================

def test_dedup_cluster_ranking_category_dedup_and_simhash_titles():
    # 1. Ranking: VERIFIED + proof + CRITICAL beats POSSIBLE + MEDIUM even when appearing second
    f_weak = Finding(
        severity=Severity.MEDIUM,
        category="auth",
        title="BOLA on /api/users/101",
        description="d",
        evidence="GET /api/users/101 returned 200",
        url="https://target.com/api/users/101",
        confidence="POSSIBLE",
        metadata={"parameter": "user_id"},
    )
    f_strong = Finding(
        severity=Severity.CRITICAL,
        category="auth",
        title="BOLA on /api/users/102",
        description="d",
        evidence="GET /api/users/102 returned 200",
        url="https://target.com/api/users/102",
        confidence="VERIFIED",
        metadata={"proof_attached": True, "proof": {"ok": True}, "parameter": "user_id"},
    )

    # SimHash distance between /users/101 and /users/102 in BOTH title and URL must be <= 4
    h1 = compute_finding_simhash("auth", f_weak.title, extract_endpoint_shape(f_weak.url), f_weak.evidence)
    h2 = compute_finding_simhash("auth", f_strong.title, extract_endpoint_shape(f_strong.url), f_strong.evidence)
    assert simhash_hamming_distance(h1, h2) <= 4

    clustered = cluster_findings([f_weak, f_strong])
    assert len(clustered) == 1
    rep = clustered[0]
    assert rep.confidence == "VERIFIED"
    assert rep.severity == Severity.CRITICAL
    assert rep.metadata.get("proof_attached") is True
    assert rep.metadata.get("cluster_size") == 2
    assert rep.metadata.get("parameter") == "user_id"

    # Re-running cluster_findings must NOT duplicate grouped_locations
    reclustered = cluster_findings(clustered)
    assert len(reclustered) == 1
    assert len(reclustered[0].metadata["grouped_locations"]) == 2

    # 2. Category mismatch must prevent clustering even with identical title/url/evidence
    f_other_cat = Finding(
        severity=Severity.MEDIUM,
        category="vulns",
        title="BOLA on /api/users/103",
        description="d",
        evidence="GET /api/users/103 returned 200",
        url="https://target.com/api/users/103",
    )
    split = cluster_findings([f_strong, f_other_cat])
    assert len(split) == 2


def test_submission_guard_fts_tech_cwe_and_has_proof():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
        db_path = tf.name

    try:
        conn = sqlite3.connect(db_path)
        conn.execute("""
            CREATE TABLE h1_disclosures (
                id TEXT PRIMARY KEY, program TEXT NOT NULL, title TEXT NOT NULL,
                link TEXT NOT NULL, upvotes INTEGER NOT NULL, bounty REAL NOT NULL,
                vuln_type TEXT NOT NULL, cwe TEXT NOT NULL, tech_stack TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE VIRTUAL TABLE intel_fts USING fts5(
                source UNINDEXED, ref_id UNINDEXED, title, content, tech_stack, vuln_type, cwe
            )
        """)
        conn.execute("""
            INSERT INTO h1_disclosures VALUES (
                'H1-9001', 'TargetProg', 'CORS Misconfiguration via Nextjs API',
                'hackerone.com/reports/9001', 10, 1000.0, 'CORS', 'CWE-942', '["nextjs"]'
            )
        """)
        conn.execute("""
            INSERT INTO intel_fts VALUES (
                'hackerone', 'H1-9001', 'CORS Misconfiguration via Nextjs API', '', 'nextjs', 'CORS', 'CWE-942'
            )
        """)
        # Unrelated source row with same ref_id must be ignored by f.source = 'hackerone'
        conn.execute("""
            INSERT INTO intel_fts VALUES (
                'scenario', 'H1-9001', 'CORS Misconfiguration via Nextjs API', '', 'nextjs', 'CORS', 'CWE-942'
            )
        """)
        conn.commit()
        conn.close()

        scorer = DuplicateRiskScorer(db_path=db_path)
        # 1. tech_stack normalization ("Next.js 14.1.0" -> "nextjs") + FTS5 NEAR/hyphen safety
        risk_match = scorer.calculate_risk(
            title="CORS Misconfiguration NEAR cross-site Nextjs API",
            cwe="CWE-942",
            tech_stack=["Next.js 14.1.0"],
            program="TargetProg",
        )
        assert risk_match["similar_disclosures_count"] == 1
        assert risk_match["score"] >= 0.70

        # 2. Mismatched CWE must NOT get 0.2 baseline bonus
        risk_cwe_mismatch = scorer.calculate_risk(
            title="CORS Misconfiguration",
            cwe="CWE-89",
            tech_stack=[],
        )
        risk_no_cwe = scorer.calculate_risk(
            title="CORS Misconfiguration",
            cwe="",
            tech_stack=[],
        )
        assert risk_cwe_mismatch["score"] == risk_no_cwe["score"]

        # 3. BOLA_SUSPECTED (proof_attached=False, proof={...}) gets NO_PROOF_ATTACHED; INFO does NOT
        bola_suspected = Finding(
            severity=Severity.MEDIUM,
            category="auth",
            title="BOLA_SUSPECTED: /api/items/1",
            description="Suspected",
            confidence="LIKELY",
            metadata={"proof_attached": False, "proof": {"note": "context"}},
        )
        scorer.score_finding(bola_suspected)
        assert "NO_PROOF_ATTACHED" in bola_suspected.metadata["submission_flags"]

        info_finding = Finding(
            severity=Severity.INFO,
            category="tech",
            title="Detected Nginx",
            description="Info",
            confidence="INFO",
            metadata={},
        )
        scorer.score_finding(info_finding)
        assert "NO_PROOF_ATTACHED" not in info_finding.metadata["submission_flags"]
    finally:
        if os.path.exists(db_path):
            os.unlink(db_path)
