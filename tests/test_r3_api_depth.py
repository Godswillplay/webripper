"""
Round 3 Improvement Loop — API Depth Tests (local fixtures only).

Covers bugs and gaps across:
  1. REST / GraphQL / gRPC surface discovery & protocol classification
  2. GraphQL depth: sensitive schema fields (BOPLA), Relay nested BOLA,
     camelCase/snake_case private fields, GET query acceptance, dual-identity BOLA
  3. Mass assignment variants: verified-flip bug, JSON Content-Type mismatch,
     all-at-once validation rejection fallback, camelCase, nested objects,
     and bracket/dot form keys
  4. Rate-limit absence (OWASP API4:2023): absent vs 429 vs header-protected,
     auth-only gating for active burst
  5. Excessive data exposure / BOPLA (OWASP API3:2023): credential/secret/PII
     exposure with redaction, masked-placeholder rejection, nested/list payloads
  6. BOPLA & BFLA depth: expanded admin/resource route patterns,
     trailing-slash/case-normalization BFLA bypass, partial sensitive-field BOPLA
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import urllib.parse
import uuid
from typing import Any, Dict

import pytest

from app.models import FileResult, RipReport, RipperSettings, Severity
from app.scanners.bola import (
    BOLAScanner,
    ReplayResponse,
    evaluate_differential_response,
    extract_admin_route_candidates,
    extract_object_id_candidates,
)
from app.scanners.business import BusinessLogicScanner
from app.scanners.endpoints import EndpointScanner
from app.scanners.graphql import GraphQLScanner


# ---------------------------------------------------------------------------
# Threaded local HTTP server helper
# ---------------------------------------------------------------------------

class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_server(handler_cls):
    srv = _ThreadedServer(("127.0.0.1", 0), handler_cls)
    host, port = srv.server_address
    base = f"http://{host}:{port}"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, base


# ===========================================================================
# 1. REST / GraphQL / gRPC Surface Discovery
# ===========================================================================

def test_endpoints_discovers_grpc_proto_and_service_definitions(tmp_path):
    """EndpointScanner must parse .proto files and emit gRPC service/method routes."""
    proto = tmp_path / "billing.proto"
    proto.write_text(
        """
        syntax = "proto3";
        package acme.billing.v1;

        service InvoiceService {
            rpc GetInvoice (GetInvoiceRequest) returns (Invoice);
            rpc ListInvoices (ListInvoicesRequest) returns (stream Invoice);
        }
        """,
        encoding="utf-8",
    )
    js = tmp_path / "client.js"
    js.write_text(
        """
        const headers = { "content-type": "application/grpc-web+proto" };
        fetch("/twirp/acme.auth.v1.AuthService/Login", { method: "POST", headers });
        const refl = "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo";
        """,
        encoding="utf-8",
    )

    settings = RipperSettings(url="https://api.example.local")
    report = RipReport(url="https://api.example.local")
    report.files = [
        FileResult(url="https://api.example.local/billing.proto", local_path=str(proto), status=200),
        FileResult(url="https://api.example.local/client.js", local_path=str(js), status=200),
    ]
    report.captured_requests = [
        {
            "url": "https://api.example.local/acme.orders.v1.OrderService/GetOrder",
            "method": "POST",
            "headers": {"Content-Type": "application/grpc-web"},
            "response_headers": {"grpc-status": "0"},
        },
        {
            "url": "https://api.example.local/api/v2/items",
            "method": "GET",
            "response_headers": {"Content-Type": "application/json"},
        },
    ]

    result = EndpointScanner(report, settings).scan()
    by_title = {f.title: f for f in result.findings}

    assert "/acme.billing.v1.InvoiceService/GetInvoice" in by_title
    assert "/acme.billing.v1.InvoiceService/ListInvoices" in by_title
    assert "/twirp/acme.auth.v1.AuthService/Login" in by_title
    assert "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo" in by_title
    assert "/acme.orders.v1.OrderService/GetOrder" in by_title

    grpc_f = by_title["/acme.billing.v1.InvoiceService/GetInvoice"]
    assert grpc_f.metadata.get("protocol") == "grpc"
    assert grpc_f.metadata.get("grpc_service") == "acme.billing.v1.InvoiceService"
    assert grpc_f.metadata.get("grpc_method") == "GetInvoice"

    rest_f = by_title["/api/v2/items"]
    assert rest_f.metadata.get("protocol") == "rest"

    by_proto = result.metadata.get("endpoints_by_protocol", {})
    assert by_proto.get("grpc", 0) >= 4
    assert by_proto.get("rest", 0) >= 1


def test_endpoints_classifies_graphql_protocol(tmp_path):
    js = tmp_path / "app.js"
    js.write_text('fetch("/api/v1/graphql", { method: "POST" });', encoding="utf-8")
    settings = RipperSettings(url="https://api.example.local")
    report = RipReport(url="https://api.example.local")
    report.files = [FileResult(url="https://api.example.local/app.js", local_path=str(js), status=200)]

    result = EndpointScanner(report, settings).scan()
    gql_findings = [f for f in result.findings if f.title == "/api/v1/graphql"]
    assert len(gql_findings) == 1
    assert gql_findings[0].metadata.get("protocol") == "graphql"


# ===========================================================================
# 2. GraphQL Depth: Sensitive Schema Fields, Relay BOLA, GET Query, Dual-ID
# ===========================================================================

class _DeepGraphQLHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status: int, data: Any):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/deep/graphql" and "__typename" in qs.get("query", [""])[0]:
            self._send(200, {"data": {"__typename": "Query"}})
            return
        self._send(405, {"errors": [{"message": "GET not allowed"}]})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", "ignore")
        try:
            body = json.loads(raw)
        except Exception:
            self._send(400, {"errors": [{"message": "bad json"}]})
            return

        if isinstance(body, list):
            self._send(400, {"errors": [{"message": "batching disabled"}]})
            return
        q = body.get("query", "")
        auth = self.headers.get("Authorization", "")

        if parsed.path == "/deep/graphql":
            if "__schema" in q:
                self._send(200, {
                    "data": {
                        "__schema": {
                            "queryType": {"name": "Query"},
                            "mutationType": None,
                            "subscriptionType": None,
                            "types": [
                                {
                                    "name": "Query",
                                    "kind": "OBJECT",
                                    "fields": [{"name": "users"}, {"name": "account"}],
                                },
                                {
                                    "name": "User",
                                    "kind": "OBJECT",
                                    "fields": [
                                        {"name": "id"},
                                        {"name": "displayName"},
                                        {"name": "passwordHash"},
                                        {"name": "totpSecret"},
                                        {"name": "apiKey"},
                                    ],
                                },
                                {"name": "String", "kind": "SCALAR"},
                            ],
                        }
                    }
                })
                return
            if "users" in q:
                # Unauthenticated Relay-wrapped leak with camelCase sensitive field
                self._send(200, {
                    "data": {
                        "users": {
                            "edges": [
                                {
                                    "node": {
                                        "displayName": "Alice",
                                        "passwordHash": "$2b$10$examplehashvalue123456",
                                    }
                                }
                            ]
                        }
                    }
                })
                return
            self._send(200, {"data": {"__typename": "Query"}})
            return

        if parsed.path == "/dual/graphql":
            if "__schema" in q:
                self._send(400, {"errors": [{"message": "introspection disabled"}]})
                return
            if "user(" in q or "user {" in q or "user{" in q:
                if auth in ("Bearer tok_a", "Bearer tok_b"):
                    # Flaw: both Identity A and Identity B read Alice's private record
                    self._send(200, {
                        "data": {
                            "user": {
                                "id": "1",
                                "email": "alice@tenant-a.local",
                                "role": "owner",
                            }
                        }
                    })
                    return
                self._send(401, {"errors": [{"message": "Unauthorized"}]})
                return
            self._send(200, {"data": {"__typename": "Query"}})
            return

        self._send(404, {"error": "not found"})


@pytest.fixture(scope="module")
def deep_graphql_server():
    srv, t, base = _start_server(_DeepGraphQLHandler)
    yield base
    srv.shutdown()
    srv.server_close()
    t.join(timeout=2.0)


def test_graphql_sensitive_schema_fields_relay_bola_and_get(deep_graphql_server):
    url = f"{deep_graphql_server}/deep/graphql"
    res = GraphQLScanner(RipReport(url=url), RipperSettings(url=url)).scan()
    titles = [f.title for f in res.findings]

    # 1. Sensitive schema fields flagged from introspection (BOPLA / API3:2023)
    sens = [f for f in res.findings if "Sensitive Fields" in f.title]
    assert len(sens) == 1, f"Expected sensitive fields finding, got {titles}"
    assert sens[0].confidence == "VERIFIED"
    exposed = sens[0].metadata.get("sensitive_fields", [])
    assert "User.passwordHash" in exposed
    assert "User.totpSecret" in exposed
    assert "User.apiKey" in exposed

    # 2. Relay-wrapped BOLA leak with camelCase passwordHash detected
    bola = [f for f in res.findings if "Broken Object-Level Authorization" in f.title]
    assert len(bola) >= 1, f"Expected Relay-wrapped GraphQL BOLA finding, got {titles}"
    assert bola[0].confidence == "VERIFIED"

    # 3. GraphQL accepts queries via HTTP GET
    get_f = [f for f in res.findings if "HTTP GET" in f.title]
    assert len(get_f) == 1, f"Expected GraphQL GET acceptance finding, got {titles}"
    assert get_f[0].confidence == "VERIFIED"


def test_graphql_dual_identity_cross_tenant_bola(deep_graphql_server):
    url = f"{deep_graphql_server}/dual/graphql"
    settings = RipperSettings(url=url)
    settings.identity_a_token = "tok_a"
    settings.identity_b_token = "tok_b"
    settings.identity_a_tenant_marker = "tenant-a.local"

    res = GraphQLScanner(RipReport(url=url), settings).scan()
    cross = [f for f in res.findings if "Cross-Tenant" in f.title or "Identity B" in str(f.metadata.get("proof", {}))]
    assert len(cross) >= 1, f"Expected dual-identity GraphQL BOLA finding, got {[f.title for f in res.findings]}"
    assert cross[0].confidence == "VERIFIED"
    assert cross[0].severity in (Severity.HIGH, Severity.CRITICAL)


# ===========================================================================
# 3. Mass Assignment Variants & Real Bugs
# ===========================================================================

class _MassAssignHandler(http.server.BaseHTTPRequestHandler):
    lock = threading.Lock()
    state: Dict[str, Dict[str, Any]] = {}

    def log_message(self, *args):
        pass

    def _sid(self):
        c = self.headers.get("Cookie") or ""
        for part in c.split(";"):
            p = part.strip()
            if p.startswith("sid="):
                return p[4:], False
        return uuid.uuid4().hex, True

    def _send(self, status: int, data: Any, new_sid=None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if new_sid:
            self.send_header("Set-Cookie", f"sid={new_sid}; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "ignore") if n else ""
        ct = (self.headers.get("Content-Type") or "").lower()
        if "json" in ct or raw.strip().startswith("{"):
            try:
                return json.loads(raw), "json"
            except Exception:
                return {}, "invalid"
        return dict(urllib.parse.parse_qsl(raw, keep_blank_values=True)), "form"

    def do_GET(self):
        self._handle({}, "none")

    def do_PATCH(self):
        b, kind = self._read_body()
        self._handle(b, kind)

    def do_PUT(self):
        b, kind = self._read_body()
        self._handle(b, kind)

    def do_POST(self):
        b, kind = self._read_body()
        self._handle(b, kind)

    def _handle(self, params: Dict[str, Any], body_kind: str):
        path = urllib.parse.urlparse(self.path).path
        sid, is_new = self._sid()
        new_sid = sid if is_new else None

        with _MassAssignHandler.lock:
            st = _MassAssignHandler.state.setdefault(sid, {})

            # Case 1: Only `verified` flips False -> True (previously ignored!)
            if path == "/api/profile/verify-only":
                cur = st.setdefault("verify_only", {"name": "alice", "verified": False})
                if self.command == "GET":
                    self._send(200, cur, new_sid)
                    return
                if "verified" in params and (params["verified"] is True or str(params["verified"]).lower() == "true"):
                    cur["verified"] = True
                self._send(200, cur, new_sid)
                return

            # Case 2: Strict schema validator rejects unknown `verified`/`is_admin`,
            # accepts ONLY `isAdmin` individually (camelCase + all-at-once bug)
            if path == "/api/profile/strict-camel":
                cur = st.setdefault("strict_camel", {"name": "alice", "isAdmin": False})
                if self.command == "GET":
                    self._send(200, cur, new_sid)
                    return
                if body_kind != "json":
                    self._send(415, {"error": "JSON required"}, new_sid)
                    return
                allowed = {"name", "isAdmin"}
                unknown = set(params.keys()) - allowed
                if unknown:
                    self._send(422, {"error": f"unknown fields: {sorted(unknown)}"}, new_sid)
                    return
                if params.get("isAdmin") is True:
                    cur["isAdmin"] = True
                self._send(200, cur, new_sid)
                return

            # Case 3: Nested object mass assignment {"user": {"role": "admin"}}
            if path == "/api/profile/nested":
                cur = st.setdefault("nested", {"user": {"name": "alice", "role": "member"}})
                if self.command == "GET":
                    self._send(200, cur, new_sid)
                    return
                if body_kind != "json":
                    self._send(415, {"error": "JSON required"}, new_sid)
                    return
                user_obj = params.get("user")
                if isinstance(user_obj, dict) and user_obj.get("role") == "admin":
                    cur["user"]["role"] = "admin"
                self._send(200, cur, new_sid)
                return

            # Case 4: Bracket form notation user[role]=admin
            if path == "/api/profile/bracket":
                cur = st.setdefault("bracket", {"name": "alice", "role": "member"})
                if self.command == "GET":
                    self._send(200, cur, new_sid)
                    return
                if params.get("user[role]") == "admin":
                    cur["role"] = "admin"
                self._send(200, cur, new_sid)
                return

            # Case 5: Plan/tier escalation (free -> enterprise)
            if path == "/api/account/plan":
                cur = st.setdefault("plan", {"name": "alice", "plan": "free"})
                if self.command == "GET":
                    self._send(200, cur, new_sid)
                    return
                if params.get("plan") in ("pro", "enterprise", "admin"):
                    cur["plan"] = params["plan"]
                self._send(200, cur, new_sid)
                return

            # Case 6: Hardened endpoint ignores all privilege fields
            if path == "/api/profile/hardened":
                cur = st.setdefault("hardened", {"name": "alice", "role": "user", "verified": False, "isAdmin": False})
                if self.command == "GET":
                    self._send(200, cur, new_sid)
                    return
                self._send(200, cur, new_sid)
                return

            self._send(404, {"error": "not found"}, new_sid)


@pytest.fixture(scope="module")
def mass_assign_server():
    srv, t, base = _start_server(_MassAssignHandler)
    yield base
    srv.shutdown()
    srv.server_close()
    t.join(timeout=2.0)


def test_mass_assignment_variants_and_strict_json_fallback(mass_assign_server):
    settings = RipperSettings(url=mass_assign_server, delay=0.0, timeout=10, auth_cookie="session=tester")
    report = RipReport(url=mass_assign_server)
    # Deliberately supply GET requests (no body) so scanner must detect JSON Content-Type from baseline
    report.captured_requests = [
        {"method": "GET", "url": f"{mass_assign_server}/api/profile/verify-only"},
        {"method": "GET", "url": f"{mass_assign_server}/api/profile/strict-camel"},
        {"method": "GET", "url": f"{mass_assign_server}/api/profile/nested"},
        {"method": "POST", "url": f"{mass_assign_server}/api/profile/bracket", "post_data": "name=alice"},
        {"method": "GET", "url": f"{mass_assign_server}/api/account/plan"},
        {"method": "GET", "url": f"{mass_assign_server}/api/profile/hardened"},
    ]

    result = BusinessLogicScanner(report, settings).scan()
    by_path = {urllib.parse.urlparse(f.url).path: f for f in result.findings}

    assert "/api/profile/verify-only" in by_path
    assert by_path["/api/profile/verify-only"].confidence == "VERIFIED"

    assert "/api/profile/strict-camel" in by_path
    assert by_path["/api/profile/strict-camel"].confidence == "VERIFIED"

    assert "/api/profile/nested" in by_path
    assert by_path["/api/profile/nested"].confidence == "VERIFIED"

    assert "/api/profile/bracket" in by_path
    assert by_path["/api/profile/bracket"].confidence == "VERIFIED"

    assert "/api/account/plan" in by_path
    assert by_path["/api/account/plan"].confidence == "VERIFIED"

    assert "/api/profile/hardened" not in by_path


# ===========================================================================
# 4 & 5. Rate-Limit Absence & Excessive Data Exposure (APISecurityScanner)
# ===========================================================================

class _APISecurityHandler(http.server.BaseHTTPRequestHandler):
    lock = threading.Lock()
    counts: Dict[str, int] = {}

    def log_message(self, *args):
        pass

    def _send(self, status: int, data: Any, headers: Dict[str, str] | None = None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        with _APISecurityHandler.lock:
            _APISecurityHandler.counts[path] = _APISecurityHandler.counts.get(path, 0) + 1
            n = _APISecurityHandler.counts[path]

        if path == "/api/users/leak":
            self._send(200, {
                "id": 1,
                "name": "Alice",
                "password_hash": "$2b$12$abcdefghijklmnopqrstuvwxyz012345",
                "ssn": "123-45-6789",
                "apiKey": "sk_live_example_1234567890abcdef",
            })
            return

        if path == "/api/users/masked":
            self._send(200, {
                "id": 1,
                "name": "Alice",
                "password_hash": "***redacted***",
                "apiKey": "<hidden>",
                "has_mfa": True,
            })
            return

        if path == "/api/directory":
            self._send(200, [
                {"id": 1, "email": "alice@example.local", "phone": "555-0101", "address": "1 Main St"},
                {"id": 2, "email": "bob@example.local", "phone": "555-0102", "address": "2 Main St"},
            ])
            return

        if path == "/api/auth/check-nolimit":
            self._send(200, {"ok": True})
            return

        if path == "/api/auth/check-429":
            if n >= 4:
                self._send(429, {"error": "Too Many Requests"}, {"Retry-After": "60"})
            else:
                self._send(200, {"ok": True})
            return

        if path == "/api/auth/check-headers":
            self._send(200, {"ok": True}, {
                "X-RateLimit-Limit": "100",
                "X-RateLimit-Remaining": str(max(0, 100 - n)),
            })
            return

        self._send(404, {"error": "not found"})


@pytest.fixture(scope="module")
def api_sec_server():
    srv, t, base = _start_server(_APISecurityHandler)
    yield base
    srv.shutdown()
    srv.server_close()
    t.join(timeout=2.0)


def test_excessive_data_exposure_and_redaction(api_sec_server):
    from app.scanners.api_security import APISecurityScanner

    settings = RipperSettings(url=api_sec_server, authorized=False, timeout=5)
    report = RipReport(url=api_sec_server)
    report.captured_requests = [
        {"method": "GET", "url": f"{api_sec_server}/api/users/leak"},
        {"method": "GET", "url": f"{api_sec_server}/api/users/masked"},
        {"method": "GET", "url": f"{api_sec_server}/api/directory"},
    ]

    res = APISecurityScanner(report, settings).scan()
    by_path: Dict[str, list] = {}
    for f in res.findings:
        by_path.setdefault(urllib.parse.urlparse(f.url).path, []).append(f)

    # Leak endpoint flagged with VERIFIED and values redacted from evidence/proof
    assert "/api/users/leak" in by_path
    leak_f = by_path["/api/users/leak"][0]
    assert leak_f.confidence == "VERIFIED"
    assert leak_f.severity == Severity.HIGH
    assert "$2b$12$abcdefghijklmnopqrstuvwxyz012345" not in leak_f.evidence
    assert "123-45-6789" not in leak_f.evidence
    assert "sk_live_example_1234567890abcdef" not in leak_f.evidence
    exposed = leak_f.metadata.get("exposed_fields", [])
    assert any("password_hash" in e for e in exposed)
    assert any("ssn" in e for e in exposed)
    assert any("apiKey" in e for e in exposed)

    # Masked placeholders must NOT trigger excessive data exposure
    assert "/api/users/masked" not in by_path

    # Directory list exposing bulk PII (email + phone + address) flagged
    assert "/api/directory" in by_path
    assert by_path["/api/directory"][0].severity == Severity.MEDIUM


def test_rate_limit_absence_authorized_vs_protected(api_sec_server):
    from app.scanners.api_security import APISecurityScanner

    with _APISecurityHandler.lock:
        _APISecurityHandler.counts.clear()

    settings = RipperSettings(url=api_sec_server, authorized=True, timeout=5)
    report = RipReport(url=api_sec_server)
    report.captured_requests = [
        {"method": "GET", "url": f"{api_sec_server}/api/auth/check-nolimit"},
        {"method": "GET", "url": f"{api_sec_server}/api/auth/check-429"},
        {"method": "GET", "url": f"{api_sec_server}/api/auth/check-headers"},
    ]

    res = APISecurityScanner(report, settings).scan()
    rl_paths = {
        urllib.parse.urlparse(f.url).path
        for f in res.findings
        if "Rate Limit" in f.title
    }
    assert "/api/auth/check-nolimit" in rl_paths
    assert "/api/auth/check-429" not in rl_paths
    assert "/api/auth/check-headers" not in rl_paths


def test_rate_limit_burst_skipped_without_authorized(api_sec_server):
    from app.scanners.api_security import APISecurityScanner

    with _APISecurityHandler.lock:
        _APISecurityHandler.counts.clear()

    settings = RipperSettings(url=api_sec_server, authorized=False, timeout=5)
    report = RipReport(url=api_sec_server)
    report.captured_requests = [
        {"method": "GET", "url": f"{api_sec_server}/api/auth/check-nolimit"},
    ]

    res = APISecurityScanner(report, settings).scan()
    rl_findings = [f for f in res.findings if "Rate Limit" in f.title]
    assert rl_findings == []
    with _APISecurityHandler.lock:
        assert _APISecurityHandler.counts.get("/api/auth/check-nolimit", 0) <= 1


# ===========================================================================
# 6. BOPLA & BFLA Depth in BOLAScanner
# ===========================================================================

def test_bola_expanded_resource_and_admin_route_patterns():
    reqs = [
        {"url": "https://api.test.local/api/baskets/42", "method": "GET"},
        {"url": "https://api.test.local/api/payments/99", "method": "GET"},
        {"url": "https://api.test.local/api/wallets/7", "method": "GET"},
        {"url": "https://api.test.local/api/audit-log", "method": "GET"},
        {"url": "https://api.test.local/api/staff/users", "method": "GET"},
        {"url": "https://api.test.local/api/backoffice/metrics", "method": "GET"},
    ]
    bola_urls = {c["url"] for c in extract_object_id_candidates(reqs)}
    bfla_urls = {c["url"] for c in extract_admin_route_candidates(reqs)}

    assert "https://api.test.local/api/baskets/42" in bola_urls
    assert "https://api.test.local/api/payments/99" in bola_urls
    assert "https://api.test.local/api/wallets/7" in bola_urls

    assert "https://api.test.local/api/audit-log" in bfla_urls
    assert "https://api.test.local/api/staff/users" in bfla_urls
    assert "https://api.test.local/api/backoffice/metrics" in bfla_urls


def test_bopla_partial_sensitive_field_leak_detected():
    """Identity B gets a filtered view with lower overall similarity, yet exact private email/phone leak."""
    body_a = json.dumps({
        "id": 1,
        "name": "Alice",
        "email": "alice@private.local",
        "phone": "555-9999",
        "bio": "A" * 200,
        "avatar": "https://cdn.example/a.png",
        "theme": "dark",
    })
    body_b = json.dumps({
        "id": 1,
        "name": "Alice",
        "email": "alice@private.local",
        "phone": "555-9999",
    })
    body_anon = json.dumps({"error": "unauthorized"})

    resp_a = ReplayResponse(status=200, headers={"content-type": "application/json"}, body=body_a)
    resp_b = ReplayResponse(status=200, headers={"content-type": "application/json"}, body=body_b)
    resp_anon = ReplayResponse(status=401, headers={"content-type": "application/json"}, body=body_anon)

    is_vuln, classification, confidence, severity = evaluate_differential_response(
        resp_a=resp_a,
        resp_b=resp_b,
        resp_anon=resp_anon,
        has_identity_b=True,
        url="https://api.test.local/api/users/1",
    )
    assert is_vuln is True
    assert "BOPLA" in classification
    assert confidence.value == "VERIFIED"
    assert severity == Severity.HIGH


class _BFLABypassHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _identity(self):
        c = self.headers.get("Cookie", "")
        if "admin" in c:
            return "admin"
        if "user" in c:
            return "user"
        return "anon"

    def do_GET(self):
        ident = self._identity()
        # Exact path enforces RBAC, trailing slash bypasses it!
        if self.path == "/api/admin/reports":
            if ident == "admin":
                self._send(200, {"reports": ["q1", "q2"], "admin": True})
            else:
                self._send(403, {"error": "forbidden"})
            return
        if self.path == "/api/admin/reports/":
            if ident in ("admin", "user"):
                self._send(200, {"reports": ["q1", "q2"], "admin": True})
            else:
                self._send(401, {"error": "unauthorized"})
            return
        # Hardened endpoint rejects both canonical and variants
        if self.path.rstrip("/").lower() == "/api/admin/locked":
            if ident == "admin":
                self._send(200, {"secret": "ok"})
            else:
                self._send(403, {"error": "forbidden"})
            return
        self._send(404, {"error": "not found"})

    def _send(self, status, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def bfla_bypass_server():
    srv, t, base = _start_server(_BFLABypassHandler)
    yield base
    srv.shutdown()
    srv.server_close()
    t.join(timeout=2.0)


def test_bfla_trailing_slash_normalization_bypass(bfla_bypass_server):
    settings = RipperSettings(url=bfla_bypass_server)
    settings.identity_a_cookie = "session=admin"
    settings.identity_b_cookie = "session=user"

    report = RipReport(url=bfla_bypass_server)
    report.captured_requests = [
        {"url": f"{bfla_bypass_server}/api/admin/reports", "method": "GET"},
        {"url": f"{bfla_bypass_server}/api/admin/locked", "method": "GET"},
    ]

    res = BOLAScanner(report, settings).scan()
    bfla = [f for f in res.findings if f.category == "bfla"]
    assert len(bfla) == 1
    assert "/api/admin/reports" in bfla[0].url
    assert bfla[0].confidence == "VERIFIED"
    assert bfla[0].metadata.get("classification") == "BFLA_PATH_NORMALIZATION_BYPASS"
