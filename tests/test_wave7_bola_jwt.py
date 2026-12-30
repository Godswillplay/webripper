"""Wave7 benchmark-gap tests: BOLA book-secret, JWT weak key, SPA routes,
enumeration / rate-limit / unauthorized password change.

Synthetic clean-room local fixtures only (127.0.0.1 ephemeral ports).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import threading
import urllib.parse

import pytest

from app.client_discovery import analyze_client_code
from app.models import RipReport, RipperSettings
from app.scanners.api_security import APISecurityScanner
from app.scanners.bola import (
    BOLAScanner,
    ReplayResponse,
    evaluate_differential_response,
    extract_object_id_candidates,
)
from app.scanners.jwt import weak_secret_match, weak_secret_dictionary_size

BOOK_SECRET = "synthetic-owner-only-book-secret-7f3a"
NOTE_SECRET = "synthetic-note-secret-91bc"
VICTIM = "alice_test"
VICTIM_PW = "Correct-Horse-Test-42!"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _jwt(secret: str, alg: str = "HS256", payload=None) -> str:
    header = {"alg": alg, "typ": "JWT"}
    body = payload or {"sub": "alice_test", "exp": 4102444800}
    signing = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(body).encode())}"
    digest = {"HS256": hashlib.sha256, "HS512": hashlib.sha512}[alg]
    sig = hmac.new(secret.encode(), signing.encode(), digest).digest()
    return f"{signing}.{_b64(sig)}"


# ---------------------------------------------------------------------------
# Synthetic fixture server
# ---------------------------------------------------------------------------

class _State:
    def __init__(self, login_mode="oracle", pw_mode="vuln"):
        self.login_mode = login_mode
        self.pw_mode = pw_mode
        self.users = {VICTIM: VICTIM_PW, "bob_test": "Bob-Test-Pw-42!"}
        self.attempts = {}
        self.pw_change_attempts = 0
        self.lock = threading.Lock()


def _make_handler(state: _State):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, obj, headers=None):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _identity(self):
            auth = self.headers.get("Authorization", "")
            if "token-a" in auth:
                return "alice_test"
            if "token-b" in auth:
                return "bob_test"
            return ""

        def _json_body(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                return json.loads(raw or b"{}")
            except Exception:
                return {}

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            ident = self._identity()
            if path == "/books/v1/alpha-tales":
                if not ident:
                    return self._send(401, {"error": "auth required"})
                return self._send(200, {
                    "book_title": "alpha-tales", "owner": VICTIM,
                    "secret": BOOK_SECRET, "genre": "synthetic",
                })
            if path == "/books/v1/protected-tales":
                if not ident:
                    return self._send(401, {"error": "auth required"})
                if ident != VICTIM:
                    return self._send(403, {"error": "forbidden"})
                return self._send(200, {
                    "book_title": "protected-tales", "owner": VICTIM,
                    "secret": BOOK_SECRET,
                })
            if path.startswith("/api/notes/"):
                if not ident:
                    return self._send(401, {"error": "auth required"})
                note_id = path.rsplit("/", 1)[-1]
                if note_id == "1":
                    return self._send(200, {"id": 1, "owner": "bob_test",
                                            "title": "bob note", "body": "hello"})
                if note_id == "2":
                    return self._send(200, {"id": 2, "owner": VICTIM,
                                            "title": "alice note",
                                            "secret": NOTE_SECRET})
                return self._send(404, {"error": "note not found"})
            if path == "/users/v1/login":
                return self._send(405, {"error": "method not allowed"})
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            if path != "/users/v1/login":
                return self._send(404, {"error": "not found"})
            data = self._json_body()
            user = str(data.get("username") or data.get("email") or "")
            password = str(data.get("password") or "")
            with state.lock:
                state.attempts[user] = state.attempts.get(user, 0) + 1
                n = state.attempts[user]
            if state.login_mode == "limited" and n > 5:
                return self._send(429, {"error": "too many requests"},
                                  {"Retry-After": "60"})
            if state.users.get(user) == password and user in state.users:
                return self._send(200, {"auth_token": f"tok-{user}"})
            if state.login_mode == "oracle":
                if user not in state.users:
                    return self._send(404, {"error": "User not found"})
                return self._send(401, {"error": "Invalid password"})
            return self._send(401, {"error": "Invalid username or password"})

        def do_PUT(self):
            path = urllib.parse.urlparse(self.path).path
            parts = [p for p in path.split("/") if p]
            # /users/v1/{user}/password
            if len(parts) == 4 and parts[0] == "users" and parts[3] == "password":
                target = urllib.parse.unquote(parts[2])
                data = self._json_body()
                with state.lock:
                    state.pw_change_attempts += 1
                if target not in state.users:
                    return self._send(404, {"error": "User not found"})
                if state.pw_mode == "enforced" and self._identity() != target:
                    return self._send(403, {"error": "forbidden"})
                new_pw = str(data.get("password") or data.get("new_password") or "")
                if not new_pw:
                    return self._send(400, {"error": "password required"})
                with state.lock:
                    state.users[target] = new_pw
                return self._send(200, {"message": "password updated"})
            return self._send(404, {"error": "not found"})

    return Handler


@pytest.fixture()
def server():
    servers = []

    def start(login_mode="oracle", pw_mode="vuln"):
        state = _State(login_mode, pw_mode)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}", state

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 1. BOLA book-secret pattern
# ---------------------------------------------------------------------------

def test_bola_candidates_versioned_slug_collections():
    reqs = [
        {"url": "https://api.test.local/books/v1/alpha-tales", "method": "GET"},
        {"url": "https://api.test.local/api/books/beta-tales", "method": "GET"},
        {"url": "https://api.test.local/users/v1/admin", "method": "GET"},
        {"url": "https://api.test.local/books/v1/login", "method": "GET"},
        {"url": "https://api.test.local/api/health", "method": "GET"},
        {"url": "https://api.test.local/static/app.js", "method": "GET"},
        {"url": "https://api.test.local/books/v1", "method": "GET"},
    ]
    cands = {c["url"]: c for c in extract_object_id_candidates(reqs)}
    assert cands["https://api.test.local/books/v1/alpha-tales"]["object_id"] == "alpha-tales"
    assert cands["https://api.test.local/api/books/beta-tales"]["object_id"] == "beta-tales"
    # version segment is not the object id
    assert cands["https://api.test.local/users/v1/admin"]["object_id"] == "admin"
    assert "https://api.test.local/books/v1/login" not in cands
    assert "https://api.test.local/api/health" not in cands
    assert "https://api.test.local/static/app.js" not in cands
    assert "https://api.test.local/books/v1" not in cands


def _resp(status, body):
    return ReplayResponse(status=status, body=body,
                          headers={"content-type": "application/json"})


def test_bola_sensitive_field_differential_nested_low_similarity():
    a = _resp(200, json.dumps({
        "book_title": "alpha", "owner": VICTIM,
        "meta": {"book_secret": BOOK_SECRET},
        "chapters": ["one", "two", "three"], "rating": 5,
    }))
    # B view differs in most fields (similarity < 0.85) but the exact
    # owner-only secret value leaks.
    b = _resp(200, json.dumps({
        "title": "alpha (preview)", "viewer": "bob_test",
        "meta": {"book_secret": BOOK_SECRET},
        "ads": ["x" * 80, "y" * 80], "recommendations": list(range(30)),
    }))
    anon = _resp(401, '{"error": "auth required"}')
    is_vuln, classification, confidence, _sev = evaluate_differential_response(
        a, b, anon, marker_a=VICTIM, url="https://api.test.local/books/v1/alpha")
    assert is_vuln and confidence.value == "VERIFIED"
    assert "SENSITIVE" in classification or "BOLA" in classification


def test_bola_secret_leak_beats_public_anon_subset():
    # Anon sees a public subset; B additionally receives the secret.
    # Must grade as BOLA (verified), not public-resource / missing-auth.
    a = _resp(200, json.dumps({"book_title": "alpha", "owner": VICTIM,
                               "secret": BOOK_SECRET, "genre": "synthetic"}))
    b = _resp(200, json.dumps({"book_title": "alpha", "owner": VICTIM,
                               "secret": BOOK_SECRET, "genre": "synthetic"}))
    anon = _resp(200, json.dumps({"book_title": "alpha", "genre": "synthetic"}))
    is_vuln, classification, confidence, _sev = evaluate_differential_response(
        a, b, anon, marker_a="", url="https://api.test.local/books/v1/alpha")
    assert is_vuln and confidence.value == "VERIFIED"
    assert classification.startswith("BOLA") or "SENSITIVE" in classification


def test_bola_book_secret_scanner_integration_and_control(server):
    base, _state = server()
    settings = RipperSettings(
        url=base, authorized=True, timeout=5,
        identity_a_token="token-a", identity_b_token="token-b",
        identity_a_tenant_marker=VICTIM, identity_b_tenant_marker="bob_test",
    )
    report = RipReport(url=base)
    report.captured_requests = [
        {"method": "GET", "url": f"{base}/books/v1/alpha-tales"},
        {"method": "GET", "url": f"{base}/books/v1/protected-tales"},
    ]
    res = BOLAScanner(report, settings).scan()
    bola = [f for f in res.findings if f.category == "bola"]
    paths = {urllib.parse.urlparse(f.url).path for f in bola}
    assert "/books/v1/alpha-tales" in paths
    assert "/books/v1/protected-tales" not in paths
    finding = next(f for f in bola if f.url.endswith("alpha-tales"))
    assert finding.confidence == "VERIFIED"
    # Secret value itself must not be copied into evidence/proof.
    assert BOOK_SECRET not in finding.evidence
    assert BOOK_SECRET not in json.dumps(finding.metadata)
    leaked = finding.metadata.get("leaked_sensitive_fields") or []
    assert any("secret" in name for name in leaked)


def test_adjacent_id_with_only_nonowner_identity_b(server):
    base, _state = server()
    settings = RipperSettings(
        url=base, authorized=True, timeout=5,
        identity_b_token="token-b", identity_b_tenant_marker="bob_test",
    )
    report = RipReport(url=base)
    report.captured_requests = [{"method": "GET", "url": f"{base}/api/notes/1"}]
    res = BOLAScanner(report, settings).scan()
    adj = [f for f in res.findings if "Adjacent" in f.title]
    assert adj and adj[0].confidence == "VERIFIED"
    assert adj[0].url.endswith("/api/notes/2")
    assert NOTE_SECRET not in json.dumps(adj[0].metadata)


# ---------------------------------------------------------------------------
# 2. JWT weak signing key (offline, bounded)
# ---------------------------------------------------------------------------

def test_jwt_weak_secret_expanded_dictionary():
    assert 1000 < weak_secret_dictionary_size() <= 8192
    for secret in ("supersecret123", "jwt-secret-key", "myapp-secret",
                   "flask-secret", "change-me-please", "secret-key-123"):
        token = _jwt(secret)
        assert weak_secret_match(token, {"alg": "HS256"}) == secret, secret
    token512 = _jwt("supersecret123", alg="HS512")
    assert weak_secret_match(token512, {"alg": "HS512"}) == "supersecret123"


def test_jwt_weak_secret_context_derived_and_strong_control():
    payload = {"sub": VICTIM, "iss": "https://api.acme-widgets.example",
               "exp": 4102444800}
    token = _jwt("acme-widgets-secret", payload=payload)
    assert weak_secret_match(token, {"alg": "HS256"}, payload=payload) == "acme-widgets-secret"
    strong = _jwt("x9Q!vR2#mZ8$pL4&nW7@kJ3%hF6^dS1*")
    assert weak_secret_match(strong, {"alg": "HS256"}) is None
    # Asymmetric alg is never dictionary-checked.
    assert weak_secret_match(_jwt("secret"), {"alg": "RS256"}) is None


# ---------------------------------------------------------------------------
# 3. SPA route discovery
# ---------------------------------------------------------------------------

def test_spa_routes_angular_nested_hash_and_routerlink():
    js = """
    const routes = [
      { path: 'admin', component: AdminShell, children: [
          { path: '', component: AdminHome },
          { path: 'users', component: AdminUsers },
          { path: 'users/:id', component: AdminUserDetail },
      ]},
      { path: 'login', component: Login },
      { path: '**', redirectTo: '/login' },
    ];
    const tpl = `<a routerLink="/dashboard">d</a>
                 <a [routerLink]="['/books', bookId, 'secret']">b</a>
                 <a href="#/settings/profile">s</a>
                 <a href="#!/legacy/reports">l</a>`;
    router.navigate(['/orders', orderId]);
    location.hash = '#/inbox/' + threadId;
    """
    routes = set(analyze_client_code(js).routes)
    assert "/admin" in routes
    assert "/admin/users" in routes
    assert "/admin/users/:id" in routes
    assert "/users" not in routes  # child joined to parent, not top-level
    assert "/login" in routes
    assert "/dashboard" in routes
    assert "/books/:bookId/secret" in routes
    assert "#/settings/profile" in routes
    assert "#!/legacy/reports" in routes
    assert "/orders/:orderId" in routes
    assert "#/inbox/:threadId" in routes


def test_spa_routes_react_vue_template_literals():
    js = """
    const router = createBrowserRouter([
      { path: "/", element: <Home/> },
      { path: "/teams/:teamId", children: [{ path: "members", element: <M/> }] },
    ]);
    const vueRoutes = [{ path: '/vue-admin', component: A,
                         children: [{ path: 'audit', component: B }] }];
    const tpl = `<router-link to="/vue/settings">s</router-link>
                 <Route path="/react/reports/:id" element={<R/>} />`;
    navigate(`/invoices/${invoice.id}/pay`);
    fetch(`/api/books/${bookTitle}`);
    axios.get('/api/users/' + userId);
    """
    surface = analyze_client_code(js)
    routes = set(surface.routes)
    assert "/teams/:teamId/members" in routes
    assert "/vue-admin/audit" in routes
    assert "/vue/settings" in routes
    assert "/react/reports/:id" in routes
    assert "/invoices/:id/pay" in routes
    calls = {(c["method"], c["url"]) for c in surface.api_calls}
    assert ("GET", "/api/books/:bookTitle") in calls
    assert ("GET", "/api/users/:userId") in calls


# ---------------------------------------------------------------------------
# 4. Enumeration oracle / login rate limit / unauthorized password change
# ---------------------------------------------------------------------------

def _api_settings(base, **kw):
    defaults = dict(url=base, authorized=True, timeout=5,
                    auth_test_username=VICTIM, auth_test_password=VICTIM_PW,
                    identity_b_token="token-b")
    defaults.update(kw)
    return RipperSettings(**defaults)


def _api_report(base):
    report = RipReport(url=base)
    report.captured_requests = [
        {"method": "POST", "url": f"{base}/users/v1/login"},
    ]
    return report


def test_login_enumeration_oracle_named_finding(server):
    base, _state = server(login_mode="oracle", pw_mode="enforced")
    res = APISecurityScanner(_api_report(base), _api_settings(base)).scan()
    enum = [f for f in res.findings if "Enumeration" in f.title]
    assert enum and enum[0].confidence == "VERIFIED"
    assert VICTIM_PW not in json.dumps(enum[0].metadata)


def test_login_enumeration_hardened_control_and_rate_limit(server):
    base, _state = server(login_mode="generic", pw_mode="enforced")
    res = APISecurityScanner(_api_report(base), _api_settings(base)).scan()
    assert not [f for f in res.findings if "Enumeration" in f.title]
    rate = [f for f in res.findings if "Rate Limit Absent on Login" in f.title]
    assert rate and rate[0].confidence == "LIKELY"


def test_login_rate_limit_present_control(server):
    base, _state = server(login_mode="limited", pw_mode="enforced")
    res = APISecurityScanner(_api_report(base), _api_settings(base)).scan()
    assert not [f for f in res.findings if "Rate Limit Absent" in f.title]


def test_unauthorized_password_change_verified_and_restored(server):
    base, state = server(login_mode="generic", pw_mode="vuln")
    res = APISecurityScanner(_api_report(base), _api_settings(base)).scan()
    hits = [f for f in res.findings if "Password Change" in f.title]
    assert hits and hits[0].confidence == "VERIFIED"
    assert hits[0].metadata.get("password_restored") is True
    # Victim password is back to the original after the check.
    assert state.users[VICTIM] == VICTIM_PW
    assert VICTIM_PW not in json.dumps(hits[0].metadata)
    assert VICTIM_PW not in hits[0].evidence


def test_password_change_enforced_control(server):
    base, state = server(login_mode="generic", pw_mode="enforced")
    res = APISecurityScanner(_api_report(base), _api_settings(base)).scan()
    assert not [f for f in res.findings if "Password Change" in f.title]
    assert state.users[VICTIM] == VICTIM_PW


def test_password_change_approval_deny_and_no_creds_no_attempt(server):
    base, state = server(login_mode="generic", pw_mode="vuln")
    settings = _api_settings(base, approval_policy="state-changing=deny")
    res = APISecurityScanner(_api_report(base), settings).scan()
    assert not [f for f in res.findings if "Password Change" in f.title]
    assert state.pw_change_attempts == 0
    assert state.users[VICTIM] == VICTIM_PW

    base2, state2 = server(login_mode="generic", pw_mode="vuln")
    settings2 = _api_settings(base2, auth_test_password="")
    res2 = APISecurityScanner(_api_report(base2), settings2).scan()
    assert not [f for f in res2.findings if "Password Change" in f.title]
    assert state2.pw_change_attempts == 0


def test_auth_checks_skipped_without_authorized(server):
    base, state = server(login_mode="oracle", pw_mode="vuln")
    settings = _api_settings(base, authorized=False)
    res = APISecurityScanner(_api_report(base), settings).scan()
    assert not [f for f in res.findings
                if "Enumeration" in f.title or "Password Change" in f.title
                or "Rate Limit Absent" in f.title]
    assert state.pw_change_attempts == 0
    assert state.attempts == {}
