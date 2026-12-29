"""Slice 15: JWT / GraphQL alias / OAuth checks + engagement memory.

All fixtures are local HTTP servers; no external network.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from app.cli import build_parser, run_cli
from app.engagement import EngagementStore, redact_value
from app.models import FileResult, RipReport, RipperSettings
from app.scanners.graphql import GraphQLScanner
from app.scanners.jwt import JWTScanner, decode_jwt, weak_secret_match
from app.scanners.oauth import OAuthScanner
from app.validation.receipt import verify_receipt_evidence


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_jwt(payload, secret="secret", alg="HS256"):
    head = _b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = _b64(json.dumps(payload).encode())
    if alg == "none":
        return f"{head}.{body}."
    sig = hmac.new(secret.encode(), f"{head}.{body}".encode(),
                   hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(sig)}"


class Fixture:
    """Local target: protected API, OAuth authorize, GraphQL."""

    def __init__(self, accept_none=True, validate_redirect=False):
        self.accept_none = accept_none
        self.validate_redirect = validate_redirect
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, body, ctype="application/json", headers=None):
                raw = body.encode() if isinstance(body, str) else body
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                p = urlparse(self.path)
                if p.path == "/api/me":
                    auth = self.headers.get("Authorization", "")
                    token = auth.removeprefix("Bearer ").strip()
                    decoded = decode_jwt(token) if token else None
                    if decoded and decoded[0].get("alg") == "none" and outer.accept_none:
                        return self._send(200, json.dumps({"user": "alice", "role": "admin"}))
                    if decoded and decoded[0].get("alg") == "HS256" and token.endswith(
                            make_jwt(decoded[1]).split(".")[2]):
                        return self._send(200, json.dumps({"user": "alice"}))
                    return self._send(401, json.dumps({"error": "unauthorized"}))
                if p.path == "/oauth/authorize":
                    params = parse_qs(p.query)
                    redirect = (params.get("redirect_uri") or [""])[0]
                    if outer.validate_redirect and "webripper-probe.invalid" in redirect:
                        return self._send(400, json.dumps({"error": "invalid redirect_uri"}))
                    loc = redirect + "?code=fixture-code&state=x"
                    return self._send(302, "", headers={"Location": loc})
                if p.path == "/.well-known/openid-configuration":
                    return self._send(200, json.dumps({
                        "issuer": outer.base,
                        "grant_types_supported": ["authorization_code", "password"],
                        "response_types_supported": ["code", "token"],
                    }))
                return self._send(404, json.dumps({"error": "not found"}))

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode()
                p = urlparse(self.path)
                if p.path != "/graphql":
                    return self._send(404, "{}")
                try:
                    payload = json.loads(raw)
                except Exception:
                    return self._send(400, "{}")
                if isinstance(payload, list):
                    return self._send(200, json.dumps(
                        [{"data": {"__typename": "Query"}} for _ in payload]))
                query = payload.get("query", "")
                if "__schema" in query:
                    return self._send(200, json.dumps({"data": {"__schema": {
                        "queryType": {"name": "Query"},
                        "types": [{"name": "Query", "kind": "OBJECT",
                                   "fields": [{"name": "user"}]}],
                    }}}))
                if "__typename" in query:
                    import re
                    aliases = re.findall(r"(\w+):\s*__typename", query)
                    if aliases:
                        return self._send(200, json.dumps(
                            {"data": {a: "Query" for a in aliases}}))
                    return self._send(200, json.dumps({"data": {"__typename": "Query"}}))
                return self._send(200, json.dumps({"errors": [
                    {"message": "Cannot query field. Did you mean \"user\"?"}]}))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def target():
    fx = Fixture()
    yield fx
    fx.close()


def _report(base, pages=None, captured=None, files=None):
    return RipReport(url=base, pages=pages or [base + "/"],
                     captured_requests=captured or [], files=files or [])


def _settings(base, **kw):
    kw.setdefault("timeout", 5)
    kw.setdefault("delay", 0.0)
    return RipperSettings(url=base, **kw)


# ---------------------------------------------------------------- JWT

def test_jwt_weak_secret_missing_exp_sensitive_claims(target):
    token = make_jwt({"sub": "1", "password": "hunter2-fixture", "role": "user"})
    assert weak_secret_match(token, {"alg": "HS256"}) == "secret"
    scanner = JWTScanner(_report(target.base), _settings(target.base, auth_token=token))
    result = scanner.scan()
    titles = {f.title: f for f in result.findings}
    assert titles["JWT Signed With Weak Dictionary Secret"].confidence == "VERIFIED"
    assert verify_receipt_evidence(
        titles["JWT Signed With Weak Dictionary Secret"])[0]
    assert "JWT Missing Expiry (exp)" in titles
    sensitive = titles["JWT Contains Sensitive Claims"]
    assert "hunter2-fixture" not in json.dumps(sensitive.metadata)
    assert token not in json.dumps([f.metadata for f in result.findings])


def test_jwt_alg_none_verified_only_when_accepted(target):
    import time
    token = make_jwt({"sub": "1", "exp": int(time.time()) + 3600},
                     secret="a-long-random-signing-secret-not-in-dictionary-42")
    report = _report(target.base, captured=[{"url": target.base + "/api/me"}])
    scanner = JWTScanner(report, _settings(target.base, auth_token=token,
                                           authorized=True))
    result = scanner.scan()
    accepted = [f for f in result.findings if f.title == "JWT alg=none Token Accepted"]
    assert len(accepted) == 1
    assert accepted[0].confidence == "VERIFIED"
    assert accepted[0].metadata["negative_controls"]["no_token_status"] == 401
    assert verify_receipt_evidence(accepted[0])[0]


def test_jwt_alg_none_not_claimed_when_rejected_or_unauthorized():
    fx = Fixture(accept_none=False)
    try:
        import time
        token = make_jwt({"sub": "1", "exp": int(time.time()) + 3600},
                         secret="a-long-random-signing-secret-not-in-dictionary-42")
        report = _report(fx.base, captured=[{"url": fx.base + "/api/me"}])
        result = JWTScanner(report, _settings(fx.base, auth_token=token,
                                              authorized=True)).scan()
        assert not [f for f in result.findings if "alg=none Token Accepted" in f.title]
        # Unauthorized: no active replay at all.
        result2 = JWTScanner(report, _settings(fx.base, auth_token=token,
                                               authorized=False)).scan()
        assert not [f for f in result2.findings if "Accepted" in f.title]
    finally:
        fx.close()


def test_jwt_found_in_response_header_and_body(target, tmp_path):
    import time
    token = make_jwt({"sub": "2", "exp": int(time.time()) + 3600})
    body_file = tmp_path / "app.js"
    body_file.write_text(f"const t = '{token}';")
    files = [FileResult(url=target.base + "/app.js", status=200,
                        local_path=str(body_file),
                        response_headers={"Set-Cookie": f"session={token}; HttpOnly"})]
    result = JWTScanner(_report(target.base, files=files),
                        _settings(target.base)).scan()
    assert result.metadata["tokens_inspected"] == 1
    assert any("Weak Dictionary" in f.title for f in result.findings)


# ---------------------------------------------------------------- OAuth

def _authorize_url(base):
    return (f"{base}/oauth/authorize?response_type=code&client_id=fixture-client"
            f"&redirect_uri={base}/callback&scope=openid%20offline_access")


def test_oauth_passive_state_pkce_and_discovery(target):
    report = _report(target.base, pages=[_authorize_url(target.base)])
    result = OAuthScanner(report, _settings(target.base)).scan()
    titles = {f.title for f in result.findings}
    assert "OAuth Authorization Request Missing state" in titles
    assert "OAuth PKCE Absent On Authorization Request" in titles
    assert "OIDC Provider Allows Password Grant" in titles
    assert "OIDC Provider Does Not Advertise PKCE" in titles
    # No redirect probe without authorization.
    assert "OAuth redirect_uri Not Validated" not in titles


def test_oauth_redirect_probe_verified_and_negative():
    fx = Fixture(validate_redirect=False)
    try:
        report = _report(fx.base, pages=[_authorize_url(fx.base)])
        result = OAuthScanner(report, _settings(fx.base, authorized=True)).scan()
        probe = [f for f in result.findings
                 if f.title == "OAuth redirect_uri Not Validated"]
        assert len(probe) == 1 and probe[0].confidence == "VERIFIED"
        assert verify_receipt_evidence(probe[0])[0]
    finally:
        fx.close()
    fx2 = Fixture(validate_redirect=True)
    try:
        report = _report(fx2.base, pages=[_authorize_url(fx2.base)])
        result = OAuthScanner(report, _settings(fx2.base, authorized=True)).scan()
        assert not [f for f in result.findings
                    if f.title == "OAuth redirect_uri Not Validated"]
    finally:
        fx2.close()


# ---------------------------------------------------------------- GraphQL

def test_graphql_alias_amplification_with_control(target):
    scanner = GraphQLScanner(_report(target.base + "/graphql"),
                             _settings(target.base + "/graphql", authorized=True))
    result = scanner.scan()
    titles = {f.title: f for f in result.findings}
    assert "GraphQL Schema Introspection Enabled" in titles
    assert "GraphQL Query Batching Enabled" in titles
    alias = titles["GraphQL Alias Amplification Allowed"]
    assert alias.confidence == "VERIFIED"
    assert alias.metadata["aliases_resolved"] == 20
    assert verify_receipt_evidence(alias)[0]


# ---------------------------------------------------------------- engagement

def _run_report(base, findings, pages, hyps):
    return {
        "url": base, "start_time": "2026-12-29T00:00:00",
        "crawl": {"pages": pages, "files": []},
        "scans": [{"scanner_name": "jwt", "findings": findings}],
        "hypothesis_ledger": {"hypotheses": hyps},
    }


def test_engagement_memory_diff_and_redaction(tmp_path):
    base = "http://127.0.0.1:9999"
    db = str(tmp_path / "engagement.db")
    store = EngagementStore(db)
    secret_token = make_jwt({"sub": "1"})
    f1 = {"category": "jwt", "title": "Weak secret", "severity": "CRITICAL",
          "confidence": "VERIFIED", "url": base + "/api/me?token=" + secret_token,
          "evidence": f"Bearer {secret_token}"}
    f2 = {"category": "oauth", "title": "Missing state", "severity": "MEDIUM",
          "confidence": "LIKELY", "url": base + "/oauth/authorize", "evidence": ""}
    hyp = {"check_family": "idor", "endpoint": base + "/api/users/1",
           "method": "GET", "param": "id", "state": "pending"}
    first = store.record_run(_run_report(base, [f1, f2], [base + "/"], [hyp]), base)
    assert first["diff"]["summary"]["first_run"] is True
    assert first["diff"]["summary"]["new"] == 2

    hyp2 = dict(hyp, state="confirmed")
    second = store.record_run(
        _run_report(base, [f1], [base + "/", base + "/admin"], [hyp2]), base)
    summary = second["diff"]["summary"]
    assert summary["new"] == 0 and summary["fixed"] == 1
    assert summary["persisting"] == 1
    assert summary["new_surface"] == 1
    assert summary["hypothesis_outcome_changes"] == 1
    assert second["diff"]["hypothesis_outcome_changes"][0]["to"] == "confirmed"

    history = store.history(base)
    assert len(history) == 2
    assert store.diff_latest(base)["run_id"] == second["run_id"]
    raw = open(db, "rb").read()
    assert secret_token.encode() not in raw
    assert b"Bearer eyJ" not in raw


def test_redact_value_nested():
    out = redact_value({"Authorization": "Bearer abcdefgh12345678",
                        "nested": {"api_key": "xyz", "ok": "fine"}})
    assert out["Authorization"] == "<redacted>"
    assert out["nested"]["api_key"] == "<redacted>"
    assert out["nested"]["ok"] == "fine"


def test_cli_flags_and_history_subcommand(tmp_path, capsys):
    opts = build_parser().parse_args(["http://127.0.0.1:1", "--no-jwt"])
    assert opts.scan_jwt is False and opts.scan_oauth is True
    db = str(tmp_path / "e.db")
    store = EngagementStore(db)
    store.record_run(_run_report("http://127.0.0.1:9999", [], [], []),
                     "http://127.0.0.1:9999")
    rc = run_cli(["history", "http://127.0.0.1:9999", "--engagement-db", db])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Engagement Memory" in out and "#1" in out
