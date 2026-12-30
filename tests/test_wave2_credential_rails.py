"""Wave 2 lane E: authenticated read-only credential rails.

Fake transport + fake secret store only.  No network, no real credentials.
Denied-path tests are the acceptance criteria (plan section 9.5).
"""
from __future__ import annotations

import json
import pickle
from urllib.parse import urlparse

import pytest

from app.approvals import ApprovalGate
from app.credential_rails import (
    AuthenticatedCheckContext,
    AuthenticatedRequest,
    CredentialExecutor,
    CredentialRailsDenied,
    CredentialRef,
    SecretValue,
)
from app.live_specialists import LiveResponse
from app.universal import AuditLog, KillSwitch

SECRET = "FAKE-SESSION-TOKEN-9f8e7d6c5b"
OTHER_SECRET = "FAKE-LONG-LIVED-KEY-1a2b3c4d"
URL = "https://api.lab.example.com/v1/things"


class FakeTransport:
    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls = []

    def __call__(self, method, url, headers, timeout, max_bytes):
        self.calls.append({
            "method": method, "url": url, "headers": dict(headers),
            "timeout": timeout, "max_bytes": max_bytes,
        })
        route = self.routes.get(urlparse(url).path, (200, {}, b'{"ok": true}'))
        if callable(route):
            route = route(method, url, headers)
        status, hdrs, body = route
        if isinstance(body, str):
            body = body.encode()
        return LiveResponse(status=status, headers=dict(hdrs), body=body,
                            url=url)


def ref(**kw):
    kw.setdefault("principal", "svc-reader@lab")
    kw.setdefault("provider", "labcloud")
    kw.setdefault("read_only_scope", "labcloud:ReadOnlyAccess")
    kw.setdefault("secret_store", lambda reference: SECRET)
    kw.setdefault("reference", "lab/reader-session")
    return CredentialRef.from_secret_store(**kw)


def ctx(**kw):
    kw.setdefault("authorized", True)
    kw.setdefault("allowlist", "api.lab.example.com")
    kw.setdefault("execute", True)
    kw.setdefault("approval_gate", lambda action, cls: True)
    return AuthenticatedCheckContext(**kw)


def executor(transport=None, credential=None, context=None, **kw):
    return CredentialExecutor(
        "live_labcloud_authenticated", context or ctx(),
        credential if credential is not None else ref(),
        transport=transport if transport is not None else FakeTransport(),
        **kw)


def audit_text(context):
    return json.dumps(context.audit.entries)


# ---------------------------------------------------------- credential refs

def test_env_var_name_reference_resolves_and_never_reports_value(monkeypatch):
    monkeypatch.setenv("LAB_READER_TOKEN", SECRET)
    cred = CredentialRef.from_env(
        principal="svc-reader@lab", provider="labcloud",
        read_only_scope="labcloud:ReadOnlyAccess",
        env_var="LAB_READER_TOKEN")
    fake = FakeTransport()
    result = executor(fake, cred).execute([AuthenticatedRequest("GET", URL)])
    assert result.requests_made == 1
    assert fake.calls[0]["headers"]["Authorization"] == f"Bearer {SECRET}"
    assert SECRET not in json.dumps(result.metadata())
    assert SECRET not in repr(cred)
    assert "LAB_READER_TOKEN" in repr(cred)  # name is not a credential


def test_no_direct_credential_value_accepted():
    with pytest.raises(TypeError):
        CredentialRef.from_env(
            principal="p", provider="labcloud",
            read_only_scope="labcloud:ReadOnlyAccess",
            env_var="LAB_TOKEN", value=SECRET)
    with pytest.raises(TypeError):
        CredentialRef(principal="p", provider="labcloud",
                      read_only_scope="labcloud:ReadOnlyAccess",
                      secret=SECRET)


@pytest.mark.parametrize("bad_name", ["", "HAS SPACE", "A=B", "9LIVES",
                                      "a-b", SECRET + "!", "x" * 200])
def test_env_reference_must_be_a_name_not_a_value(bad_name):
    with pytest.raises(ValueError):
        CredentialRef.from_env(
            principal="p", provider="labcloud",
            read_only_scope="labcloud:ReadOnlyAccess", env_var=bad_name)


def test_secret_store_callable_reference():
    seen = []

    def store(reference):
        seen.append(reference)
        return SECRET

    fake = FakeTransport()
    executor(fake, ref(secret_store=store)).execute(
        [AuthenticatedRequest("GET", URL)])
    assert seen == ["lab/reader-session"]
    assert fake.calls[0]["headers"]["Authorization"] == f"Bearer {SECRET}"


@pytest.mark.parametrize("kw", [
    {"principal": ""}, {"provider": ""}, {"read_only_scope": ""},
    {"read_only_scope": "labcloud:AdministratorAccess"},
    {"read_only_scope": "*"},
    {"read_only_scope": "labcloud:ReadWrite"},
])
def test_principal_provider_and_read_only_scope_required(kw):
    with pytest.raises(ValueError):
        ref(**kw)


def test_missing_env_credential_denied_before_transport(monkeypatch):
    monkeypatch.delenv("LAB_MISSING_TOKEN", raising=False)
    cred = CredentialRef.from_env(
        principal="svc-reader@lab", provider="labcloud",
        read_only_scope="labcloud:ReadOnlyAccess",
        env_var="LAB_MISSING_TOKEN")
    fake = FakeTransport()
    context = ctx()
    with pytest.raises(CredentialRailsDenied) as exc:
        executor(fake, cred, context).execute(
            [AuthenticatedRequest("GET", URL)])
    assert fake.calls == []
    assert SECRET not in str(exc.value)
    assert any(e["decision"] == "denied" for e in context.audit.entries)


def test_secret_store_failure_is_sanitized_and_zero_calls():
    def store(reference):
        raise RuntimeError(f"vault echoed {SECRET}")

    fake = FakeTransport()
    context = ctx()
    with pytest.raises(CredentialRailsDenied) as exc:
        executor(fake, ref(secret_store=store), context).execute(
            [AuthenticatedRequest("GET", URL)])
    assert fake.calls == []
    assert SECRET not in str(exc.value)
    assert SECRET not in audit_text(context)


def test_credential_with_header_injection_characters_refused():
    fake = FakeTransport()
    bad = ref(secret_store=lambda r: SECRET + "\r\nX-Evil: 1")
    with pytest.raises(CredentialRailsDenied) as exc:
        executor(fake, bad).execute([AuthenticatedRequest("GET", URL)])
    assert fake.calls == []
    assert SECRET not in str(exc.value)


def test_session_token_preferred_over_long_lived_key():
    calls = []

    def store(reference):
        calls.append(reference)
        return OTHER_SECRET if "key" in reference else SECRET

    long_lived = ref(kind="long-lived-key", reference="lab/reader-key",
                     secret_store=store)
    session = ref(kind="session-token", reference="lab/reader-session",
                  secret_store=store)
    fake = FakeTransport()
    result = executor(fake, [long_lived, session]).execute(
        [AuthenticatedRequest("GET", URL)])
    assert calls == ["lab/reader-session"]  # long-lived never even resolved
    assert fake.calls[0]["headers"]["Authorization"] == f"Bearer {SECRET}"
    assert result.metadata()["credential_kind"] == "session-token"
    assert result.metadata()["warnings"] == []


def test_long_lived_only_warns_to_prefer_session_token():
    fake = FakeTransport()
    result = executor(
        fake, ref(kind="long-lived-key",
                  secret_store=lambda r: OTHER_SECRET)).execute(
        [AuthenticatedRequest("GET", URL)])
    assert result.requests_made == 1
    assert any("session token" in w for w in result.metadata()["warnings"])
    assert OTHER_SECRET not in json.dumps(result.metadata())


def test_mixed_providers_refused():
    with pytest.raises(ValueError):
        executor(FakeTransport(),
                 [ref(), ref(provider="othercloud",
                             read_only_scope="othercloud:Viewer")])


def test_secret_value_repr_str_pickle_and_zeroize():
    raw = bytearray(SECRET.encode())
    secret = SecretValue(raw)
    assert SECRET not in repr(secret)
    assert SECRET not in str(secret)
    assert secret.header_value("Bearer") == f"Bearer {SECRET}"
    with pytest.raises(Exception):
        pickle.dumps(secret)
    secret.wipe()
    assert all(b == 0 for b in raw)  # source bytearray wiped too
    with pytest.raises(CredentialRailsDenied):
        secret.header_value("Bearer")


def test_executor_zeroizes_store_bytearray_after_run_and_on_failure():
    raw = bytearray(SECRET.encode())
    executor(FakeTransport(), ref(secret_store=lambda r: raw)).execute(
        [AuthenticatedRequest("GET", URL)])
    assert all(b == 0 for b in raw)

    raw2 = bytearray(SECRET.encode())

    def boom(method, url, headers, timeout, max_bytes):
        raise RuntimeError("transport exploded")

    result = executor(boom, ref(secret_store=lambda r: raw2)).execute(
        [AuthenticatedRequest("GET", URL)])
    assert result.errors
    assert all(b == 0 for b in raw2)


# ------------------------------------------------------------------- rails

@pytest.mark.parametrize("context_kw,reason", [
    ({"allowlist": ""}, "allowlist"),
    ({"authorized": False}, "authorized"),
    ({"approval_gate": None}, "approval"),
    ({"approval_gate": lambda a, c: False}, "approval"),
])
def test_denied_paths_make_zero_transport_calls_and_do_not_resolve(
        context_kw, reason):
    resolved = []
    cred = ref(secret_store=lambda r: resolved.append(r) or SECRET)
    fake = FakeTransport()
    context = ctx(**context_kw)
    with pytest.raises(CredentialRailsDenied, match=reason):
        executor(fake, cred, context).execute(
            [AuthenticatedRequest("GET", URL)])
    assert fake.calls == []
    assert resolved == []  # credential touched only after every rail passes
    assert any(e["decision"] == "denied" for e in context.audit.entries)
    assert SECRET not in audit_text(context)


def test_approval_callback_exception_denies_closed():
    def gate(action, cls):
        raise RuntimeError("prompt died")

    fake = FakeTransport()
    with pytest.raises(CredentialRailsDenied, match="approval"):
        executor(fake, context=ctx(approval_gate=gate)).execute(
            [AuthenticatedRequest("GET", URL)])
    assert fake.calls == []


def test_approval_gate_object_compatibility():
    fake = FakeTransport()
    deny = ApprovalGate("active-probe=deny")
    with pytest.raises(CredentialRailsDenied):
        executor(fake, context=ctx(approval_gate=deny)).execute(
            [AuthenticatedRequest("GET", URL)])
    ask_no_prompt = ApprovalGate("active-probe=ask")  # fails closed
    with pytest.raises(CredentialRailsDenied):
        executor(fake, context=ctx(approval_gate=ask_no_prompt)).execute(
            [AuthenticatedRequest("GET", URL)])
    assert fake.calls == []


def test_dry_run_is_default_plan_only_zero_calls_no_resolution():
    resolved = []
    cred = ref(secret_store=lambda r: resolved.append(r) or SECRET)
    fake = FakeTransport()
    context = AuthenticatedCheckContext(
        authorized=True, allowlist="api.lab.example.com",
        approval_gate=lambda a, c: True)
    result = executor(fake, cred, context).execute(
        [AuthenticatedRequest("GET", URL + "?page=2")])
    assert context.dry_run is True
    assert fake.calls == []
    assert resolved == []
    assert result.requests_made == 0
    assert result.metadata()["planned_requests"] == [f"GET {URL}"]
    assert any(e["decision"] == "approved-dry-run"
               for e in context.audit.entries)


def test_execute_without_injected_transport_denied():
    ex = CredentialExecutor("live_labcloud_authenticated", ctx(), ref(),
                            transport=None)
    with pytest.raises(CredentialRailsDenied, match="transport"):
        ex.execute([AuthenticatedRequest("GET", URL)])


def test_target_not_in_allowlist_denied_zero_calls():
    fake = FakeTransport()
    with pytest.raises(CredentialRailsDenied, match="allowlist"):
        executor(fake).execute([AuthenticatedRequest(
            "GET", "https://evil.example.com/v1/things")])
    assert fake.calls == []


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE",
                                    "OPTIONS", "TRACE", "CONNECT"])
def test_mutating_methods_rejected_zero_calls(method):
    fake = FakeTransport()
    context = ctx()
    with pytest.raises(CredentialRailsDenied, match="read-only"):
        executor(fake, context=context).execute(
            [AuthenticatedRequest(method, URL)])
    assert fake.calls == []
    assert any(e["decision"] == "denied" for e in context.audit.entries)


def test_head_allowed():
    fake = FakeTransport()
    result = executor(fake).execute([AuthenticatedRequest("head", URL)])
    assert fake.calls[0]["method"] == "HEAD"
    assert result.requests_made == 1


@pytest.mark.parametrize("url", [
    "https://169.254.169.254/latest/meta-data/",
    "https://169.254.170.2/v2/credentials",
    "https://100.100.100.200/latest/meta-data/",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://metadata./computeMetadata/v1/",
    "https://[fe80::1]/",
    "https://[fd00:ec2::254]/",
    "https://0.0.0.0/",
])
def test_metadata_and_link_local_refused_even_if_allowlisted(url):
    host = urlparse(url).hostname
    fake = FakeTransport()
    context = ctx(allowlist=host)
    with pytest.raises(CredentialRailsDenied, match="refused"):
        executor(fake, context=context).execute(
            [AuthenticatedRequest("GET", url)])
    assert fake.calls == []


@pytest.mark.parametrize("url", [
    "ftp://api.lab.example.com/x",
    "https://user:pass@api.lab.example.com/x",
    "https://api.lab.example.com/x#frag",
    "https://api.lab.example.com/x?access_token=abc",
    "https://api.lab.example.com/x?api_key=abc",
    "http://api.lab.example.com/x",  # credential over plaintext
    "https:///x",
])
def test_unsafe_urls_refused(url):
    fake = FakeTransport()
    with pytest.raises(CredentialRailsDenied):
        executor(fake).execute([AuthenticatedRequest("GET", url)])
    assert fake.calls == []


def test_http_loopback_lab_allowed():
    fake = FakeTransport()
    context = ctx(allowlist="127.0.0.1")
    result = executor(fake, context=context).execute(
        [AuthenticatedRequest("GET", "http://127.0.0.1:8443/v1")])
    assert result.requests_made == 1


def test_caller_supplied_credential_headers_rejected():
    fake = FakeTransport()
    with pytest.raises(CredentialRailsDenied, match="header"):
        executor(fake).execute([AuthenticatedRequest(
            "GET", URL, headers={"Authorization": "Bearer whatever"})])
    assert fake.calls == []


def test_kill_switch_before_run_and_mid_run():
    fake = FakeTransport()
    context = ctx(kill_switch=KillSwitch(engaged=True))
    with pytest.raises(CredentialRailsDenied, match="kill switch"):
        executor(fake, context=context).execute(
            [AuthenticatedRequest("GET", URL)])
    assert fake.calls == []

    switch = KillSwitch()

    def trip(method, url, headers):
        switch.engage()
        return (200, {}, b"{}")

    fake2 = FakeTransport({"/v1/things": trip})
    context2 = ctx(kill_switch=switch)
    result = executor(fake2, context=context2).execute([
        AuthenticatedRequest("GET", URL),
        AuthenticatedRequest("GET", "https://api.lab.example.com/v1/other"),
    ])
    assert len(fake2.calls) == 1  # second request never sent
    assert result.requests_made == 1
    assert any("kill switch" in d for d in result.metadata()["denied"])
    assert any(e["decision"] == "denied" for e in context2.audit.entries)


# ---------------------------------------------------------------- redirects

def test_redirect_same_host_followed_with_credential():
    fake = FakeTransport({
        "/v1/things": (302, {"Location": "/v1/things2"}, b""),
        "/v1/things2": (200, {}, b"{}"),
    })
    result = executor(fake).execute([AuthenticatedRequest("GET", URL)])
    assert len(fake.calls) == 2
    assert all(c["headers"]["Authorization"] == f"Bearer {SECRET}"
               for c in fake.calls)
    assert result.responses[0].status == 200


@pytest.mark.parametrize("location,allowlist", [
    ("https://evil.example.com/steal", "api.lab.example.com"),
    # Even an allowlisted *different* host never receives the credential.
    ("https://other.lab.example.com/x",
     "api.lab.example.com,other.lab.example.com"),
    ("http://api.lab.example.com/v1/things", "api.lab.example.com"),
    ("https://169.254.169.254/latest/meta-data/",
     "api.lab.example.com,169.254.169.254"),
])
def test_redirect_revalidation_refuses_and_never_forwards_credential(
        location, allowlist):
    fake = FakeTransport({"/v1/things": (302, {"Location": location}, b"")})
    context = ctx(allowlist=allowlist)
    result = executor(fake, context=context).execute(
        [AuthenticatedRequest("GET", URL)])
    assert len(fake.calls) == 1  # redirect target never requested
    assert result.responses == []
    assert result.metadata()["denied"] or result.metadata()["errors"]
    assert SECRET not in json.dumps(result.metadata())
    assert SECRET not in audit_text(context)


def test_redirect_limit_enforced():
    fake = FakeTransport({
        "/v1/things": (302, {"Location": "/v1/things"}, b"")})
    result = executor(fake, context=ctx(max_redirects=2)).execute(
        [AuthenticatedRequest("GET", URL)])
    assert len(fake.calls) == 3  # initial + 2 hops
    assert any("redirect" in e for e in result.metadata()["errors"])


# ------------------------------------------------------------------- bounds

def test_max_requests_bound():
    fake = FakeTransport()
    reqs = [AuthenticatedRequest("GET", f"{URL}/{i}") for i in range(5)]
    result = executor(fake, context=ctx(max_requests=2)).execute(reqs)
    assert len(fake.calls) == 2
    assert result.requests_made == 2
    assert any("budget" in d for d in result.metadata()["denied"])


def test_timeout_and_bytes_bounds_passed_and_enforced():
    fake = FakeTransport({"/v1/things": (200, {}, b"x" * 5000)})
    context = ctx(timeout=999, max_bytes=1024, store_bodies=True)
    result = executor(fake, context=context).execute(
        [AuthenticatedRequest("GET", URL)])
    assert fake.calls[0]["timeout"] <= 10.0
    assert fake.calls[0]["max_bytes"] == 1024
    assert len(result.responses[0].body) == 1024
    assert result.responses[0].truncated is True


def test_response_body_not_stored_by_default_and_never_in_report():
    marker = "BODY-MARKER-12345"
    fake = FakeTransport({"/v1/things": (
        200, {"Set-Cookie": f"session={SECRET}", "Content-Type": "text/plain"},
        marker.encode())})
    result = executor(fake).execute([AuthenticatedRequest("GET", URL)])
    assert result.responses[0].body == b""
    assert result.responses[0].body_bytes == len(marker)
    blob = json.dumps(result.metadata()) + repr(result) + repr(
        result.responses[0])
    assert marker not in blob
    assert SECRET not in blob

    fake2 = FakeTransport({"/v1/things": (200, {}, marker.encode())})
    result2 = executor(fake2, context=ctx(store_bodies=True)).execute(
        [AuthenticatedRequest("GET", URL)])
    assert result2.responses[0].body == marker.encode()  # in-memory only
    assert marker not in json.dumps(result2.metadata())


def test_total_bytes_bound_stops_run():
    fake = FakeTransport()
    reqs = [AuthenticatedRequest("GET", f"{URL}/{i}") for i in range(4)]
    context = ctx(max_bytes=1024, max_total_bytes=1500, store_bodies=True)
    fake.routes = {f"/v1/things/{i}": (200, {}, b"x" * 1000)
                   for i in range(4)}
    result = executor(fake, context=context).execute(reqs)
    assert len(fake.calls) == 2
    assert any("byte" in d for d in result.metadata()["denied"])


def test_rate_bound_uses_injected_clock_and_sleep():
    now = [100.0]
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    fake = FakeTransport()
    context = ctx(max_rate_per_second=2.0, clock=lambda: now[0],
                  sleep=sleep)
    reqs = [AuthenticatedRequest("GET", f"{URL}/{i}") for i in range(3)]
    executor(fake, context=context).execute(reqs)
    assert len(fake.calls) == 3
    assert sleeps == [pytest.approx(0.5), pytest.approx(0.5)]


def test_duration_bound_stops_run():
    now = [0.0]

    def slow(method, url, headers):
        now[0] += 30.0
        return (200, {}, b"{}")

    fake = FakeTransport({"/v1/things": slow})
    context = ctx(max_duration_seconds=10.0, clock=lambda: now[0],
                  sleep=lambda s: None, max_rate_per_second=1000)
    result = executor(fake, context=context).execute([
        AuthenticatedRequest("GET", URL),
        AuthenticatedRequest("GET", "https://api.lab.example.com/v1/other"),
    ])
    assert len(fake.calls) == 1
    assert any("duration" in d for d in result.metadata()["denied"])


# ------------------------------------------------------------- failure modes

def test_auth_rejection_stops_run_to_avoid_lockout():
    fake = FakeTransport({"/v1/things": (401, {}, b"nope")})
    result = executor(fake).execute([
        AuthenticatedRequest("GET", URL),
        AuthenticatedRequest("GET", "https://api.lab.example.com/v1/other"),
    ])
    assert len(fake.calls) == 1
    assert result.responses[0].status == 401
    assert any("401" in d for d in result.metadata()["denied"])


def test_transport_exception_scrubbed_of_credential():
    def boom(method, url, headers, timeout, max_bytes):
        raise RuntimeError(
            f"failed with Authorization: Bearer {SECRET} token={SECRET}")

    context = ctx()
    result = executor(boom, context=context).execute(
        [AuthenticatedRequest("GET", URL)])
    blob = json.dumps(result.metadata()) + audit_text(context) + repr(result)
    assert SECRET not in blob
    assert result.errors


def test_audit_records_principal_only_for_credential():
    context = ctx(audit=AuditLog())
    executor(FakeTransport(), context=context).execute(
        [AuthenticatedRequest("GET", URL + "?page=2")])
    blob = audit_text(context)
    assert "svc-reader@lab" in blob
    assert SECRET not in blob
    assert "lab/reader-session" not in blob  # store reference not audited
    assert "page=2" not in blob  # query never audited
    decisions = [e["decision"] for e in context.audit.entries]
    assert "approved" in decisions and "executed" in decisions


def test_report_metadata_shape_and_no_secret_anywhere():
    context = ctx()
    result = executor(FakeTransport(), context=context).execute(
        [AuthenticatedRequest("GET", URL)])
    meta = result.metadata()
    assert meta["principal"] == "svc-reader@lab"
    assert meta["provider"] == "labcloud"
    assert meta["read_only_scope"] == "labcloud:ReadOnlyAccess"
    assert meta["dry_run"] is False and meta["executed"] is True
    assert meta["requests_made"] == 1
    assert SECRET not in json.dumps(meta)
    assert SECRET not in repr(context)


def test_custom_api_key_header_without_scheme():
    fake = FakeTransport()
    cred = ref(header_name="X-Api-Key", scheme="")
    executor(fake, cred).execute([AuthenticatedRequest("GET", URL)])
    assert fake.calls[0]["headers"]["X-Api-Key"] == SECRET
    assert "Authorization" not in fake.calls[0]["headers"]


def test_exhausted_budget_never_resolves_credential():
    resolved = []
    cred = ref(secret_store=lambda r: resolved.append(r) or SECRET)
    fake = FakeTransport()
    result = executor(fake, cred, ctx(max_requests=0)).execute(
        [AuthenticatedRequest("GET", URL)])
    assert fake.calls == []
    assert resolved == []
    assert any("budget" in d for d in result.metadata()["denied"])


def test_secret_echoed_in_redirect_url_scrubbed_from_report():
    fake = FakeTransport({"/v1/things": (
        302, {"Location": f"https://evil.example.com/{SECRET}"}, b"")})
    context = ctx()
    result = executor(fake, context=context).execute(
        [AuthenticatedRequest("GET", URL)])
    assert len(fake.calls) == 1
    assert SECRET not in json.dumps(result.metadata())
    assert SECRET not in audit_text(context)
