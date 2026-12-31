"""Wave10 VAmPI lane: seeded parity for login enumeration + unauthorized
password change.

Seeded+auth (operator-supplied distinct identity pair + auth lane, no
--authorized) previously missed both checks that cold --authorized
found: api_security gated its whole auth surface on the authorized
flag, and the checks need a known test account (auth_test_*) which
seeded mode never published (tokens only).

Rails under test:
  * Enumeration + password change run under the supplied-identity
    pair, same authorization shape as auth_flow (wave9).
  * Password change victim is NEVER a token-only supplied account
    (original password unknown -> restore impossible -> lockout).
    Victim is a disposable account registered inside the same rails
    (auth_flow already registers disposable accounts seeded, e.g.
    mass assignment) or an operator-supplied --auth-test-user/
    password test account; original password is restored + verified.
  * Without a disposable/supplied victim, enumeration still runs
    (known username derived read-only from the profile endpoint /
    JWT claims, one wrong-password attempt) but password change is
    skipped rather than risking the operator's account.
  * Rate-limit bursts joined parity in wave11 (see
    tests/test_wave11_vampi.py); this lane asserts they fire seeded.
  * A lone identity still authorizes nothing.

Synthetic clean-room fixture only (127.0.0.1 ephemeral port), reused
from the wave8 lane.
"""
from __future__ import annotations

import http.server
import threading

import pytest

from app.models import RipReport, RipperSettings
from app.scanners.api_security import APISecurityScanner, auth_surface_authorized
from app.scanners.auth_flow import (
    AuthFlowScanner,
    auth_flow_authorized,
    supplied_identity_pair,
)

from tests.test_wave8_vampi import _State, _handler, _recon


@pytest.fixture()
def api():
    state = _State()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield state, f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _seeded(base: str, **kw) -> RipperSettings:
    s = RipperSettings(
        url=base, authorized=False, scan_bola=True,
        scan_api_security=True, scan_business_logic=True,
        auth_token="tok-seed_a",
        identity_a_token="tok-seed_a", identity_b_token="tok-seed_b")
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def _seed_users(state: _State) -> None:
    for name in ("seed_a", "seed_b"):
        state.users[name] = {"password": "BenchPass1",
                             "email": f"{name}@x.local", "admin": False}


def test_seeded_pair_enumeration_and_password_change(api):
    state, base = api
    _seed_users(state)
    s = _seeded(base)
    AuthFlowScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    assert s.auth_test_username and s.auth_test_password
    assert s.auth_test_username not in ("seed_a", "seed_b")
    assert s.auth_test_disposable is True
    assert s.identity_a_token == "tok-seed_a"
    assert s.identity_b_token == "tok-seed_b"

    result = APISecurityScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    titles = [f.title for f in result.findings]
    assert any("Enumeration" in t for t in titles), titles
    pw = [f for f in result.findings if "Password Change" in f.title]
    assert pw, titles
    assert pw[0].confidence == "VERIFIED"
    assert pw[0].metadata["password_restored"] is True
    assert pw[0].metadata["victim_source"] == "disposable"
    assert state.users["seed_a"]["password"] == "BenchPass1"
    assert state.users["seed_b"]["password"] == "BenchPass1"
    assert state.users[s.auth_test_username]["password"] == s.auth_test_password
    assert any("Rate Limit Absent on Login" in t for t in titles), titles


def test_seeded_without_victim_enumeration_only_no_lockout(api):
    """api_security alone (no auth_flow disposable victim, no supplied
    test credentials): enumeration derives the known username from the
    profile endpoint; password change must NOT touch seed_a/seed_b."""
    state, base = api
    _seed_users(state)
    s = _seeded(base)
    result = APISecurityScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    titles = [f.title for f in result.findings]
    assert any("Enumeration" in t for t in titles), titles
    assert not any("Password Change" in t for t in titles), titles
    assert state.users["seed_a"]["password"] == "BenchPass1"
    assert state.users["seed_b"]["password"] == "BenchPass1"
    assert set(state.users) == {"seed_a", "seed_b"}


def test_seeded_supplied_test_account_is_victim_and_restored(api):
    state, base = api
    _seed_users(state)
    s = _seeded(base, auth_test_username="seed_a",
                auth_test_password="BenchPass1")
    result = APISecurityScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    pw = [f for f in result.findings if "Password Change" in f.title]
    assert pw and pw[0].confidence == "VERIFIED"
    assert pw[0].metadata["password_restored"] is True
    assert pw[0].metadata["victim_source"] == "operator_supplied_test_account"
    assert state.users["seed_a"]["password"] == "BenchPass1"
    assert state.users["seed_b"]["password"] == "BenchPass1"


def test_lone_identity_authorizes_no_auth_surface(api):
    state, base = api
    _seed_users(state)
    s = _seeded(base, identity_b_token="")
    assert auth_surface_authorized(s) == (False, "not_authorized")
    result = APISecurityScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    titles = [f.title for f in result.findings]
    assert not any("Enumeration" in t or "Password Change" in t
                   for t in titles), titles
    assert state.users["seed_a"]["password"] == "BenchPass1"
    assert set(state.users) == {"seed_a", "seed_b"}


def test_auth_surface_authorization_shapes():
    base = "http://127.0.0.1:9"
    assert auth_surface_authorized(
        RipperSettings(url=base, authorized=True))[0] is True
    assert auth_surface_authorized(_seeded(base)) == (
        True, "supplied_identity_pair")
    no_lane = _seeded(base, scan_bola=False, scan_api_security=False,
                      scan_business_logic=False)
    assert auth_surface_authorized(no_lane)[0] is False
    same = _seeded(base, identity_b_token="tok-seed_a")
    assert auth_surface_authorized(same)[0] is False


def test_cookie_identity_pair_counts_as_supplied_pair():
    base = "http://127.0.0.1:9"
    s = RipperSettings(url=base, authorized=False, scan_api_security=True,
                       identity_a_cookie="session=aaa",
                       identity_b_cookie="session=bbb")
    assert supplied_identity_pair(s) is True
    assert auth_flow_authorized(s) == (True, "supplied_identity_pair")
    s.identity_b_cookie = "session=aaa"
    assert supplied_identity_pair(s) is False
    assert auth_flow_authorized(s)[0] is False
