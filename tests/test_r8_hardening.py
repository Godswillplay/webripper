"""Round 8 hardening: adversarial inputs for r4-r7 specialist modules.

Covers: redaction leaks (quoted JSON keys, missing key names), regex
backtracking DoS in redactors, RecursionError on deeply nested JSON,
crashes on wrong-type/huge values, and placeholder false positives.
Local fixtures only, no network.
"""
import time

import pytest

CANARY = "CANARY" + "X" * 20
DEEP_JSON = "[" * 100_000 + "]" * 100_000


# ---------------------------------------------------------------------------
# 1. Redaction: quoted JSON keys must not leak
# ---------------------------------------------------------------------------

JSON_SECRET = (
    '{"password": "%s", "api_key": "%s", "token": "%s", '
    '"client_secret": "%s"}' % (CANARY, CANARY, CANARY, CANARY)
)


def _redactors():
    from app.database import redact_text as db
    from app.email_security import redact_text as email
    from app.forensics import redact_text as forensics
    from app.iot_ot import redact_text as iot
    from app.physical import redact_text as physical
    from app.privacy import redact_text as privacy
    from app.web3 import redact_text as web3
    from app.wireless import redact_text as wireless

    return {
        "forensics": forensics, "privacy": privacy, "database": db,
        "web3": web3, "email": email, "iot": iot,
        "physical": physical, "wireless": wireless,
    }


@pytest.mark.parametrize("name", sorted(_redactors()))
def test_redact_quoted_json_keys(name):
    assert CANARY not in _redactors()[name](JSON_SECRET)


@pytest.mark.parametrize("name", sorted(_redactors()))
def test_redact_single_quoted_keys(name):
    text = "{'password': '%s', 'api_key': '%s'}" % (CANARY, CANARY)
    assert CANARY not in _redactors()[name](text)


def test_wireless_redact_api_key_unquoted():
    from app.wireless import redact_text
    assert CANARY not in redact_text(f"api_key={CANARY} client_secret={CANARY}")


def test_network_sanitize_string_secrets():
    from app.network_ad import sanitize
    assert CANARY not in sanitize(JSON_SECRET)
    assert CANARY not in sanitize(
        f"api_key={CANARY} client_secret={CANARY} access_key={CANARY}")


def test_cloud_sanitize_evidence_kv_secrets():
    from app.cloud import _sanitize_evidence
    out = _sanitize_evidence(
        f'{{"password": "{CANARY}", "api_key": "{CANARY}"}} '
        f"token={CANARY}")
    assert CANARY not in out


def test_forensics_finding_evidence_json_secret():
    """JSON log line whose message embeds a quoted-key secret."""
    from app.forensics import analyze_forensics
    lines = [
        '{"message": "login failed {\\"password\\": \\"%s\\"}"}' % CANARY,
    ] * 12
    result = analyze_forensics(lines)
    assert CANARY not in repr(result.findings)
    assert CANARY not in repr(result.timeline)


# ---------------------------------------------------------------------------
# 2. Redactor regex backtracking (DoS on long word-char runs)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(_redactors()))
@pytest.mark.parametrize("payload", ["x" * 12_000, "1" * 12_000,
                                     "a." * 6_000])
def test_redact_no_catastrophic_backtracking(name, payload):
    start = time.monotonic()
    _redactors()[name](payload)
    assert time.monotonic() - start < 2.0


def test_osint_exposure_no_email_backtracking():
    from app.osint_defense import analyze_exposure
    start = time.monotonic()
    analyze_exposure("a." * 6_000)
    assert time.monotonic() - start < 2.0


# ---------------------------------------------------------------------------
# 3. Deeply nested JSON must not raise RecursionError
# ---------------------------------------------------------------------------

def test_deep_json_specialist_analyzers():
    from app.database import analyze_database
    from app.email_security import analyze_email_security
    from app.physical import analyze_physical
    from app.privacy import analyze_privacy
    from app.web3 import analyze_web3

    for fn in (analyze_database, analyze_email_security, analyze_physical,
               analyze_privacy, analyze_web3):
        fn(DEEP_JSON)  # must not raise


def test_deep_json_forensics():
    from app.forensics import analyze_forensics, parse_log_lines
    parse_log_lines([DEEP_JSON])
    analyze_forensics(DEEP_JSON)


def test_deep_json_auth_scanner_helpers():
    from app.scanners.auth_session import (
        _extract_reset_token, _redact_json_keys)
    assert _extract_reset_token(DEEP_JSON) == (None, None)
    deep_obj = cur = []
    for _ in range(3000):
        nxt = []
        cur.append(nxt)
        cur = nxt
    _redact_json_keys(deep_obj, frozenset({"password"}))  # must not raise


def test_deep_json_api_scanner_payload():
    from app.scanners.api_security import analyze_json_exposure
    deep_obj = cur = {}
    for _ in range(3000):
        nxt = {}
        cur["a"] = nxt
        cur = nxt
    analyze_json_exposure(deep_obj)  # depth-capped already; stays safe


# ---------------------------------------------------------------------------
# 4. Wrong-type / huge-value crashes
# ---------------------------------------------------------------------------

def test_cloud_data_non_dict():
    from app.cloud import analyze_cloud_data
    for bad in ([1, 2], "str", 123, 12.5):
        result = analyze_cloud_data(None, bad)
        assert result.findings == []


def test_certificate_wrong_types():
    from app.crypto_tls import analyze_certificate
    analyze_certificate(
        {"subject": 123, "san": [123, None, {"x": 1}],
         "not_after": "999999999999999999", "key_size": "abc",
         "sig_alg": None},
        hostname="x.example.com")


def test_certificate_huge_epoch():
    from app.crypto_tls import analyze_certificate
    analyze_certificate({"not_after": 10 ** 30, "not_before": -(10 ** 30)})


def test_iot_binary_blob_wrong_types():
    from app.iot_ot import analyze_binary_blob
    for bad in (123, -1, 10 ** 100, 12.5, None, {"a": 1}):
        analyze_binary_blob(bad)  # must not raise


# ---------------------------------------------------------------------------
# 5. False positives: placeholder credential values in API responses
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", [
    "your-api-key-here", "your_api_key", "changeme", "change-me",
    "example-api-key", "insert-token-here", "TODO", "xxxxxxxxxxxx",
    "${API_KEY}", "{{ api_key }}", "sk-xxxxxxxxxxxxxxxxxxxx",
])
def test_api_exposure_placeholder_not_flagged(value):
    from app.scanners.api_security import analyze_json_exposure
    out = analyze_json_exposure({"api_key": value})
    assert out["high_fields"] == []


def test_api_exposure_real_secret_still_flagged():
    from app.scanners.api_security import analyze_json_exposure
    out = analyze_json_exposure({"api_key": "sk-live-9f8e7d6c5b4a3210"})
    assert out["high_fields"] == ["api_key"]
