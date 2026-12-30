"""Wave 4 crypto_tls deepening tests (TDD failing-first).

Covers:
1. Authorized live TLS protocol probing depth behind LiveChecker rails
2. Batch-GCD shared RSA prime / duplicate modulus detection (clean-room)
3. PQC (post-quantum cryptography) inventory & readiness assessment
4. Check catalog, registry, CLI wiring, local fixtures, and GT ratchet

Everything is synthetic and uses local mocks or localhost fixtures only.
"""
from __future__ import annotations

import base64
import json
import math
import shutil
import ssl
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from app.approvals import ApprovalGate, classify_action
from app.live_specialists import LiveCheckContext
from app.models import RipperSettings, RipReport, Severity

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "crypto_tls"
NOW = datetime(2026, 12, 30, tzinfo=timezone.utc)

# Small synthetic primes for fast deterministic unit tests (NEVER real keys).
_P1 = 1000000007
_Q1 = 1000000009
_P2 = 1000000021
_Q2 = 1000000033
_P3 = 1000000087
_N_SHARED_A = _P1 * _Q1
_N_SHARED_B = _P1 * _P2  # shares _P1 with A
_N_CHAINED_C = _P2 * _P3  # shares _P2 with B
_N_IND_1 = 1000000093 * 1000000097
_N_IND_2 = 1000000103 * 1000000123


def _ctx(**kw) -> LiveCheckContext:
    kw.setdefault("authorized", True)
    kw.setdefault("allowlist", "127.0.0.1,localhost,lab.example.com")
    kw.setdefault("execute", True)
    return LiveCheckContext(**kw)


def _check_ids(findings) -> set:
    out = set()
    for f in findings:
        meta = getattr(f, "metadata", None) or {}
        if meta.get("check_id"):
            out.add(meta["check_id"])
        if meta.get("crypto_kind"):
            out.add(meta["crypto_kind"])
    return out


class FakeTlsProber:
    """Deterministic fake TLS prober matching the analyze_crypto_tls_live contract."""

    def __init__(self, responses: Dict[Tuple[str, int], Dict[str, Any]]):
        self.responses = responses
        self.calls: List[Tuple[str, int, str]] = []

    def __call__(self, host: str, port: int, probe_spec: Dict[str, Any],
                 timeout: float) -> Dict[str, Any]:
        kind = str(probe_spec.get("kind") or "protocol")
        label = str(probe_spec.get("value") or "")
        self.calls.append((host, port, f"{kind}:{label}"))
        host_data = self.responses.get((host, port), {})
        if kind == "protocol":
            protocols = host_data.get("protocols", {})
            if label in protocols:
                entry = protocols[label]
                if isinstance(entry, dict):
                    return dict(entry)
                return {"accepted": bool(entry)}
            return {"accepted": False}
        if kind == "cipher":
            ciphers = host_data.get("weak_ciphers", {})
            if label in ciphers:
                entry = ciphers[label]
                if isinstance(entry, dict):
                    return dict(entry)
                return {"accepted": bool(entry)}
            return {"accepted": False}
        if kind == "metadata":
            return dict(host_data.get("metadata", {}))
        return {"accepted": False}


# ---------------------------------------------------------------------------
# 1. Rails, approval class, registry, CLI wiring
# ---------------------------------------------------------------------------

def test_live_crypto_tls_action_class_and_passive_unchanged():
    assert classify_action("live_crypto_tls") == "active-probe"
    assert classify_action("crypto_tls") == "passive"


def test_specialist_registry_exposes_live_crypto_tls():
    from app.specialist_registry import get_specialist

    spec = get_specialist("crypto_tls")
    assert spec is not None
    assert "--live-crypto-tls-target" in spec.cli_flags
    assert "live_crypto_tls_targets" in spec.settings_fields


def test_live_dry_run_is_default_and_makes_no_probes():
    from app.crypto_tls import analyze_crypto_tls_live

    prober = FakeTlsProber({})
    result = analyze_crypto_tls_live(
        ["https://127.0.0.1:8443"],
        ctx=_ctx(execute=False), prober=prober)
    assert prober.calls == []
    assert result.findings == []
    live = result.metadata["live"]
    assert live["dry_run"] is True
    assert live["executed"] is False
    assert live["requests_made"] == 0
    assert live["planned_requests"]


@pytest.mark.parametrize("overrides,match", [
    ({"authorized": False}, "authorized"),
    ({"allowlist": ""}, "allowlist"),
    ({"allowlist": "other.example.com"}, "not in allowlist"),
    ({"approval_gate": ApprovalGate("active-probe=deny")}, "approval"),
    ({"approval_gate": ApprovalGate("active-probe=ask")}, "approval"),
])
def test_live_crypto_tls_rails_fail_closed(overrides, match):
    from app.crypto_tls import analyze_crypto_tls_live

    prober = FakeTlsProber({})
    with pytest.raises(PermissionError, match=match):
        analyze_crypto_tls_live(
            ["https://127.0.0.1:8443"],
            ctx=_ctx(**overrides), prober=prober)
    assert prober.calls == []


def test_live_crypto_tls_kill_switch_blocks_before_any_probe():
    from app.crypto_tls import analyze_crypto_tls_live
    from app.universal import KillSwitch, KillSwitchEngaged

    prober = FakeTlsProber({})
    with pytest.raises(KillSwitchEngaged):
        analyze_crypto_tls_live(
            ["https://127.0.0.1:8443"],
            ctx=_ctx(kill_switch=KillSwitch(engaged=True)),
            prober=prober)
    assert prober.calls == []


@pytest.mark.parametrize("url", [
    "https://169.254.169.254:443/",
    "https://metadata.google.internal/",
    "https://user:pass@127.0.0.1:8443/",
    "https://127.0.0.1:8443/?token=secretvalue",
    "ftp://127.0.0.1:21/",
    "https://100.100.100.200/",
])
def test_live_crypto_tls_rejects_dangerous_or_credentialed_targets(url):
    from app.crypto_tls import analyze_crypto_tls_live

    prober = FakeTlsProber({})
    with pytest.raises((PermissionError, ValueError)):
        analyze_crypto_tls_live(
            [url],
            ctx=_ctx(allowlist="127.0.0.1,169.254.169.254,"
                               "metadata.google.internal,100.100.100.200"),
            prober=prober)
    assert prober.calls == []


def test_live_crypto_tls_resolved_metadata_ip_blocked(monkeypatch):
    import socket as socket_mod
    from app.crypto_tls import analyze_crypto_tls_live

    monkeypatch.setattr(
        socket_mod, "getaddrinfo",
        lambda *a, **k: [(socket_mod.AF_INET, socket_mod.SOCK_STREAM, 6,
                          "", ("169.254.169.254", 443))])
    result = analyze_crypto_tls_live(["https://lab.example.com"], ctx=_ctx())
    assert result.metadata["live"]["requests_made"] == 0
    assert any("metadata" in e or "link-local" in e
               for e in result.metadata["live"]["errors"])


def test_live_crypto_tls_probe_budget_enforced():
    from app.crypto_tls import analyze_crypto_tls_live

    prober = FakeTlsProber({
        ("127.0.0.1", 8443): {"protocols": {"TLSv1.3": True, "TLSv1.2": True}},
        ("127.0.0.1", 8444): {"protocols": {"TLSv1.3": True, "TLSv1.2": True}},
    })
    result = analyze_crypto_tls_live(
        ["https://127.0.0.1:8443", "https://127.0.0.1:8444"],
        ctx=_ctx(max_requests=3), prober=prober)
    assert len(prober.calls) == 3
    assert result.metadata["live"]["requests_made"] == 3
    assert any("budget" in e for e in result.metadata["live"]["errors"])


def test_live_crypto_tls_cleartext_http_target_flagged_without_probing():
    from app.crypto_tls import analyze_crypto_tls_live

    prober = FakeTlsProber({})
    result = analyze_crypto_tls_live(
        ["http://127.0.0.1:8080"], ctx=_ctx(), prober=prober)
    assert prober.calls == []
    assert "crypto_tls.live.cleartext_target" in _check_ids(result.findings)
    assert result.findings[0].severity == Severity.HIGH
    assert result.findings[0].tier == "observed"


def test_live_crypto_tls_audit_log_records_decisions():
    from app.crypto_tls import analyze_crypto_tls_live

    c = _ctx()
    prober = FakeTlsProber({
        ("127.0.0.1", 8443): {"protocols": {"TLSv1.3": True}},
    })
    analyze_crypto_tls_live(["https://127.0.0.1:8443"], ctx=c, prober=prober)
    actions = [e["action"] for e in c.audit.entries]
    assert "live_crypto_tls" in actions
    assert any(e["decision"] == "executed" for e in c.audit.entries)


# ---------------------------------------------------------------------------
# 2. Live TLS protocol probing depth (matrix, ciphers, metadata, PQC, GCD)
# ---------------------------------------------------------------------------

def test_live_crypto_tls_deep_protocol_and_cipher_probing():
    from app.crypto_tls import analyze_crypto_tls_live

    prober = FakeTlsProber({
        ("lab.example.com", 443): {
            "protocols": {
                "TLSv1.3": {
                    "accepted": True,
                    "cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
                    "group": "X25519",
                },
                "TLSv1.2": {
                    "accepted": True,
                    "cipher": ("AES128-SHA", "TLSv1.2", 128),
                    "group": "secp256r1",
                },
                "TLSv1.1": {"accepted": True, "cipher": ("ECDHE-RSA-AES128-SHA", "TLSv1.1", 128)},
                "TLSv1.0": {"accepted": True, "cipher": ("DES-CBC3-SHA", "TLSv1.0", 112)},
                "SSLv3": {"accepted": True, "cipher": ("RC4-SHA", "SSLv3", 128)},
            },
            "weak_ciphers": {
                "RC4-SHA": {"accepted": True, "cipher": ("RC4-SHA", "TLSv1.2", 128)},
                "DES-CBC3-SHA": {"accepted": True, "cipher": ("DES-CBC3-SHA", "TLSv1.2", 112)},
            },
            "metadata": {
                "compression": True,
                "secure_renegotiation": False,
                "tls_fallback_scsv": False,
                "dh_bits": 1024,
                "curves": ["secp192r1", "X25519"],
                "ocsp_stapling": False,
                "server_preference": False,
                "session_tickets": True,
                "alpn": "h2",
            },
        },
    })
    result = analyze_crypto_tls_live(
        ["https://lab.example.com"], ctx=_ctx(), prober=prober)
    ids = _check_ids(result.findings)
    assert "tls-weak-protocol" in ids
    assert "cipher-rc4" in ids
    assert "cipher-3des" in ids
    assert "cipher-no-forward-secrecy" in ids
    assert "tls-compression" in ids
    assert "tls-insecure-renegotiation" in ids
    assert "tls-no-downgrade-protection" in ids
    assert "tls-weak-dh" in ids
    assert "tls-weak-curve" in ids
    assert "tls-no-ocsp-stapling" in ids
    assert "tls-client-cipher-preference" in ids
    assert "tls-session-tickets" in ids
    assert all(f.metadata.get("live") is True for f in result.findings)
    assert all(f.tier == "observed" for f in result.findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    # Protocol matrix recorded
    matrix = result.metadata["live"]["targets_detail"]["https://lab.example.com:443"]["protocols"]
    assert matrix["SSLv3"]["accepted"] is True
    assert matrix["TLSv1.3"]["accepted"] is True
    # PQC inventory attached
    pqc = result.metadata.get("pqc_inventory") or {}
    assert pqc.get("summary", {}).get("quantum_vulnerable", 0) >= 1


def test_live_crypto_tls_modern_target_has_no_severe_findings():
    from app.crypto_tls import analyze_crypto_tls_live

    prober = FakeTlsProber({
        ("lab.example.com", 443): {
            "protocols": {
                "TLSv1.3": {
                    "accepted": True,
                    "cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
                    "group": "X25519MLKEM768",
                },
                "TLSv1.2": {"accepted": False},
                "TLSv1.1": {"accepted": False},
                "TLSv1.0": {"accepted": False},
                "SSLv3": {"accepted": False},
            },
            "metadata": {
                "compression": False,
                "secure_renegotiation": True,
                "tls_fallback_scsv": True,
                "ocsp_stapling": True,
                "server_preference": True,
                "session_tickets": False,
            },
        },
    })
    result = analyze_crypto_tls_live(
        ["https://lab.example.com"], ctx=_ctx(), prober=prober)
    non_info = [f for f in result.findings if f.severity != Severity.INFO]
    assert non_info == []
    pqc = result.metadata["pqc_inventory"]
    assert pqc["summary"]["pqc_hybrid"] >= 1
    assert pqc["summary"]["quantum_vulnerable"] == 0


def test_live_crypto_tls_runs_batch_gcd_across_live_targets():
    from app.crypto_tls import analyze_crypto_tls_live

    cert_a = {
        "subject": "CN=a.lab.example.com", "issuer": "CN=CA",
        "not_before": NOW - timedelta(days=10),
        "not_after": NOW + timedelta(days=90),
        "san_dns": ["a.lab.example.com"],
        "signature_algorithm": "sha256WithRSAEncryption",
        "public_key": {"algorithm": "RSA", "bits": 2048},
        "rsa_modulus": _N_SHARED_A,
    }
    cert_b = {
        "subject": "CN=b.lab.example.com", "issuer": "CN=CA",
        "not_before": NOW - timedelta(days=10),
        "not_after": NOW + timedelta(days=90),
        "san_dns": ["b.lab.example.com"],
        "signature_algorithm": "sha256WithRSAEncryption",
        "public_key": {"algorithm": "RSA", "bits": 2048},
        "rsa_modulus": _N_SHARED_B,
    }
    prober = FakeTlsProber({
        ("a.lab.example.com", 443): {
            "protocols": {"TLSv1.3": {"accepted": True, "cert": cert_a}},
        },
        ("b.lab.example.com", 443): {
            "protocols": {"TLSv1.3": {"accepted": True, "cert": cert_b}},
        },
    })
    result = analyze_crypto_tls_live(
        ["https://a.lab.example.com", "https://b.lab.example.com"],
        ctx=_ctx(allowlist="a.lab.example.com,b.lab.example.com"),
        prober=prober)
    assert "cert-rsa-shared-prime" in _check_ids(result.findings)
    gcd_f = [f for f in result.findings
             if f.metadata.get("crypto_kind") == "cert-rsa-shared-prime"][0]
    assert gcd_f.severity == Severity.CRITICAL
    assert str(_P1) not in gcd_f.evidence  # never leak raw prime factor


def test_live_crypto_tls_localhost_ssl_fixture(tmp_path):
    """Real loopback TLS handshake using stdlib ssl.SSLContext (no mocks)."""
    from app.crypto_tls import analyze_crypto_tls_live

    openssl = shutil.which("openssl")
    if not openssl:
        import os
        for candidate in (
            r"C:\Program Files\Git\usr\bin\openssl.exe",
            r"C:\Program Files (x86)\Git\usr\bin\openssl.exe",
        ):
            if os.path.isfile(candidate):
                openssl = candidate
                break
    if not openssl:
        pytest.skip("openssl CLI not available to generate local TLS fixture")

    cert_file = tmp_path / "server.pem"
    key_file = tmp_path / "server.key"
    subprocess.run([
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key_file), "-out", str(cert_file),
        "-days", "7", "-subj", "/CN=127.0.0.1",
        "-addext", "subjectAltName=IP:127.0.0.1",
    ], check=True, capture_output=True)

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(cert_file), str(key_file))
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    import socket
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with server_ctx.wrap_socket(conn, server_side=True) as sconn:
                    sconn.recv(64)
            except (ssl.SSLError, OSError):
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        result = analyze_crypto_tls_live(
            [f"https://127.0.0.1:{port}"], ctx=_ctx())
    finally:
        stop.set()
        srv.close()
        t.join(timeout=2)

    live = result.metadata["live"]
    assert live["executed"] is True
    assert live["requests_made"] >= 1
    key = f"https://127.0.0.1:{port}"
    protos = live["targets_detail"][key]["protocols"]
    assert protos["TLSv1.3"]["accepted"] or protos["TLSv1.2"]["accepted"]
    assert "cert-self-signed" in _check_ids(result.findings)
    assert result.metadata["pqc_inventory"]["summary"]["total"] >= 1


def test_scanner_merges_live_and_records_denial_without_crashing():
    from app.crypto_tls import CryptoTlsScanner

    settings = RipperSettings(
        url="",
        live_crypto_tls_targets=["https://127.0.0.1:8443"],
        authorized=False,
        live_allowlist="127.0.0.1",
        live_execute=True,
    )
    result = CryptoTlsScanner(RipReport(url=""), settings).scan()
    assert result.metadata["enabled"] is True
    assert result.metadata["live"]["denied"]
    assert result.findings == []


def test_settings_serialize_live_crypto_tls_targets_redacted():
    settings = RipperSettings(
        url="",
        live_crypto_tls_targets=["https://127.0.0.1:8443/?sig=secret123"],
    )
    data = settings.to_dict()
    assert "secret123" not in json.dumps(data)
    assert "live_crypto_tls_targets" in data


def test_cli_live_crypto_tls_flag_parse_validate_and_dry_run_report(tmp_path):
    from app.cli import _validate_root_opts, build_parser, run_cli

    opts = build_parser().parse_args([
        "--live-crypto-tls-target", "https://127.0.0.1:8443",
        "--authorized", "--live-allowlist", "127.0.0.1",
    ])
    assert opts.live_crypto_tls_targets == ["https://127.0.0.1:8443"]
    assert _validate_root_opts(opts) == []

    bad = build_parser().parse_args([
        "--live-crypto-tls-target", "https://169.254.169.254/",
        "--authorized", "--live-allowlist", "169.254.169.254",
    ])
    assert _validate_root_opts(bad)

    out = tmp_path / "report.json"
    rc = run_cli([
        "--live-crypto-tls-target", "https://127.0.0.1:8443",
        "--authorized", "--live-allowlist", "127.0.0.1",
        "--json", str(out), "--quiet",
    ])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    section = data["crypto_tls"]
    assert section["live"]["dry_run"] is True
    assert section["live"]["requests_made"] == 0
    assert section["live"]["planned_requests"]
    cov = {r["id"]: r for r in data["specialist_coverage"]["modules"]}
    assert cov["crypto_tls"]["status"] == "ran"


# ---------------------------------------------------------------------------
# 3. Batch-GCD shared RSA prime & duplicate modulus detection
# ---------------------------------------------------------------------------

def test_batch_gcd_math_coprime_shared_chained_and_duplicates():
    from app.crypto_tls import batch_gcd

    # Empty & single
    assert batch_gcd([]) == []
    assert batch_gcd([_N_IND_1]) == [1]

    # Pairwise coprime -> all 1s
    assert batch_gcd([_N_IND_1, _N_IND_2]) == [1, 1]

    # Two share _P1, one independent
    res = batch_gcd([_N_SHARED_A, _N_IND_1, _N_SHARED_B])
    assert res == [_P1, 1, _P1]

    # Chained shared primes: A shares _P1 with B; B shares _P2 with C
    res_chain = batch_gcd([_N_SHARED_A, _N_SHARED_B, _N_CHAINED_C, _N_IND_1])
    assert res_chain[0] == _P1
    assert res_chain[1] == _P1 * _P2  # shares factors with both A and C
    assert res_chain[2] == _P2
    assert res_chain[3] == 1

    # Duplicate modulus yields n itself
    res_dup = batch_gcd([_N_IND_1, _N_IND_1, _N_IND_2])
    assert res_dup == [_N_IND_1, _N_IND_1, 1]


def test_analyze_rsa_batch_gcd_flags_shared_prime_without_leaking_prime():
    from app.crypto_tls import analyze_rsa_batch_gcd

    certs = [
        {"subject": "CN=host1.example", "serial": 1001,
         "public_key": {"algorithm": "RSA", "bits": 2048, "n": _N_SHARED_A}},
        {"subject": "CN=host2.example", "serial": 1002,
         "public_key": {"algorithm": "RSA", "bits": 2048,
                        "modulus": hex(_N_SHARED_B)}},
        {"subject": "CN=clean.example", "serial": 1003,
         "public_key": {"algorithm": "RSA", "bits": 2048, "n": _N_IND_1}},
    ]
    findings = analyze_rsa_batch_gcd(certs)
    shared = [f for f in findings
              if f.metadata.get("crypto_kind") == "cert-rsa-shared-prime"]
    assert len(shared) == 2
    for f in shared:
        assert f.severity == Severity.CRITICAL
        assert f.tier == "observed"
        assert f.confidence == "LIKELY"
        assert "factor_bits=" in f.evidence
        assert str(_P1) not in f.evidence
        assert str(_Q1) not in f.evidence
        assert str(_P2) not in f.evidence


def test_analyze_rsa_batch_gcd_duplicate_modulus_vs_identical_cert_trap():
    from app.crypto_tls import analyze_rsa_batch_gcd

    # Trap: identical cert repeated twice -> NO finding
    dup_cert = {"subject": "CN=same.example", "issuer": "CN=CA",
                "serial": 42, "rsa_modulus": _N_IND_1,
                "public_key": {"algorithm": "RSA", "bits": 2048}}
    assert analyze_rsa_batch_gcd([dup_cert, dict(dup_cert)]) == []

    # Distinct certs (different CN/serial) sharing exact modulus -> MEDIUM
    distinct_a = {"subject": "CN=a.example", "issuer": "CN=CA",
                  "serial": 101, "rsa_modulus": _N_IND_1,
                  "public_key": {"algorithm": "RSA", "bits": 2048}}
    distinct_b = {"subject": "CN=b.example", "issuer": "CN=CA",
                  "serial": 102, "rsa_modulus": _N_IND_1,
                  "public_key": {"algorithm": "RSA", "bits": 2048}}
    findings = analyze_rsa_batch_gcd([distinct_a, distinct_b])
    assert "cert-rsa-duplicate-modulus" in _check_ids(findings)
    assert "cert-rsa-shared-prime" not in _check_ids(findings)
    assert all(f.severity == Severity.MEDIUM for f in findings)


def test_analyze_rsa_batch_gcd_coprime_trap_and_bounds():
    from app.crypto_tls import analyze_rsa_batch_gcd

    certs = [
        {"subject": f"CN=h{i}.example", "serial": i,
         "rsa_modulus": p * q,
         "public_key": {"algorithm": "RSA", "bits": 2048}}
        for i, (p, q) in enumerate([
            (1000000007, 1000000009),
            (1000000021, 1000000033),
            (1000000087, 1000000093),
        ], start=1)
    ]
    assert analyze_rsa_batch_gcd(certs) == []

    # Invalid / non-positive / bool moduli are safely ignored
    weird = [
        {"subject": "CN=zero", "rsa_modulus": 0},
        {"subject": "CN=neg", "rsa_modulus": -15},
        {"subject": "CN=bool", "rsa_modulus": True},
        {"subject": "CN=badhex", "rsa_modulus": "not-hex"},
        {"subject": "CN=huge", "rsa_modulus": (1 << 20000) + 1},
    ]
    assert analyze_rsa_batch_gcd(weird) == []


def test_der_parser_exposes_top_level_rsa_modulus_preserving_public_key():
    from app.crypto_tls import parse_pem_certificates
    from tests.test_r5_crypto_tls import PEM_WEAK

    parsed = parse_pem_certificates(PEM_WEAK)
    assert len(parsed) == 1
    c = parsed[0]
    assert c["public_key"] == {"algorithm": "RSA", "bits": 1024}
    assert isinstance(c.get("rsa_modulus"), int)
    assert c["rsa_modulus"].bit_length() == 1024


# ---------------------------------------------------------------------------
# 4. PQC (Post-Quantum Cryptography) inventory & readiness
# ---------------------------------------------------------------------------

def test_pqc_inventory_classifies_vulnerable_hybrid_safe_and_symmetric():
    from app.crypto_tls import build_pqc_inventory

    inv = build_pqc_inventory(
        certificates=[
            {
                "subject": "CN=classic.example",
                "public_key": {"algorithm": "RSA", "bits": 2048},
                "signature_algorithm": "sha256WithRSAEncryption",
            },
            {
                "subject": "CN=pqc.example",
                "public_key": {"algorithm": "ML-DSA-65"},
                "signature_algorithm": "ML-DSA-65",
            },
        ],
        tls={
            "protocols": ["TLSv1.3", "TLSv1.2"],
            "groups": ["X25519", "X25519MLKEM768", "X25519Kyber768Draft00"],
            "ciphers": [
                "TLS_AES_256_GCM_SHA384",
                "TLS_AES_128_GCM_SHA256",
                "RC4-SHA",
            ],
        },
        sources={
            "crypto.py": (
                "key = RSA.generate(2048)\n"
                "kem = MLKEM768.encapsulate(pk)\n"
                "sig = ecdsa.generate_key()\n"
            ),
        },
    )
    summary = inv["summary"]
    assert summary["total"] >= 8
    assert summary["quantum_vulnerable"] >= 3  # RSA key/sig, X25519, source RSA/ecdsa
    assert summary["pqc_safe"] >= 2            # ML-DSA-65 key/sig + MLKEM768
    assert summary["pqc_hybrid"] >= 2          # X25519MLKEM768 + draft
    assert summary["quantum_resistant"] >= 1   # AES-256-GCM-SHA384
    assert summary["transitional"] >= 1        # AES-128-GCM-SHA256
    assert summary["broken"] >= 1              # RC4-SHA
    assert 0 <= summary["readiness_score"] <= 100
    assert inv["metadata"]["schema"] == "webripper-pqc-inventory/v1"
    assert inv["metadata"]["tier"] == "observed"


def test_pqc_readiness_findings_and_pqc_ready_trap():
    from app.crypto_tls import analyze_pqc_readiness

    inv_bad, findings_bad = analyze_pqc_readiness(
        certificates=[{
            "subject": "CN=legacy.example",
            "public_key": {"algorithm": "RSA", "bits": 2048},
            "signature_algorithm": "sha256WithRSAEncryption",
        }],
        tls={
            "protocols": ["TLSv1.3"],
            "groups": ["X25519", "X25519Kyber768Draft00"],
            "ciphers": ["TLS_AES_128_GCM_SHA256"],
        },
        emit_findings=True,
    )
    ids = _check_ids(findings_bad)
    assert "pqc-quantum-vulnerable-key" in ids
    assert "pqc-quantum-vulnerable-sig" in ids
    assert "pqc-quantum-vulnerable-kex" in ids
    assert "pqc-symmetric-sub256" in ids
    assert "pqc-legacy-draft-hybrid" in ids
    assert inv_bad["pqc_ready"] is False

    # Trap: fully PQC-ready stack -> zero non-INFO findings
    inv_ok, findings_ok = analyze_pqc_readiness(
        certificates=[{
            "subject": "CN=pqc.example",
            "public_key": {"algorithm": "ML-DSA-65"},
            "signature_algorithm": "ML-DSA-65",
        }],
        tls={
            "protocols": ["TLSv1.3"],
            "groups": ["X25519MLKEM768"],
            "ciphers": ["TLS_AES_256_GCM_SHA384"],
        },
        emit_findings=True,
    )
    assert inv_ok["pqc_ready"] is True
    assert [f for f in findings_ok if f.severity != Severity.INFO] == []


def test_der_parser_recognizes_nist_pqc_oids():
    from app.crypto_tls import _KEY_OIDS, _SIG_OIDS

    assert _SIG_OIDS["2.16.840.1.101.3.4.3.17"] == "ML-DSA-44"
    assert _SIG_OIDS["2.16.840.1.101.3.4.3.18"] == "ML-DSA-65"
    assert _SIG_OIDS["2.16.840.1.101.3.4.3.19"] == "ML-DSA-87"
    assert _KEY_OIDS["2.16.840.1.101.3.4.4.2"] == "ML-KEM-768"
    assert _KEY_OIDS["2.16.840.1.101.3.4.3.18"] == "ML-DSA-65"


# ---------------------------------------------------------------------------
# 5. Catalog, fixtures, and scanner integration
# ---------------------------------------------------------------------------

def test_check_catalog_contains_wave4_crypto_tls_checks():
    from app.check_catalog import list_checks

    ids = {c.id for c in list_checks("crypto_tls")}
    expected = {
        "cert-rsa-shared-prime",
        "cert-rsa-duplicate-modulus",
        "pqc-quantum-vulnerable-key",
        "pqc-quantum-vulnerable-sig",
        "pqc-quantum-vulnerable-kex",
        "pqc-no-hybrid-kex",
        "pqc-symmetric-sub256",
        "pqc-legacy-draft-hybrid",
        "crypto_tls.live.cleartext_target",
    }
    assert expected <= ids


def test_local_crypto_tls_fixtures_and_scanner_integration():
    from app.crypto_tls import CryptoTlsScanner

    assert (FIXTURES / "shared_prime_certs.json").is_file()
    assert (FIXTURES / "pqc_posture_vulnerable.json").is_file()
    assert (FIXTURES / "pqc_posture_ready.json").is_file()
    assert (FIXTURES / "live_probe_fixture.json").is_file()

    settings = RipperSettings(
        url="",
        crypto_tls_paths=[
            str(FIXTURES / "shared_prime_certs.json"),
            str(FIXTURES / "pqc_posture_vulnerable.json"),
        ],
    )
    result = CryptoTlsScanner(RipReport(url=""), settings).scan()
    ids = _check_ids(result.findings)
    assert "cert-rsa-shared-prime" in ids
    assert "pqc_inventory" in result.metadata
    assert result.metadata["pqc_inventory"]["summary"]["quantum_vulnerable"] >= 1
    assert result.metadata["batch_gcd"]["shared_prime_count"] >= 1
