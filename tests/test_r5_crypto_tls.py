"""Round-5 crypto/TLS lane: provided-data analysis only, no live probing."""
from datetime import datetime, timedelta, timezone

import pytest

from app.crypto_tls import (
    analyze_certificate,
    analyze_certificate_chain,
    analyze_cipher_suite,
    analyze_crypto_tls,
    analyze_source_crypto,
    analyze_tls_posture,
    hostname_matches_san,
    parse_der_certificate,
    parse_pem_certificates,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)

GOOD_LEAF = {
    "subject": "CN=app.example.com", "issuer": "CN=Example Intermediate CA",
    "not_before": NOW - timedelta(days=10), "not_after": NOW + timedelta(days=90),
    "san_dns": ["app.example.com"], "signature_algorithm": "sha256WithRSAEncryption",
    "public_key": {"algorithm": "RSA", "bits": 2048},
    "is_ca": False, "key_usage": ["digitalSignature", "keyEncipherment"],
    "ext_key_usage": ["serverAuth"],
}
GOOD_INTER = {
    "subject": "CN=Example Intermediate CA", "issuer": "CN=Example Root CA",
    "not_before": NOW - timedelta(days=100), "not_after": NOW + timedelta(days=1000),
    "signature_algorithm": "sha384WithRSAEncryption",
    "public_key": {"algorithm": "RSA", "bits": 3072}, "is_ca": True,
    "key_usage": ["keyCertSign", "cRLSign"], "path_len": 0,
}
GOOD_ROOT = {
    "subject": "CN=Example Root CA", "issuer": "CN=Example Root CA",
    "not_before": NOW - timedelta(days=1000), "not_after": NOW + timedelta(days=3650),
    "signature_algorithm": "sha384WithRSAEncryption",
    "public_key": {"algorithm": "RSA", "bits": 4096}, "is_ca": True,
    "key_usage": ["keyCertSign", "cRLSign"],
}

PEM_WEAK = """-----BEGIN CERTIFICATE-----
MIICUDCCAbmgAwIBAgIUIIU9iQmsEqLg8O5rhrMZZQqehiswDQYJKoZIhvcNAQEL
BQAwJzEWMBQGA1UEAwwNKi5leGFtcGxlLmNvbTENMAsGA1UECgwEVGVzdDAeFw0y
NjEyMjkyMjAzMjZaFw0zNjEyMjYyMjAzMjZaMCcxFjAUBgNVBAMMDSouZXhhbXBs
ZS5jb20xDTALBgNVBAoMBFRlc3QwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGB
AKVpIbCTTzI7s3GXnKFz8dsiBQ0AUZwnbNH8VAsl8DUITUI/dNsJEDqvXt83+z/V
aZhb3BqCXksNL4YIcYyD2a9v7Xx5gIMN6beD1Hpcl5+AReNK5NErna4rbNkldMNf
QLWuBOeZ+ZyNnG3X1NgOukzdiVRT1/uZ7A5mX+BByDA9AgMBAAGjeTB3MB0GA1Ud
DgQWBBS6quNnNlHly/9owjkf7LVV7eO4bjAfBgNVHSMEGDAWgBS6quNnNlHly/9o
wjkf7LVV7eO4bjAkBgNVHREEHTAbgg0qLmV4YW1wbGUuY29tggpvdGhlci50ZXN0
MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADgYEAB/mhgllieaLNcXKP
m0owTojEFf+2yz6zc0fVuxgx35vP6qZjJRL9QnoByaag69q8KC/+q2vZ2+Vs1V1g
MBxl2WZTpyP18ACVtUe8cytn+qw5zztJsa5TlCYshJAgYvcpVb9n6KRiNmylvvQq
Qvf3IQCxU5F+iRjk82LwkavYSYE=
-----END CERTIFICATE-----
"""


def kinds(findings):
    return {f.metadata.get("crypto_kind") for f in findings}


def cert(**over):
    base = dict(GOOD_LEAF)
    base.update(over)
    return base


# --- certificate analysis -------------------------------------------------

def test_good_chain_has_no_findings():
    assert analyze_certificate_chain([GOOD_LEAF, GOOD_INTER, GOOD_ROOT],
                                     hostname="app.example.com", now=NOW) == []


@pytest.mark.parametrize("over,kind", [
    ({"not_after": NOW - timedelta(days=1)}, "cert-expired"),
    ({"not_before": NOW + timedelta(days=1)}, "cert-not-yet-valid"),
    ({"not_after": NOW + timedelta(days=10)}, "cert-expiring-soon"),
    ({"issuer": "CN=app.example.com"}, "cert-self-signed"),
    ({"signature_algorithm": "md5WithRSAEncryption"}, "cert-weak-signature"),
    ({"signature_algorithm": "sha1WithRSAEncryption"}, "cert-weak-signature"),
    ({"public_key": {"algorithm": "RSA", "bits": 1024}}, "cert-weak-key"),
    ({"public_key": {"algorithm": "EC", "curve": "secp192r1"}}, "cert-weak-key"),
    ({"public_key": {"algorithm": "DSA", "bits": 1024}}, "cert-weak-key"),
    ({"san_dns": ["other.example.com"]}, "cert-san-mismatch"),
    ({"san_dns": []}, "cert-san-missing"),
    ({"san_dns": ["*.com"]}, "cert-wildcard-too-broad"),
    ({"san_dns": ["foo*.example.com"]}, "cert-wildcard-partial"),
    ({"is_ca": True}, "cert-leaf-ca-true"),
    ({"key_usage": ["digitalSignature", "keyCertSign"]}, "cert-leaf-key-cert-sign"),
    ({"ext_key_usage": ["clientAuth"]}, "cert-eku-no-server-auth"),
    ({"ext_key_usage": ["anyExtendedKeyUsage"]}, "cert-eku-any"),
    ({"not_after": NOW + timedelta(days=900)}, "cert-validity-too-long"),
])
def test_certificate_issues(over, kind):
    found = analyze_certificate(cert(**over), hostname="app.example.com", now=NOW)
    assert kind in kinds(found)
    assert all(f.confidence != "VERIFIED" for f in found)
    assert all(f.tier == "observed" for f in found)


def test_wildcard_matches_one_label_only():
    assert hostname_matches_san("app.example.com", "*.example.com")
    assert not hostname_matches_san("a.b.example.com", "*.example.com")
    assert not hostname_matches_san("example.com", "*.example.com")
    assert hostname_matches_san("10.0.0.1", "10.0.0.1")


def test_chain_order_incompleteness_and_ca_rules():
    out_of_order = analyze_certificate_chain([GOOD_LEAF, GOOD_ROOT, GOOD_INTER], now=NOW)
    assert "chain-order" in kinds(out_of_order)
    leaf_only = analyze_certificate_chain([GOOD_LEAF], now=NOW)
    assert "chain-incomplete" in kinds(leaf_only)
    bad_ca = dict(GOOD_INTER, key_usage=["digitalSignature"])
    assert "cert-ca-no-key-cert-sign" in kinds(
        analyze_certificate_chain([GOOD_LEAF, bad_ca, GOOD_ROOT], now=NOW))
    non_ca_issuer = dict(GOOD_INTER, is_ca=False)
    assert "chain-issuer-not-ca" in kinds(
        analyze_certificate_chain([GOOD_LEAF, non_ca_issuer, GOOD_ROOT], now=NOW))
    expired_inter = dict(GOOD_INTER, not_after=NOW - timedelta(days=2))
    assert "cert-expired" in kinds(
        analyze_certificate_chain([GOOD_LEAF, expired_inter, GOOD_ROOT], now=NOW))


def test_pem_and_der_parsing_without_cryptography_dep():
    parsed = parse_pem_certificates(PEM_WEAK)
    assert len(parsed) == 1
    c = parsed[0]
    assert "*.example.com" in c["san_dns"] and "other.test" in c["san_dns"]
    assert c["public_key"] == {"algorithm": "RSA", "bits": 1024}
    assert c["is_ca"] is True
    assert c["subject"] == c["issuer"]
    assert "sha256" in c["signature_algorithm"].lower()
    import base64
    der = base64.b64decode("".join(PEM_WEAK.splitlines()[1:-1]))
    assert parse_der_certificate(der)["san_dns"] == c["san_dns"]
    found = analyze_certificate_chain(parsed, hostname="app.example.com", now=NOW)
    assert {"cert-self-signed", "cert-weak-key", "cert-leaf-ca-true",
            "cert-validity-too-long"} <= kinds(found)
    assert parse_pem_certificates("not a pem") == []
    with pytest.raises(ValueError):
        parse_der_certificate(b"\x30\x03\x02\x01\x05")


def test_stdlib_peer_cert_dict_shape():
    peer = {"subject": ((("commonName", "app.example.com"),),),
            "issuer": ((("commonName", "Example CA"),),),
            "notBefore": "Dec 22 00:00:00 2025 GMT",
            "notAfter": "Dec 20 00:00:00 2026 GMT",
            "subjectAltName": (("DNS", "app.example.com"),)}
    assert analyze_certificate(peer, hostname="app.example.com", now=NOW) == []


# --- TLS posture ------------------------------------------------------------

def test_tls_posture_weak_protocols_and_flags():
    found = analyze_tls_posture({
        "protocols": ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2"],
        "ciphers": ["ECDHE-RSA-AES256-GCM-SHA384"],
        "compression": True, "secure_renegotiation": False,
        "downgrade_protection": False,
        "headers": {"Strict-Transport-Security": "max-age=300"},
    })
    assert {"tls-weak-protocol", "tls-compression", "tls-insecure-renegotiation",
            "tls-no-downgrade-protection", "hsts-weak"} <= kinds(found)
    weak = [f for f in found if f.metadata["crypto_kind"] == "tls-weak-protocol"]
    assert len(weak) == 3  # SSLv3, 1.0, 1.1 separately evidenced


def test_tls_posture_modern_is_clean_and_hsts_missing_only_when_headers_given():
    modern = {"protocols": ["TLSv1.2", "TLSv1.3"],
              "ciphers": ["TLS_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES128-GCM-SHA256"],
              "compression": False, "secure_renegotiation": True,
              "headers": {"Strict-Transport-Security":
                          "max-age=63072000; includeSubDomains; preload"}}
    assert analyze_tls_posture(modern) == []
    assert "hsts-missing" in kinds(analyze_tls_posture({"headers": {}}))
    assert analyze_tls_posture({"protocols": ["TLSv1.3"]}) == []


@pytest.mark.parametrize("cipher,kind", [
    ("RC4-SHA", "cipher-rc4"), ("DES-CBC-SHA", "cipher-des"),
    ("DES-CBC3-SHA", "cipher-3des"), ("NULL-SHA", "cipher-null"),
    ("EXP-RC4-MD5", "cipher-export"), ("ADH-AES128-SHA", "cipher-anon"),
    ("AES128-SHA", "cipher-no-forward-secrecy"),
    ("ECDHE-RSA-AES128-SHA", "cipher-cbc"),
    ("ECDHE-RSA-DES-CBC3-SHA", "cipher-3des"),
])
def test_cipher_classification(cipher, kind):
    assert kind in {i["kind"] for i in analyze_cipher_suite(cipher)}


def test_strong_ciphers_clean():
    for c in ("ECDHE-RSA-AES128-GCM-SHA256", "TLS_CHACHA20_POLY1305_SHA256",
              "DHE-RSA-AES256-GCM-SHA384"):
        assert analyze_cipher_suite(c) == [], c


def test_tls_config_text_negations_not_flagged():
    good = ("ssl_protocols TLSv1.2 TLSv1.3;\n"
            "ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!DES;\n"
            "SSLProtocol -all +TLSv1.2 +TLSv1.3\n")
    assert analyze_tls_posture({"config": good}) == []
    bad = "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\nssl_ciphers RC4-SHA:DES-CBC3-SHA;\n"
    found = analyze_tls_posture({"config": bad})
    assert "tls-weak-protocol" in kinds(found)
    assert "cipher-rc4" in kinds(found)


# --- weak crypto in code/config --------------------------------------------

@pytest.mark.parametrize("src,kind", [
    ("digest = hashlib.md5(password.encode()).hexdigest()", "weak-hash-security"),
    ("sig = hashlib.sha1(token.encode()).hexdigest()", "weak-hash-security"),
    ("cipher = AES.new(key, AES.MODE_ECB)", "ecb-mode"),
    ("c = DES.new(key, DES.MODE_CBC, iv)", "weak-cipher-code"),
    ("c = ARC4.new(key)", "weak-cipher-code"),
    ('API_KEY = "sk-live-1234567890abcdef"', "hardcoded-key"),
    ("iv = b'0123456789abcdef'", "static-iv"),
    ("iv = b'\\x00' * 16", "static-iv"),
    ("salt = b'fixed-salt-value'", "static-salt"),
    ("token = ''.join(random.choice(chars) for _ in range(32))", "insecure-rng"),
    ("const otp = Math.floor(Math.random() * 1000000)", "insecure-rng"),
    ("jwt.decode(t, key, algorithms=['none'])", "jwt-alg-none"),
    ("jwt.decode(t, options={'verify_signature': False})", "jwt-no-verify"),
    ("h = hashlib.sha256(password.encode()).hexdigest()", "fast-password-hash"),
    ("bcrypt.hashpw(pw, bcrypt.gensalt(rounds=4))", "weak-password-hash-params"),
    ("hashlib.pbkdf2_hmac('sha256', pw, salt, 1000)", "weak-password-hash-params"),
    ("requests.get(url, verify=False)", "tls-verify-disabled"),
    ("cfg := &tls.Config{InsecureSkipVerify: true}", "tls-verify-disabled"),
    ("const agent = new https.Agent({rejectUnauthorized: false})", "tls-verify-disabled"),
    ("ctx = ssl._create_unverified_context()", "tls-verify-disabled"),
    ("key = RSA.generate(1024)", "weak-key-generation"),
])
def test_code_crypto_issues(src, kind):
    found = analyze_source_crypto(src, filename="app.py")
    assert kind in kinds(found), src
    assert all(f.confidence == "POSSIBLE" for f in found)


@pytest.mark.parametrize("src", [
    "etag = hashlib.md5(data, usedforsecurity=False).hexdigest()",
    "checksum = hashlib.md5(file_bytes).hexdigest()  # cache key",
    "digest = hashlib.sha256(data).hexdigest()",
    "token = secrets.token_urlsafe(32)",
    "const id = crypto.randomUUID()",
    "shuffle = random.shuffle(cards)  # game",
    "key = os.environ['API_KEY']",
    "iv = os.urandom(16)",
    "salt = os.urandom(16)",
    "h = bcrypt.hashpw(pw, bcrypt.gensalt(rounds=12))",
    "jwt.decode(t, key, algorithms=['RS256'])",
    "requests.get(url, verify=True)",
    "cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)",
    "key = RSA.generate(3072)",
])
def test_code_crypto_negative_fixtures(src):
    assert analyze_source_crypto(src, filename="app.py") == [], src


def test_hardcoded_secret_evidence_is_redacted():
    found = analyze_source_crypto('ENCRYPTION_KEY = "super-secret-value-123"',
                                  filename="settings.py")
    assert found and "super-secret-value-123" not in found[0].evidence
    assert "[redacted]" in found[0].evidence


def test_trust_all_and_jwt_confusion():
    java = ("class T implements X509TrustManager { public void checkServerTrusted"
            "(X509Certificate[] c, String a) {} }")
    assert "tls-trust-all" in kinds(analyze_source_crypto(java, filename="T.java"))
    confusion = "jwt.decode(t, public_key, algorithms=['HS256', 'RS256'])"
    assert "jwt-alg-confusion" in kinds(analyze_source_crypto(confusion, filename="a.py"))


def test_aggregate_dedupes_and_never_verifies():
    found = analyze_crypto_tls(
        certificates=[GOOD_LEAF], hostname="app.example.com", now=NOW,
        tls={"protocols": ["TLSv1.0", "TLSv1.0"]},
        sources={"a.py": "requests.get(u, verify=False)\nrequests.get(u, verify=False)"})
    assert all(f.confidence in ("POSSIBLE", "LIKELY") for f in found)
    titles = [(f.title, f.file_path, f.line_number) for f in found]
    assert len(titles) == len(set(titles))


def test_whitebox_surfaces_crypto_candidates(tmp_path):
    from app.whitebox import analyse_source_tree
    (tmp_path / "app.py").write_text(
        "import requests\n"
        "def fetch(u):\n    return requests.get(u, verify=False)\n"
        "etag = __import__('hashlib').md5(b'x', usedforsecurity=False)\n")
    result = analyse_source_tree(str(tmp_path))
    crypto = [c for c in result.candidates if c.check_family == "crypto-tls"]
    assert [c.kind for c in crypto] == ["crypto-tls-verify-disabled"]
    assert all(c.confidence == "POSSIBLE" for c in crypto)
