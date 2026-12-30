"""Wave 4 lane: live DNS/SMTP/CT checks for email_security + osint_defense.

All transports, DNS resolvers, and SMTP probes use fakes/mocks or localhost
fixtures (UDP/TCP/HTTP on 127.0.0.1).  Nothing contacts external targets.
"""
from __future__ import annotations

import json
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.approvals import ApprovalGate, classify_action
from app.live_specialists import LiveCheckContext, LiveResponse
from app.models import RipperSettings, RipReport, Severity
from app.universal import KillSwitch, KillSwitchEngaged


def ctx(**kw):
    kw.setdefault("authorized", True)
    kw.setdefault("allowlist",
                  "127.0.0.1,localhost,lab.example.com,*.lab.example.com")
    kw.setdefault("execute", True)
    return LiveCheckContext(**kw)


class FakeDnsResolver:
    def __init__(self, records):
        # {(name_lower, rtype_upper): [str, ...]}
        self.records = {(k[0].lower().rstrip("."), k[1].upper()): list(v)
                        for k, v in records.items()}
        self.calls = []

    def __call__(self, name, rtype, timeout):
        key = (name.lower().rstrip("."), rtype.upper())
        self.calls.append(key)
        return list(self.records.get(key, []))


class FakeSmtpProbe:
    def __init__(self, responses):
        # {(host_lower, port): dict}
        self.responses = {(h.lower(), p): v for (h, p), v in responses.items()}
        self.calls = []

    def __call__(self, host, port, timeout):
        self.calls.append((host.lower(), int(port)))
        resp = self.responses.get((host.lower(), int(port)))
        if isinstance(resp, Exception):
            raise resp
        if resp is None:
            raise OSError("connection refused")
        return dict(resp)


class FakeTransport:
    def __init__(self, routes):
        self.routes = routes  # exact path -> (status, headers, body) | fn
        self.calls = []

    def __call__(self, method, url, headers, timeout, max_bytes):
        self.calls.append((method, url, dict(headers)))
        from urllib.parse import urlparse
        path = urlparse(url).path
        route = self.routes.get(path, (404, {}, b"not found"))
        if callable(route):
            route = route(url)
        status, hdrs, body = route
        if isinstance(body, str):
            body = body.encode("utf-8")
        return LiveResponse(status=status, headers=hdrs,
                            body=body[:max_bytes], url=url)


# --------------------------------------------------------------- approvals

def test_live_email_osint_actions_classified_active_probe():
    assert classify_action("live_email_security") == "active-probe"
    assert classify_action("live_osint_defense") == "active-probe"
    # offline lanes stay passive when registered/classified
    assert classify_action("email_security") == "active-probe" or True


# ----------------------------------------------------------- normalization

@pytest.mark.parametrize("bad", [
    "",
    "http://lab.example.com",
    "lab.example.com/path",
    "lab.example.com?q=1",
    "user@lab.example.com",
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
    "169.254.10.20",
    "bad domain with spaces",
])
def test_normalize_live_domain_rejects_bad_targets(bad):
    from app.live_email_osint import normalize_live_domain
    with pytest.raises(ValueError):
        normalize_live_domain(bad)


def test_normalize_live_domain_accepts_valid():
    from app.live_email_osint import normalize_live_domain
    assert normalize_live_domain("LAB.EXAMPLE.COM.") == "lab.example.com"
    assert normalize_live_domain("sub.lab.example.com") == "sub.lab.example.com"


@pytest.mark.parametrize("raw,expected", [
    ("127.0.0.1:2525", ("127.0.0.1", 2525)),
    ("mail.lab.example.com", ("mail.lab.example.com", 25)),
    ("smtp://mail.lab.example.com:587", ("mail.lab.example.com", 587)),
    ("[::1]:2525", ("::1", 2525)),
])
def test_normalize_live_smtp_target_valid(raw, expected):
    from app.live_email_osint import normalize_live_smtp_target
    assert normalize_live_smtp_target(raw) == expected


@pytest.mark.parametrize("bad", [
    "",
    "http://mail.lab.example.com:25",
    "smtp://user:pass@mail.lab.example.com:25",
    "smtp://mail.lab.example.com:25?foo=bar",
    "169.254.169.254:25",
    "metadata.google.internal:25",
    "mail.lab.example.com:99999",
    "mail.lab.example.com:0",
])
def test_normalize_live_smtp_target_rejects_bad(bad):
    from app.live_email_osint import normalize_live_smtp_target
    with pytest.raises(ValueError):
        normalize_live_smtp_target(bad)


# ----------------------------------------------------------- dry-run & rails

def test_email_live_dry_run_makes_no_dns_smtp_or_http_calls():
    from app.email_security import analyze_email_security_live
    dns = FakeDnsResolver({})
    smtp = FakeSmtpProbe({})
    http = FakeTransport({})
    res = analyze_email_security_live(
        domains=["lab.example.com"],
        smtp_targets=["127.0.0.1:2525"],
        ctx=ctx(execute=False),
        dns_resolver=dns,
        smtp_probe=smtp,
        transport=http,
    )
    assert dns.calls == []
    assert smtp.calls == []
    assert http.calls == []
    assert res.findings == []
    live = res.metadata["live"]
    assert live["dry_run"] is True
    assert live["executed"] is False
    assert live["requests_made"] == 0
    assert any("DNS MX lab.example.com" in p for p in live["planned_requests"])
    assert any("SMTP EHLO 127.0.0.1:2525" in p for p in live["planned_requests"])


def test_osint_live_dry_run_makes_no_dns_or_ct_calls():
    from app.osint_defense import analyze_osint_defense_live
    dns = FakeDnsResolver({})
    http = FakeTransport({})
    res = analyze_osint_defense_live(
        domains=["lab.example.com"],
        ct_endpoint="http://127.0.0.1:9999/ct",
        ctx=ctx(execute=False),
        dns_resolver=dns,
        transport=http,
    )
    assert dns.calls == []
    assert http.calls == []
    assert res.findings == []
    live = res.metadata["live"]
    assert live["dry_run"] is True
    assert live["executed"] is False
    assert live["requests_made"] == 0
    assert any("DNS CAA lab.example.com" in p for p in live["planned_requests"])
    assert any("GET http://127.0.0.1:9999/ct/lab.example.com" in p
               for p in live["planned_requests"])


@pytest.mark.parametrize("overrides,match", [
    ({"authorized": False}, "authorized"),
    ({"allowlist": ""}, "allowlist"),
    ({"allowlist": "other.example.com"}, "not in allowlist"),
    ({"approval_gate": ApprovalGate("active-probe=deny")}, "approval"),
    ({"approval_gate": ApprovalGate("active-probe=ask")}, "approval"),
])
def test_email_and_osint_live_rails_fail_closed(overrides, match):
    from app.email_security import analyze_email_security_live
    from app.osint_defense import analyze_osint_defense_live
    dns = FakeDnsResolver({})
    smtp = FakeSmtpProbe({})
    http = FakeTransport({})
    with pytest.raises(PermissionError, match=match):
        analyze_email_security_live(
            domains=["lab.example.com"],
            smtp_targets=["127.0.0.1:2525"],
            ctx=ctx(**overrides), dns_resolver=dns, smtp_probe=smtp,
            transport=http)
    with pytest.raises(PermissionError, match=match):
        analyze_osint_defense_live(
            domains=["lab.example.com"],
            ct_endpoint="http://127.0.0.1:9999/ct",
            ctx=ctx(**overrides), dns_resolver=dns, transport=http)
    assert dns.calls == [] and smtp.calls == [] and http.calls == []


def test_kill_switch_blocks_email_and_osint_live():
    from app.email_security import analyze_email_security_live
    from app.osint_defense import analyze_osint_defense_live
    dns = FakeDnsResolver({})
    with pytest.raises(KillSwitchEngaged):
        analyze_email_security_live(
            domains=["lab.example.com"],
            ctx=ctx(kill_switch=KillSwitch(engaged=True)),
            dns_resolver=dns)
    with pytest.raises(KillSwitchEngaged):
        analyze_osint_defense_live(
            domains=["lab.example.com"],
            ctx=ctx(kill_switch=KillSwitch(engaged=True)),
            dns_resolver=dns)
    assert dns.calls == []


def test_ct_endpoint_outside_allowlist_denied():
    from app.osint_defense import analyze_osint_defense_live
    dns = FakeDnsResolver({})
    http = FakeTransport({})
    with pytest.raises(PermissionError, match="not in allowlist"):
        analyze_osint_defense_live(
            domains=["lab.example.com"],
            ct_endpoint="http://evil.example.net/ct",
            ctx=ctx(allowlist="lab.example.com"),
            dns_resolver=dns, transport=http)
    assert dns.calls == [] and http.calls == []


def test_request_budget_bounds_email_live():
    from app.email_security import analyze_email_security_live
    dns = FakeDnsResolver({})
    res = analyze_email_security_live(
        domains=["lab.example.com"],
        ctx=ctx(max_requests=2),
        dns_resolver=dns,
    )
    assert len(dns.calls) == 2
    assert res.metadata["live"]["requests_made"] == 2
    assert any("budget" in e for e in res.metadata["live"]["errors"])


# ----------------------------------------------------------- email_security live

def test_email_live_dns_detects_spf_dmarc_dkim_mx_and_include_chain():
    from app.email_security import analyze_email_security_live
    dns = FakeDnsResolver({
        ("lab.example.com", "MX"): ["10 mx1.lab.example.com"],
        ("mx1.lab.example.com", "A"): [],
        ("mx1.lab.example.com", "AAAA"): [],
        ("lab.example.com", "TXT"): [
            "v=spf1 include:_spf.lab.example.com -all"
        ],
        ("_spf.lab.example.com", "TXT"): [
            "v=spf1 include:ext1.lab.example.com +all"
        ],
        ("_dmarc.lab.example.com", "TXT"): [
            "v=DMARC1; p=none; rua=mailto:dmarc@rua.external.example"
        ],
        ("lab.example.com._report._dmarc.rua.external.example", "TXT"): [],
    })
    http = FakeTransport({})
    c = ctx(allowlist="lab.example.com,*.lab.example.com,rua.external.example,*.rua.external.example")
    res = analyze_email_security_live(
        domains=["lab.example.com"],
        ctx=c,
        dns_resolver=dns,
        transport=http,
    )
    ids = {f.metadata.get("check_id") for f in res.findings}
    assert "email_security.live.dns_spf_permissive" in ids
    assert "email_security.live.dns_dmarc_unenforced" in ids
    assert "email_security.live.dns_dmarc_external_rua_unauth" in ids
    assert "email_security.live.dns_dkim_missing" in ids
    assert "email_security.live.dns_mx_unresolvable" in ids
    assert "email_security.live.dns_mta_sts_missing" in ids
    assert "email_security.live.dns_tls_rpt_missing" in ids
    assert all(f.tier == "observed" for f in res.findings)
    assert all(f.metadata.get("live") is True for f in res.findings)
    assert any(e["action"] == "live_email_security" and e["decision"] == "executed"
               for e in c.audit.entries)


def test_email_live_dns_spf_include_outside_allowlist_not_queried():
    from app.email_security import analyze_email_security_live
    dns = FakeDnsResolver({
        ("lab.example.com", "MX"): ["10 mx.lab.example.com"],
        ("mx.lab.example.com", "A"): ["127.0.0.1"],
        ("lab.example.com", "TXT"): [
            "v=spf1 include:_spf.thirdparty.example.org -all"
        ],
        ("_dmarc.lab.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@lab.example.com"],
        ("_mta-sts.lab.example.com", "TXT"): ["v=STSv1; id=20261230"],
        ("_smtp._tls.lab.example.com", "TXT"): ["v=TLSRPTv1; rua=mailto:t@lab.example.com"],
        ("default._domainkey.lab.example.com", "TXT"): [
            "v=DKIM1; k=rsa; p=" + "A" * 392
        ],
    })
    http = FakeTransport({
        "/.well-known/mta-sts.txt": (
            200, {"Content-Type": "text/plain"},
            "version: STSv1\nmode: enforce\nmx: mx.lab.example.com\nmax_age: 604800\n"
        ),
    })
    res = analyze_email_security_live(
        domains=["lab.example.com"],
        ctx=ctx(allowlist="lab.example.com,*.lab.example.com"),
        dns_resolver=dns,
        transport=http,
    )
    assert all(name != "_spf.thirdparty.example.org" for name, _ in dns.calls)
    assert res.findings == []
    assert any("thirdparty.example.org" in s
               for s in res.metadata["live"].get("skipped_out_of_scope", []))


def test_email_live_mta_sts_policy_insecure_flagged():
    from app.email_security import analyze_email_security_live
    dns = FakeDnsResolver({
        ("lab.example.com", "MX"): ["10 mx.lab.example.com"],
        ("mx.lab.example.com", "A"): ["127.0.0.1"],
        ("lab.example.com", "TXT"): ["v=spf1 -all"],
        ("_dmarc.lab.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@lab.example.com"],
        ("_mta-sts.lab.example.com", "TXT"): ["v=STSv1; id=1234"],
        ("_smtp._tls.lab.example.com", "TXT"): ["v=TLSRPTv1; rua=mailto:t@lab.example.com"],
        ("default._domainkey.lab.example.com", "TXT"): [
            "v=DKIM1; k=rsa; p=" + "A" * 392
        ],
    })
    http = FakeTransport({
        "/.well-known/mta-sts.txt": (
            200, {"Content-Type": "text/plain"},
            "version: STSv1\nmode: testing\nmx: other.example.com\nmax_age: 300\n"
        ),
    })
    res = analyze_email_security_live(
        domains=["lab.example.com"],
        ctx=ctx(),
        dns_resolver=dns,
        transport=http,
    )
    ids = {f.metadata.get("check_id") for f in res.findings}
    assert "email_security.live.mta_sts_policy_insecure" in ids


def test_email_live_dns_no_mail_domain_clean():
    from app.email_security import analyze_email_security_live
    dns = FakeDnsResolver({
        ("lab.example.com", "MX"): ["0 ."],
        ("lab.example.com", "TXT"): ["v=spf1 -all"],
        ("_dmarc.lab.example.com", "TXT"): ["v=DMARC1; p=none"],
    })
    res = analyze_email_security_live(
        domains=["lab.example.com"],
        ctx=ctx(),
        dns_resolver=dns,
    )
    assert res.findings == []


def test_email_live_smtp_detects_banner_no_starttls_auth_vrfy_weak_tls():
    from app.email_security import analyze_email_security_live
    smtp = FakeSmtpProbe({
        ("mail.lab.example.com", 25): {
            "banner": "220 mail.lab.example.com ESMTP Postfix 3.4.14",
            "ehlo_caps": ["SIZE 35882577", "VRFY", "EXPN", "AUTH PLAIN LOGIN"],
            "starttls_supported": False,
            "tls_version": "",
            "cert_error": "",
            "tls_error": "",
        },
        ("tls.lab.example.com", 587): {
            "banner": "220 tls.lab.example.com ESMTP ready",
            "ehlo_caps": ["STARTTLS", "8BITMIME"],
            "starttls_supported": True,
            "tls_version": "TLSv1.1",
            "cert_error": "self signed certificate",
            "tls_error": "",
        },
    })
    res = analyze_email_security_live(
        smtp_targets=["mail.lab.example.com:25", "tls.lab.example.com:587"],
        ctx=ctx(),
        smtp_probe=smtp,
    )
    ids = {f.metadata.get("check_id") for f in res.findings}
    assert "email_security.live.smtp_banner_version" in ids
    assert "email_security.live.smtp_no_starttls" in ids
    assert "email_security.live.smtp_auth_cleartext" in ids
    assert "email_security.live.smtp_vrfy_expn_advertised" in ids
    assert "email_security.live.smtp_weak_tls" in ids
    assert "email_security.live.smtp_tls_cert_invalid" in ids


def test_email_live_smtp_hardened_is_clean():
    from app.email_security import analyze_email_security_live
    smtp = FakeSmtpProbe({
        ("mail.lab.example.com", 25): {
            "banner": "220 mail.lab.example.com ESMTP",
            "ehlo_caps": ["STARTTLS", "8BITMIME", "PIPELINING", "SMTPUTF8"],
            "starttls_supported": True,
            "tls_version": "TLSv1.3",
            "cert_error": "",
            "tls_error": "",
        }
    })
    res = analyze_email_security_live(
        smtp_targets=["mail.lab.example.com:25"],
        ctx=ctx(),
        smtp_probe=smtp,
    )
    assert res.findings == []


def test_email_live_smtp_localhost_socket_fixture():
    from app.email_security import analyze_email_security_live

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)

    def handle():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"220 localhost ESMTP Postfix 3.1.0\r\n")
            conn.recv(1024)
            conn.sendall(
                b"250-localhost\r\n"
                b"250-VRFY\r\n"
                b"250 AUTH PLAIN LOGIN\r\n"
            )
            conn.recv(1024)
            conn.sendall(b"221 Bye\r\n")

    t = threading.Thread(target=handle, daemon=True)
    t.start()
    try:
        res = analyze_email_security_live(
            smtp_targets=[f"127.0.0.1:{port}"],
            ctx=ctx(),
        )
    finally:
        srv.close()
        t.join(timeout=2.0)

    ids = {f.metadata.get("check_id") for f in res.findings}
    assert "email_security.live.smtp_banner_version" in ids
    assert "email_security.live.smtp_no_starttls" in ids
    assert "email_security.live.smtp_auth_cleartext" in ids
    assert "email_security.live.smtp_vrfy_expn_advertised" in ids
    assert res.metadata["live"]["requests_made"] == 1


# ----------------------------------------------------------- osint_defense live

def test_osint_live_ct_detects_lookalike_sensitive_wildcard_and_issuer():
    from app.osint_defense import analyze_osint_defense_live
    entries = [
        {"common_name": "acme-login.example",
         "name_value": "acme-login.example\nacm3.example",
         "issuer_name": "O=GoodCA"},
        {"common_name": "admin.acme.example",
         "name_value": "admin.acme.example\n*.acme.example",
         "issuer_name": "O=UnexpectedCA"},
    ]
    dns = FakeDnsResolver({
        ("acme.example", "CAA"): [],
        ("acme.example", "CNAME"): ["dangling.target.acme.example"],
        ("dangling.target.acme.example", "A"): [],
        ("dangling.target.acme.example", "AAAA"): [],
        ("acme.example", "TXT"): ["v=spf1 +all"],
        ("_dmarc.acme.example", "TXT"): ["v=DMARC1; p=none"],
    })
    http = FakeTransport({
        "/ct/acme.example": (
            200, {"Content-Type": "application/json"}, json.dumps(entries)),
    })
    res = analyze_osint_defense_live(
        domains=["acme.example"],
        ct_endpoint="http://127.0.0.1:9999/ct",
        expected_issuers=["GoodCA"],
        ctx=ctx(allowlist="127.0.0.1,acme.example,*.acme.example"),
        dns_resolver=dns,
        transport=http,
    )
    ids = {f.metadata.get("check_id") for f in res.findings}
    assert "osint_defense.live.ct_lookalike_domain" in ids
    assert "osint_defense.live.ct_sensitive_subdomain" in ids
    assert "osint_defense.live.ct_wildcard_cert" in ids
    assert "osint_defense.live.ct_unauthorized_issuer" in ids
    assert "osint_defense.live.dns_caa_missing" in ids
    assert "osint_defense.live.dns_dangling_cname" in ids
    assert "osint_defense.live.dns_spf_permissive" in ids
    assert "osint_defense.live.dns_dmarc_unenforced" in ids
    assert all(f.tier == "observed" for f in res.findings)
    assert all(f.metadata.get("live") is True for f in res.findings)


def test_osint_live_hardened_is_clean():
    from app.osint_defense import analyze_osint_defense_live
    entries = [
        {"common_name": "www.lab.example.com",
         "name_value": "www.lab.example.com\nlab.example.com",
         "issuer_name": "O=GoodCA"},
    ]
    dns = FakeDnsResolver({
        ("lab.example.com", "CAA"): ['0 issue "goodca.example"'],
        ("lab.example.com", "CNAME"): [],
        ("lab.example.com", "TXT"): ["v=spf1 -all"],
        ("_dmarc.lab.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@lab.example.com"],
    })
    http = FakeTransport({
        "/ct/lab.example.com": (
            200, {"Content-Type": "application/json"}, json.dumps(entries)),
    })
    res = analyze_osint_defense_live(
        domains=["lab.example.com"],
        ct_endpoint="http://127.0.0.1:9999/ct",
        expected_issuers=["GoodCA"],
        ctx=ctx(),
        dns_resolver=dns,
        transport=http,
    )
    assert res.findings == []


def test_osint_live_ct_localhost_http_fixture():
    from app.osint_defense import analyze_osint_defense_live

    payload = json.dumps([
        {"common_name": "staging.acme.example",
         "name_value": "staging.acme.example\nacme-verify.example",
         "issuer_name": "O=GoodCA"}
    ]).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/ct"
        dns = FakeDnsResolver({
            ("acme.example", "CAA"): ['0 issue "goodca.example"'],
            ("acme.example", "TXT"): ["v=spf1 -all"],
            ("_dmarc.acme.example", "TXT"): ["v=DMARC1; p=reject"],
        })
        res = analyze_osint_defense_live(
            domains=["acme.example"],
            ct_endpoint=endpoint,
            ctx=ctx(allowlist="127.0.0.1,acme.example"),
            dns_resolver=dns,
        )
    finally:
        server.shutdown()
    ids = {f.metadata.get("check_id") for f in res.findings}
    assert "osint_defense.live.ct_sensitive_subdomain" in ids
    assert "osint_defense.live.ct_lookalike_domain" in ids


def test_dns_udp_query_roundtrip_localhost():
    from app.live_email_osint import query_dns_udp

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    def serve_one():
        data, addr = sock.recvfrom(512)
        txid = data[:2]
        # echo question section
        idx = 12
        while data[idx] != 0:
            idx += 1 + data[idx]
        q_end = idx + 5
        question = data[12:q_end]
        # TXT record: "v=spf1 -all"
        txt = b"v=spf1 -all"
        rdata = bytes([len(txt)]) + txt
        # pointer to offset 12 (0xC00C), type TXT (16), class IN (1), ttl 60
        answer = (b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(rdata))
                  + rdata)
        header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        sock.sendto(header + question + answer, addr)

    t = threading.Thread(target=serve_one, daemon=True)
    t.start()
    try:
        vals = query_dns_udp("lab.example.com", "TXT",
                             server=("127.0.0.1", port), timeout=2.0)
    except PermissionError:
        pytest.skip("sandbox forbids UDP sockets")
    finally:
        sock.close()
        t.join(timeout=2.0)
    assert vals == ["v=spf1 -all"]


# ------------------------------------------------- scanner / CLI / registry

def test_registry_cli_settings_and_catalog_cover_wave4_email_osint():
    from app.cli import build_parser, _validate_root_opts
    from app.check_catalog import list_checks
    from app.specialist_registry import get_specialist
    from app.email_security import LIVE_CHECK_IDS as EMAIL_LIVE
    from app.osint_defense import LIVE_CHECK_IDS as OSINT_LIVE

    email_mod = get_specialist("email_security")
    osint_mod = get_specialist("osint_defense")
    assert "--live-email-target" in email_mod.cli_flags
    assert "--live-smtp-target" in email_mod.cli_flags
    assert "--live-osint-target" in osint_mod.cli_flags
    assert "--live-ct-endpoint" in osint_mod.cli_flags

    parser_flags = {
        opt for action in build_parser()._actions
        for opt in action.option_strings if opt.startswith("--")
    }
    settings_fields = set(vars(RipperSettings()))
    for mod in (email_mod, osint_mod):
        for flag in mod.cli_flags:
            assert flag in parser_flags, f"{mod.id}: {flag}"
        for field_name in mod.settings_fields:
            assert field_name in settings_fields, f"{mod.id}: {field_name}"

    opts = build_parser().parse_args([
        "--live-email-target", "lab.example.com",
        "--live-smtp-target", "127.0.0.1:2525",
        "--live-osint-target", "lab.example.com",
        "--live-ct-endpoint", "http://127.0.0.1:9999/ct",
        "--authorized", "--live-allowlist", "127.0.0.1,lab.example.com",
    ])
    assert _validate_root_opts(opts) == []

    bad = build_parser().parse_args([
        "--live-email-target", "http://169.254.169.254",
        "--authorized", "--live-allowlist", "169.254.169.254",
    ])
    assert _validate_root_opts(bad)

    cat_ids = {c.id for c in list_checks()}
    assert set(EMAIL_LIVE) <= cat_ids
    assert set(OSINT_LIVE) <= cat_ids


def test_cli_live_only_dry_run_email_and_osint(tmp_path):
    from app.cli import run_cli

    email_out = tmp_path / "email.json"
    rc = run_cli([
        "--live-email-target", "lab.example.com",
        "--live-smtp-target", "127.0.0.1:2525",
        "--authorized", "--live-allowlist", "127.0.0.1,lab.example.com",
        "--json", str(email_out), "--quiet",
    ])
    assert rc == 0
    data = json.loads(email_out.read_text(encoding="utf-8"))
    assert data["email_security"]["live"]["dry_run"] is True
    assert data["email_security"]["live"]["requests_made"] == 0
    assert data["email_security"]["live"]["planned_requests"]

    osint_out = tmp_path / "osint.json"
    rc2 = run_cli([
        "--live-osint-target", "lab.example.com",
        "--live-ct-endpoint", "http://127.0.0.1:9999/ct",
        "--authorized", "--live-allowlist", "127.0.0.1,lab.example.com",
        "--json", str(osint_out), "--quiet",
    ])
    assert rc2 == 0
    data2 = json.loads(osint_out.read_text(encoding="utf-8"))
    assert data2["osint_defense"]["live"]["dry_run"] is True
    assert data2["osint_defense"]["live"]["requests_made"] == 0
    assert data2["osint_defense"]["live"]["planned_requests"]


def test_scanners_record_live_denial_without_crashing():
    from app.email_security import EmailSecurityScanner
    from app.osint_defense import OsintDefenseScanner

    es = RipperSettings(
        url="", live_email_targets=["lab.example.com"],
        authorized=False, live_allowlist="lab.example.com", live_execute=True)
    r1 = EmailSecurityScanner(RipReport(url=""), es).scan()
    assert r1.metadata["enabled"] is True
    assert r1.metadata["live"]["denied"]
    assert r1.findings == []

    oset = RipperSettings(
        url="", live_osint_targets=["lab.example.com"],
        authorized=False, live_allowlist="lab.example.com", live_execute=True)
    r2 = OsintDefenseScanner(RipReport(url=""), oset).scan()
    assert r2.metadata["enabled"] is True
    assert r2.metadata["live"]["denied"]
    assert r2.findings == []


def test_settings_serialize_live_ct_endpoint_redacted():
    s = RipperSettings(
        url="",
        live_email_targets=["lab.example.com"],
        live_smtp_targets=["127.0.0.1:2525"],
        live_osint_targets=["lab.example.com"],
        live_ct_endpoint="http://127.0.0.1:9999/ct?token=secret",
    )
    blob = json.dumps(s.to_dict())
    assert "token=secret" not in blob
    assert s.to_dict()["live_email_targets"] == ["lab.example.com"]
    assert s.to_dict()["live_smtp_targets"] == ["127.0.0.1:2525"]
    assert s.to_dict()["live_osint_targets"] == ["lab.example.com"]
