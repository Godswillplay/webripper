"""Round 7 email/messaging security depth lane tests.

Provided-data/offline only: mail-server config, provided DNS records,
raw headers/messages, BEC heuristics (POSSIBLE, severity-capped) and
chat-platform config.  Nothing is sent, fetched or probed; tokens and
webhook URLs must never appear unredacted.  Synthetic fixtures only.
"""
from __future__ import annotations

import json

from app.models import ReconReport, RipReport, RipperSettings, Severity


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


def blob(result):
    return json.dumps(result.to_dict(), default=str)


WEAK_MAIL_CONFIG = {
    "hostname": "mail.corp.example",
    "open_relay": True,
    "mynetworks": "0.0.0.0/0, [::]/0",
    "smtpd_recipient_restrictions": "permit_mynetworks, permit",
    "starttls": False,
    "smtpd_tls_security_level": "none",
    "smtpd_tls_protocols": "SSLv2, SSLv3, TLSv1, TLSv1.1, TLSv1.2",
    "smtpd_tls_ciphers": "EXPORT:NULL:RC4:DES:MD5:HIGH",
    "smtpd_sasl_auth_enable": True,
    "smtpd_tls_auth_only": False,
    "auth_mechanisms": "PLAIN LOGIN CRAM-MD5",
    "disable_plaintext_auth": False,
    "vrfy_enabled": True,
    "expn_enabled": True,
    "tls_certificate_expired": True,
    "mta_sts": False,
    "tls_rpt": False,
    "bimi": False,
}

STRONG_MAIL_CONFIG = {
    "hostname": "mail.corp.example",
    "open_relay": False,
    "mynetworks": "127.0.0.0/8, 10.20.0.0/16",
    "smtpd_recipient_restrictions":
        "permit_sasl_authenticated, reject_unauth_destination",
    "smtpd_relay_restrictions":
        "permit_sasl_authenticated, defer_unauth_destination",
    "starttls": True,
    "smtpd_tls_security_level": "encrypt",
    "smtpd_tls_protocols": "!SSLv2, !SSLv3, !TLSv1, !TLSv1.1",
    "smtpd_tls_ciphers": "HIGH:!aNULL:!MD5",
    "smtpd_sasl_auth_enable": True,
    "smtpd_tls_auth_only": True,
    "auth_mechanisms": "PLAIN LOGIN",
    "disable_plaintext_auth": True,
    "vrfy_enabled": False,
    "expn_enabled": False,
    "mta_sts": True,
    "tls_rpt": True,
    "bimi": True,
}

POSTFIX_TEXT = """\
myhostname = mail.corp.example
mynetworks = 0.0.0.0/0
smtpd_use_tls = no
smtpd_sasl_auth_enable = yes
smtpd_tls_auth_only = no
disable_vrfy_command = no
smtpd_tls_mandatory_protocols = !SSLv2, TLSv1
"""


# ------------------------------------------------------------ mail server
def test_mail_config_weak_posture():
    from app.email_security import analyze_mail_server_config

    findings = analyze_mail_server_config(WEAK_MAIL_CONFIG)
    ks = kinds(findings)
    assert "mail-open-relay" in ks
    assert "mail-starttls-disabled" in ks
    assert "mail-weak-tls-protocol" in ks
    assert "mail-weak-tls-cipher" in ks
    assert "mail-auth-cleartext" in ks
    assert "mail-vrfy-expn-enabled" in ks
    assert "mail-tls-cert-expired" in ks
    assert "mail-mta-sts-missing-signal" in ks
    assert "mail-tls-rpt-missing-signal" in ks
    assert "mail-bimi-missing-signal" in ks
    relay = [f for f in findings
             if f.metadata["kind"] == "mail-open-relay"][0]
    assert relay.severity in (Severity.HIGH, Severity.CRITICAL)
    assert all(f.tier == "observed" and f.confidence != "VERIFIED"
               for f in findings)
    assert all(f.category == "email_security" for f in findings)


def test_mail_config_strong_negative_control():
    from app.email_security import analyze_mail_server_config

    findings = analyze_mail_server_config(STRONG_MAIL_CONFIG)
    assert findings == [], [(f.metadata.get("kind"), f.title)
                            for f in findings]


def test_mail_config_postfix_text_and_negations():
    from app.email_security import analyze_mail_server_config

    findings = analyze_mail_server_config(POSTFIX_TEXT)
    ks = kinds(findings)
    assert "mail-open-relay" in ks          # mynetworks 0.0.0.0/0
    assert "mail-starttls-disabled" in ks   # smtpd_use_tls = no
    assert "mail-auth-cleartext" in ks      # sasl on, tls_auth_only no
    assert "mail-vrfy-expn-enabled" in ks   # disable_vrfy_command = no
    # !SSLv2 is a negation (good); bare TLSv1 in the list is weak
    weak = [f for f in findings
            if f.metadata["kind"] == "mail-weak-tls-protocol"]
    assert weak and "sslv2" not in weak[0].evidence.lower()


def test_mail_config_partial_no_absence_claims():
    from app.email_security import analyze_mail_server_config

    # A partial config that says nothing about MTA-STS/TLS-RPT/BIMI must
    # not invent missing-signal findings.
    findings = analyze_mail_server_config({"hostname": "mail.corp.example"})
    assert findings == []


# ------------------------------------------------------- DNS depth (reuse)
WEAK_DNS = {
    "domain": "corp.example",
    "inventory_complete": True,
    "records": [
        {"name": "corp.example", "type": "MX",
         "value": "10 mail.corp.example"},
        {"name": "corp.example", "type": "TXT",
         "value": "v=spf1 include:a.example include:b.example "
                  "include:c.example include:d.example include:e.example "
                  "include:f.example include:g.example include:h.example "
                  "include:i.example include:j.example include:k.example "
                  "+all"},
        {"name": "_dmarc.corp.example", "type": "TXT",
         "value": "v=DMARC1; p=none"},
        {"name": "default._domainkey.corp.example", "type": "TXT",
         "value": "v=DKIM1; k=rsa; p=QUJD", "key_bits": 512},
    ],
}


def test_dns_depth_delegated_not_duplicated():
    from app.email_security import analyze_email_security

    result = analyze_email_security(
        {"dns": WEAK_DNS, "owned_domains": ["corp.example"]})
    ks = kinds(result.findings)
    assert "spf-plus-all" in ks
    assert "spf-too-many-lookups" in ks
    assert "dmarc-p-none" in ks
    assert "dmarc-missing-rua" in ks
    assert "dkim-weak-key" in ks
    assert "mta-sts-missing" in ks
    assert "tls-rpt-missing" in ks
    # rewrapped into this lane's category, still observed / never verified
    assert all(f.category == "email_security" for f in result.findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert result.summary["areas_present"] == ["mail-auth"] or \
        "mail-auth" in result.summary["areas_present"]


# ---------------------------------------------------------------- headers
BAD_HEADERS = """\
Return-Path: <bounce@bulk-sender.invalid>
Received: from unknown ([185.220.1.2]) by mx.corp.example with SMTP; Mon, 01 Dec 2025 10:00:00 +0000
Received: from mail.evil.invalid (mail.evil.invalid [185.220.1.2]) by relay.example with ESMTP id abc; Mon, 01 Dec 2025 12:30:00 +0000
Authentication-Results: mx.corp.example; spf=fail smtp.mailfrom=bulk-sender.invalid; dkim=fail header.d=corp.example; dmarc=fail header.from=corp.example
DKIM-Signature: v=1; a=rsa-sha256; d=other.invalid; s=default; h=from:to:subject; bh=abc=; b=def=
From: "Chief Executive <ceo@corp.example>" <ceo@c0rp.example>
Reply-To: ceo.personal@freemail.example
To: finance@corp.example
Subject: Urgent wire transfer
Date: Thu, 01 Jan 2026 09:00:00 +0000
X-Priority: 1

Please process this today.
"""

GOOD_HEADERS = """\
Return-Path: <alice@corp.example>
Received: from mail.corp.example (mail.corp.example [10.0.0.5]) by mx.corp.example with ESMTPS id q1; Mon, 01 Dec 2025 10:01:00 +0000
Received: from laptop.corp.example (laptop.corp.example [10.0.0.9]) by mail.corp.example with ESMTPSA id q0; Mon, 01 Dec 2025 10:00:30 +0000
Authentication-Results: mx.corp.example; spf=pass smtp.mailfrom=corp.example; dkim=pass header.d=corp.example; dmarc=pass header.from=corp.example
DKIM-Signature: v=1; a=rsa-sha256; d=corp.example; s=s1; h=from:to:subject:date; bh=abc=; b=def=
From: Alice Example <alice@corp.example>
Reply-To: Alice Example <alice@corp.example>
To: bob@corp.example
Subject: Weekly report
Message-ID: <20251201.1@corp.example>
Date: Mon, 01 Dec 2025 10:00:00 +0000
MIME-Version: 1.0

Report attached.
"""


def test_headers_auth_failures_and_mismatches():
    from app.email_security import analyze_message

    findings = analyze_message(BAD_HEADERS,
                               owned_domains=["corp.example"])
    ks = kinds(findings)
    assert "header-auth-results-failure" in ks
    assert "header-reply-to-mismatch" in ks
    assert "header-return-path-mismatch" in ks
    assert "header-display-name-spoofing" in ks
    assert "header-lookalike-sender-domain" in ks
    assert "header-missing-message-id" in ks
    assert "header-date-anomaly" in ks
    assert "header-received-chain-gap" in ks
    assert "header-dkim-domain-mismatch" in ks
    # local parts masked in evidence
    assert "ceo.personal@" not in json.dumps(
        [f.evidence for f in findings])


def test_headers_good_negative_control():
    from app.email_security import analyze_message

    findings = analyze_message(GOOD_HEADERS,
                               owned_domains=["corp.example"])
    assert findings == [], [(f.metadata.get("kind"), f.title)
                            for f in findings]


def test_headers_duplicate_singletons_and_missing_auth():
    from app.email_security import analyze_message

    raw = ("From: a@corp.example\nFrom: b@corp.example\n"
           "To: c@corp.example\nSubject: hi\n"
           "Message-ID: not-a-valid-id\nMessage-ID: <x@corp.example>\n"
           "Date: not-a-date\n\nbody\n")
    ks = kinds(analyze_message(raw, owned_domains=["corp.example"]))
    assert "header-duplicate-singleton" in ks
    assert "header-message-id-anomaly" in ks
    assert "header-date-anomaly" in ks
    assert "header-missing-auth-results" in ks


def test_headers_dict_input():
    from app.email_security import analyze_message

    findings = analyze_message({
        "headers": {
            "From": "Boss <boss@corp.example>",
            "Reply-To": "boss@other.invalid",
            "Subject": "hello",
            "Message-ID": "<1@corp.example>",
            "Date": "Mon, 01 Dec 2025 10:00:00 +0000",
            "Authentication-Results":
                "mx; spf=pass; dkim=pass; dmarc=pass",
        },
        "body": "hello team",
    }, owned_domains=["corp.example"])
    assert "header-reply-to-mismatch" in kinds(findings)


# -------------------------------------------------------------------- BEC
def test_bec_urgency_payment_secrecy_combo_capped():
    from app.email_security import analyze_message

    msg = {
        "headers": {
            "From": "Chief Executive <ceo@freemail.example>",
            "Reply-To": "ceo@freemail.example",
            "To": "finance@corp.example",
            "Subject": "URGENT: confidential wire transfer today",
            "Message-ID": "<9@freemail.example>",
            "Date": "Mon, 01 Dec 2025 10:00:00 +0000",
            "Authentication-Results":
                "mx; spf=pass; dkim=pass; dmarc=pass",
        },
        "body": ("I need you to process an urgent wire transfer to a new "
                 "vendor bank account right away. Keep this confidential "
                 "and do not tell anyone. I am in a meeting, just email "
                 "me back when done. - CEO"),
    }
    findings = analyze_message(msg, owned_domains=["corp.example"])
    bec = [f for f in findings if f.metadata["kind"].startswith("bec-")]
    assert bec, kinds(findings)
    # heuristic: capped low severity + POSSIBLE confidence, never higher
    assert all(f.severity == Severity.LOW for f in bec)
    assert all(f.confidence == "POSSIBLE" for f in bec)
    # body text is not reproduced as evidence
    assert "new vendor bank account" not in json.dumps(
        [f.evidence + f.description for f in bec])


def test_bec_gift_card_and_payroll_variants():
    from app.email_security import analyze_bec

    gift = analyze_bec({
        "subject": "Are you available?",
        "from": "Manager <mgr@freemail.example>",
        "body": "Please buy gift cards urgently and send me the codes, "
                "keep it between us.",
    }, owned_domains=["corp.example"])
    assert any(f.metadata["kind"] == "bec-indicators" for f in gift)

    payroll = analyze_bec({
        "subject": "Direct deposit change",
        "from": "Alice <alice@freemail.example>",
        "body": "Please update my payroll direct deposit to this new "
                "bank account effective immediately, urgent.",
    }, owned_domains=["corp.example"])
    assert any(f.metadata["kind"] == "bec-indicators" for f in payroll)


def test_bec_legit_single_signal_negative_controls():
    from app.email_security import analyze_bec

    # A normal invoice reminder: payment language alone, internal sender,
    # no urgency/secrecy/impersonation combo -> no BEC finding.
    assert analyze_bec({
        "subject": "Invoice 1042",
        "from": "Billing <billing@corp.example>",
        "body": "Invoice 1042 for the wire transfer service is attached. "
                "Payment terms are net 30.",
    }, owned_domains=["corp.example"]) == []
    # Urgency alone is not BEC.
    assert analyze_bec({
        "subject": "Urgent: server down",
        "from": "Ops <ops@corp.example>",
        "body": "Urgent, please restart the server right away.",
    }, owned_domains=["corp.example"]) == []


# ------------------------------------------------------------------- chat
SLACK_TOKEN = "xoxb-" + "1234567890" + "-" + "abcdefghij" * 2
WEBHOOK = ("https://hooks.slack.com/services/T00000000/B00000000/"
           "XXXXXXXXXXXXXXXXXXXXXXXX")
DISCORD_WEBHOOK = ("https://discord.com/api/webhooks/123456789012345678/"
                   "abcdefghijklmnopqrstuvwxyz0123456789ABCD")
TELEGRAM_TOKEN = "123456789:AA" + "a" * 33

WEAK_CHAT = {
    "platform": "slack",
    "workspace": "corp",
    "external_guest_access": True,
    "allow_external_users": True,
    "retention_enabled": False,
    "ediscovery_enabled": False,
    "audit_log_enabled": False,
    "channels": [
        {"name": "finance-passwords", "visibility": "public",
         "members": 240, "external_members": 12,
         "topic": "shared credentials and bank details"},
        {"name": "general", "visibility": "public", "members": 300},
        {"name": "hr-private", "visibility": "private", "members": 8},
    ],
    "webhooks": [WEBHOOK],
    "bot_token": SLACK_TOKEN,
    "messages": [
        {"channel": "general",
         "text": f"deploy hook is {DISCORD_WEBHOOK} and bot {TELEGRAM_TOKEN}"},
    ],
}

STRONG_CHAT = {
    "platform": "slack",
    "external_guest_access": False,
    "allow_external_users": False,
    "retention_enabled": True,
    "retention_days": 365,
    "ediscovery_enabled": True,
    "audit_log_enabled": True,
    "channels": [
        {"name": "finance", "visibility": "private", "members": 12,
         "external_members": 0},
        {"name": "general", "visibility": "public", "members": 300,
         "external_members": 0},
    ],
}


def test_chat_weak_config_and_redaction():
    from app.email_security import analyze_chat_config, analyze_email_security

    findings = analyze_chat_config(WEAK_CHAT)
    ks = kinds(findings)
    assert "chat-public-sensitive-channel" in ks
    assert "chat-external-guest-access" in ks
    assert "chat-webhook-exposed" in ks
    assert "chat-bot-token-exposed" in ks
    assert "chat-retention-discovery-off" in ks

    result = analyze_email_security({"chat": WEAK_CHAT})
    text = blob(result)
    for secret in (SLACK_TOKEN, WEBHOOK, DISCORD_WEBHOOK, TELEGRAM_TOKEN,
                   "XXXXXXXXXXXXXXXXXXXXXXXX"):
        assert secret not in text


def test_chat_strong_negative_control():
    from app.email_security import analyze_chat_config

    findings = analyze_chat_config(STRONG_CHAT)
    assert findings == [], [(f.metadata.get("kind"), f.title)
                            for f in findings]


def test_chat_platform_variants_text():
    from app.email_security import analyze_chat_config

    teams = analyze_chat_config({
        "platform": "teams", "guest_access": True,
        "external_access": "enabled", "retention_policy": "none",
        "channels": [{"name": "legal-contracts", "visibility": "public"}],
    })
    assert "chat-external-guest-access" in kinds(teams)
    assert "chat-public-sensitive-channel" in kinds(teams)

    discord = analyze_chat_config(
        "server: corp\ndiscord invite: https://discord.gg/AbCd1234\n"
        "@everyone can mention: true\n")
    assert "chat-public-invite-link" in kinds(discord)
    assert "AbCd1234" not in json.dumps([f.evidence for f in discord])

    telegram = analyze_chat_config({
        "platform": "telegram",
        "groups": [{"name": "ops-secrets", "visibility": "public",
                    "link": "https://t.me/corpopssecrets"}],
    })
    assert "chat-public-sensitive-channel" in kinds(telegram)


# -------------------------------------------------------------- orchestrate
def test_bundle_end_to_end_bounded_and_masked():
    from app.email_security import analyze_email_security

    result = analyze_email_security({
        "owned_domains": ["corp.example"],
        "mail_server": WEAK_MAIL_CONFIG,
        "dns": WEAK_DNS,
        "messages": [BAD_HEADERS, GOOD_HEADERS],
        "chat": WEAK_CHAT,
    })
    areas = set(result.summary["areas_present"])
    assert {"mail-server", "mail-auth", "headers", "chat"} <= areas
    assert result.summary["findings"] == len(result.findings)
    assert result.summary["tier"] == "observed"
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    text = blob(result)
    assert SLACK_TOKEN not in text and WEBHOOK not in text
    scan = result.to_scan_result()
    assert scan.scanner_name == "email_security"
    assert scan.metadata["summary"]["findings"] == len(result.findings)


def test_bundle_bare_string_and_unsupported():
    from app.email_security import analyze_email_security

    result = analyze_email_security(GOOD_HEADERS)
    assert result.summary["messages_examined"] == 1
    bad = analyze_email_security(12345)
    assert bad.errors and bad.findings == []
    empty = analyze_email_security({})
    assert empty.findings == [] and empty.errors == []


def test_bounded_inputs():
    from app.email_security import analyze_email_security

    result = analyze_email_security({
        "owned_domains": ["corp.example"],
        "messages": [BAD_HEADERS] * 5000,
        "chat": {"channels": [
            {"name": f"secrets-{i}", "visibility": "public"}
            for i in range(5000)]},
    })
    assert len(result.findings) <= 1000
    assert result.summary["messages_examined"] <= 500


def test_analyze_paths_eml_json_conf_and_errors(tmp_path):
    from app.email_security import analyze_email_security_paths

    eml = tmp_path / "msg.eml"
    eml.write_text(BAD_HEADERS, encoding="utf-8")
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps({"chat": WEAK_CHAT,
                                  "mail_server": WEAK_MAIL_CONFIG}),
                      encoding="utf-8")
    conf = tmp_path / "main.cf"
    conf.write_text(POSTFIX_TEXT, encoding="utf-8")
    result = analyze_email_security_paths(
        [str(eml), str(bundle), str(conf), str(tmp_path / "nope.json")],
        owned_domains=["corp.example"])
    ks = kinds(result.findings)
    assert "header-auth-results-failure" in ks
    assert "chat-bot-token-exposed" in ks
    assert "mail-open-relay" in ks
    assert any("not found" in e for e in result.errors)
    assert SLACK_TOKEN not in blob(result)


# ------------------------------------------------------------------ wiring
def test_models_and_report_wiring():
    settings = RipperSettings(email_security_paths=["a.eml"])
    assert settings.to_dict()["email_security_paths"] == ["a.eml"]
    report = ReconReport(url="", rip_report=RipReport(url=""))
    report.email_security = {"summary": {"findings": 1}}
    assert report.to_dict()["email_security"]["summary"]["findings"] == 1
    from app.report import generate_json_report
    assert json.loads(generate_json_report(report))["email_security"]


def test_cli_standalone_and_validation(tmp_path, capsys):
    from app.cli import build_parser, run_cli as main

    parser = build_parser()
    opts = parser.parse_args(
        ["--email-security", "a.eml", "--email-security", "b.json"])
    assert opts.email_security_paths == ["a.eml", "b.json"]

    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps({"mail_server": WEAK_MAIL_CONFIG}),
                      encoding="utf-8")
    out = tmp_path / "out.json"
    rc = main(["--email-security", str(bundle),
               "--json", str(out), "--quiet"])
    assert rc == 2  # high-severity open relay present
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["email_security"]["summary"]["findings"] >= 1
    assert any(s["scanner_name"] == "email_security" for s in data["scans"])

    rc = main(["--email-security", str(tmp_path / "nope.json")])
    assert rc == 1


def test_worker_dispatch_aliases_and_universal_key():
    from app.email_security import EmailSecurityScanner
    from app.worker import RipperWorker as ReconWorker

    settings = RipperSettings(email_security_paths=[])
    scanner = EmailSecurityScanner(RipReport(url=""), settings)
    assert scanner.name == "email_security"
    assert scanner.scan().metadata.get("enabled") is False

    from app.cli import _VALID_SCANNERS
    assert {"email_security", "email-security", "messaging-security",
            "bec"} <= set(_VALID_SCANNERS)
    assert ReconWorker is not None

    # universal input key (inline bundle only)
    from app.universal import run_universal_lanes

    class Settings:
        mode = "scanner"
        redteam = False
        authorized = False
        universal_input_file = ""
        snapshot_dir = ""
        live_redteam = False
        live_cleanup = False

    import tempfile, os
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "in.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"email_security": {"mail_server": WEAK_MAIL_CONFIG}},
                      fh)
        Settings.universal_input_file = path
        out = run_universal_lanes(Settings())
    names = [r.scanner_name for r in out["scan_results"]]
    assert "email_security" in names
