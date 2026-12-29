"""Round 7 Privacy/compliance lane tests (provided data only, offline).

All personal-data values below are synthetic fixtures.  Raw values must
never appear in findings/reports -- evidence is masked/redacted.
"""
from __future__ import annotations

import json

from app.models import ReconReport, RipReport, RipperSettings


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


# Synthetic fixture values (assembled so scanners don't flag this file).
EMAIL = "alice.smith" + "@" + "acme-corp.com"
PHONE = "+1 (415) 867-5309"
CARD = "4539 1488 0343 6467"          # Luhn-valid, not a published test PAN
CARD_DIGITS = CARD.replace(" ", "")
SSN = "219" + "-" + "09" + "-" + "9999"
AADHAAR = "2345 6789 0124"            # Verhoeff-valid synthetic number
PAN_IN = "AAAPL1234C"
IBAN = "GB02 NWBK 6016 1331 9268 20"  # mod-97 valid synthetic IBAN
NI = "AB123456C"
DOB = "1990-04-17"

BAD_PII = f"""\
customer record export
full_name = Alice Smith
email = {EMAIL}
phone = {PHONE}
payment_card = {CARD}
cvv = 731
ssn = {SSN}
aadhaar = {AADHAAR}
pan = {PAN_IN}
iban = {IBAN}
national_insurance = {NI}
date_of_birth = {DOB}
passport_number = XUK482910
home_address = 221B Baker Street, London
latitude = 37.774929, longitude = -122.419418
diagnosis = type-2 diabetes
fingerprint_template = stored
GET /account?email={EMAIL}&ssn={SSN} HTTP/1.1
2026-12-01T10:00:00Z INFO login user={EMAIL} card={CARD_DIGITS}
child_age = 9
"""

HARD_PII = """\
placeholder contact user@example.com and noreply@acme-corp.com
test card 4242 4242 4242 4242, order id 4539 1488 0343 6468
fictional phone 415-555-0132, example ssn 123-45-6789
invalid aadhaar 2345 6789 0123, invalid iban GB02 NWBK 6016 1331 9268 21
build 1234-5678, version 10.20.30.40, ratio 37.77, -122.42
email = [redacted], phone = ***, ssn = xxx-xx-9999
"""


def test_pii_detection_and_masking():
    from app.privacy import analyze_pii

    findings = analyze_pii(BAD_PII, source="customers.csv")
    got = kinds(findings)
    assert {
        "privacy-pii-email", "privacy-pii-phone",
        "privacy-pii-payment-card", "privacy-cvv-stored",
        "privacy-pii-gov-id", "privacy-pii-iban",
        "privacy-pii-date-of-birth", "privacy-pii-passport",
        "privacy-pii-address", "privacy-precise-geolocation",
        "privacy-sensitive-category-data", "privacy-pii-in-url",
        "privacy-pii-in-logs", "privacy-childrens-data",
    } <= got
    assert all(f.tier == "observed" for f in findings)
    assert all(f.category == "privacy" for f in findings)
    assert all(f.confidence != "VERIFIED" for f in findings)
    assert all(f.metadata.get("area") == "pii" for f in findings)
    # gov-id kinds distinguish the identifier type in metadata
    gov = {f.metadata.get("id_type") for f in findings
           if f.metadata.get("kind") == "privacy-pii-gov-id"}
    assert {"ssn", "aadhaar", "pan", "national-insurance"} <= gov
    # Raw PII never stored anywhere in the finding payload.
    blob = json.dumps([f.to_dict() for f in findings])
    for raw in (EMAIL, "alice.smith", PHONE, "867-5309", CARD, CARD_DIGITS,
                SSN, AADHAAR, "234567890124", PAN_IN, "GB02NWBK",
                "31926820", NI, DOB, "XUK482910", "221B Baker",
                "37.774929", "-122.419418", "type-2 diabetes"):
        assert raw not in blob, raw
    # Masked evidence still shows type/shape, e.g. card last-4 only.
    card = [f for f in findings
            if f.metadata.get("kind") == "privacy-pii-payment-card"][0]
    assert "6467" in card.evidence and "4539" not in card.evidence


def test_pii_placeholders_and_invalid_checksums_clean():
    from app.privacy import analyze_pii, iban_valid, luhn_valid, verhoeff_valid

    assert analyze_pii(HARD_PII) == []
    assert luhn_valid(CARD_DIGITS) and not luhn_valid("4539148803436468")
    assert iban_valid(IBAN.replace(" ", ""))
    assert not iban_valid("GB02NWBK60161331926821")
    assert verhoeff_valid("234567890124")
    assert not verhoeff_valid("234567890123")
    assert analyze_pii("random notes, nothing personal here") == []


def test_pii_bulk_and_structured_dataset():
    from app.privacy import analyze_privacy

    rows = [{"email": f"person{i}@acme-corp.com",
             "phone": f"+44 20 7946 {1000 + i}"} for i in range(15)]
    result = analyze_privacy({"customers": rows})
    got = kinds(result.findings)
    assert "privacy-pii-email" in got
    assert "privacy-pii-bulk-dataset" in got
    bulk = [f for f in result.findings
            if f.metadata.get("kind") == "privacy-pii-bulk-dataset"][0]
    assert bulk.metadata.get("record_count", 0) >= 15
    blob = json.dumps(result.to_dict())
    assert "person3@acme-corp.com" not in blob
    assert "7946 1003" not in blob


BAD_COOKIES = """\
<html><head>
<script src="https://www.google-analytics.com/analytics.js"></script>
<script src="https://connect.facebook.net/en_US/fbevents.js"></script>
<script src="https://static.hotjar.com/c/hotjar-123.js"></script>
<script>new FingerprintJS(); canvas fingerprinting enabled</script>
</head><body>Welcome</body></html>
Set-Cookie: _ga=GA1.2.123456789.1700000000; Domain=.acme-corp.com; Path=/; Max-Age=63072000
Set-Cookie: _fbp=fb.1.1700000000.123; Path=/; Max-Age=7776000; SameSite=None
Set-Cookie: sessionid=abc123sessionvalue; Path=/; SameSite=None
cookie: _hjid=hj-123; domain=.hotjar.com; expires_days=400
session_replay = enabled (record all keystrokes and form input)
honor_global_privacy_control = false
do_not_track = ignored
"""

HARD_COOKIES = """\
<html><head><script>gtag('consent', 'default', {'ad_storage': 'denied',
'analytics_storage': 'denied'});</script></head>
<body><div id="cookie-banner">We use cookies.
<button>Accept all</button><button>Reject all</button>
<a href="/cookie-settings">Cookie settings</a></div>
<a href="/privacy">Privacy Policy</a>
<a href="/do-not-sell">Do Not Sell or Share My Personal Information</a>
<a href="/account/delete">Delete my account</a>
<a href="/account/export">Download my data</a>
</body></html>
Set-Cookie: sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600
Set-Cookie: cookie_consent=granted; Path=/; Secure; SameSite=Lax; Max-Age=15552000
honor_global_privacy_control = true
"""


def test_cookie_tracking_flags_lifetime_and_consent_absence():
    from app.privacy import analyze_cookies

    findings = analyze_cookies(BAD_COOKIES, source="page.html")
    got = kinds(findings)
    assert {
        "privacy-tracking-cookie", "privacy-third-party-tracker",
        "privacy-cookie-missing-secure", "privacy-cookie-missing-httponly",
        "privacy-cookie-samesite-none-without-secure",
        "privacy-cookie-long-lifetime",
        "privacy-trackers-without-consent-signal",
        "privacy-browser-fingerprinting", "privacy-session-replay",
        "privacy-gpc-not-honored",
    } <= got
    assert all(f.confidence != "VERIFIED" for f in findings)
    absence = [f for f in findings if f.metadata.get("kind")
               == "privacy-trackers-without-consent-signal"][0]
    assert absence.confidence == "POSSIBLE"
    vendors = {f.metadata.get("vendor") for f in findings
               if f.metadata.get("vendor")}
    assert {"Google", "Meta", "Hotjar"} <= vendors
    blob = json.dumps([f.to_dict() for f in findings])
    assert "abc123sessionvalue" not in blob  # cookie values never stored
    assert "GA1.2.123456789" not in blob


def test_cookie_consent_dark_patterns_and_hardened_clean():
    from app.privacy import analyze_cookies

    assert analyze_cookies(HARD_COOKIES) == []
    dark = analyze_cookies(
        "consent banner: <button>Accept all cookies</button> "
        "(no reject option)\n"
        "marketing_opt_in pre-checked = true\n"
        "gtag('consent', 'default', {'ad_storage': 'granted'})\n"
        "cookie_wall = must accept cookies to continue\n")
    got = kinds(dark)
    assert {
        "privacy-consent-no-reject-option",
        "privacy-consent-prechecked",
        "privacy-consent-default-granted",
        "privacy-cookie-wall",
    } <= got


BAD_RETENTION = """\
[data_retention]
user_data_retention = indefinite
retention_days = 0
log_retention = keep logs forever, rotation disabled
backup_retention = never expire, backups kept indefinitely
deleted_accounts = soft-delete only, never purged
archive_retention_years = 25
personal_data_retention_years = 10
retention_policy = we keep data as long as necessary
"""

HARD_RETENTION = """\
[data_retention]
user_data_retention_days = 730
log_retention_days = 90
backup_retention_days = 35
deleted_accounts = hard-delete within 30 days, backups expire after 35 days
retention_policy = account data kept for the life of the account plus
  2 years for legal claims, then erased; logs 90 days; backups 35 days
"""


def test_retention_indefinite_long_and_soft_delete():
    from app.privacy import analyze_retention

    findings = analyze_retention(BAD_RETENTION)
    got = kinds(findings)
    assert {
        "privacy-retention-indefinite",
        "privacy-backup-retention-indefinite",
        "privacy-log-retention-indefinite",
        "privacy-soft-delete-never-purged",
        "privacy-retention-excessive-period",
        "privacy-retention-vague-policy",
    } <= got
    assert analyze_retention(HARD_RETENTION) == []
    assert analyze_retention("random notes") == []


BAD_SURFACE = """\
<html><body><footer><a href="/about">About</a>
<a href="/terms">Terms</a></footer>
<script src="https://connect.facebook.net/en_US/fbevents.js"></script>
<p>We sell personal information to advertising partners and data brokers.
We collect precise geolocation, health data and biometric identifiers.
Our service is directed to children under 13.</p>
endpoints: /api/users, /api/orders, /api/login
data_deletion_enabled = false
dsr_enabled = false
opt_out_enabled = false
</body></html>
"""

POLICY_THIN = """\
Privacy Policy. Last updated: 2019-03-01.
We collect information you provide and information about your device.
We use it to operate and improve our service and for marketing.
We may share information with partners. Contact us through the app.
""" + ("We value your privacy and take it seriously. " * 30)

POLICY_FULL = """\
Privacy Policy. Last updated: 2026-11-01.
Data controller: Acme Corp Ltd, 1 Example Way. Data Protection Officer:
dpo@acme-corp.com. Privacy contact: privacy@acme-corp.com.
Categories of personal data: account data, contact data, usage data.
Lawful basis: contract, legitimate interests and consent where required.
Recipients: payment processors and hosting providers listed here.
International transfers use Standard Contractual Clauses.
Retention: account data 2 years after closure, logs 90 days, backups 35 days.
Your rights: access, rectification, erasure, portability, restriction and
objection; submit a data subject request or delete your account in settings,
export your data, or opt out of sale or sharing via Do Not Sell or Share.
Limit the use of my sensitive personal information link is in the footer.
You may lodge a complaint with your supervisory authority.
Cookies: see our cookie policy; non-essential cookies need consent.
We do not sell personal information.
""" + ("Additional detail about processing purposes and safeguards. " * 20)


def test_gdpr_ccpa_surface_gaps():
    from app.privacy import analyze_privacy_surface

    findings = analyze_privacy_surface(BAD_SURFACE, source="index.html")
    got = kinds(findings)
    assert {
        "privacy-policy-absent",
        "privacy-sale-share-signal",
        "privacy-no-opt-out-mechanism",
        "privacy-sensitive-data-no-limit-use",
        "privacy-childrens-data-no-consent-signal",
        "privacy-deletion-disabled",
        "privacy-dsr-disabled",
    } <= got
    absent = [f for f in findings
              if f.metadata.get("kind") == "privacy-policy-absent"][0]
    assert absent.confidence == "POSSIBLE"


def test_privacy_policy_completeness_and_staleness():
    from app.privacy import analyze_privacy_surface

    thin = analyze_privacy_surface(POLICY_THIN)
    got = kinds(thin)
    assert "privacy-policy-stale" in got
    missing = {f.metadata.get("element") for f in thin
               if f.metadata.get("kind") == "privacy-policy-missing-element"}
    assert {"controller-contact", "lawful-basis", "retention",
            "rights", "recipients"} <= missing
    assert analyze_privacy_surface(POLICY_FULL) == []
    # A short snippet is not a policy: no completeness absence findings.
    assert analyze_privacy_surface("Privacy Policy") == []


def test_analyze_privacy_bundle_summary_and_redaction():
    from app.privacy import analyze_privacy

    result = analyze_privacy({
        "records": BAD_PII, "page": BAD_COOKIES,
        "retention": BAD_RETENTION, "surface": BAD_SURFACE,
    })
    assert result.findings
    assert result.summary["tier"] == "observed"
    assert result.summary["findings"] == len(result.findings)
    assert {"pii", "cookies", "retention", "rights"} <= \
        set(result.summary["by_area"])
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    blob = json.dumps(result.to_dict())
    for raw in (EMAIL, CARD_DIGITS, SSN, "abc123sessionvalue"):
        assert raw not in blob
    scan = result.to_scan_result()
    assert scan.scanner_name == "privacy"
    assert scan.metadata["summary"]["findings"] == len(result.findings)


def test_analyze_privacy_hardened_bundle_clean():
    from app.privacy import analyze_privacy

    result = analyze_privacy({
        "records": HARD_PII, "page": HARD_COOKIES,
        "retention": HARD_RETENTION, "policy": POLICY_FULL,
    })
    assert result.findings == [], [
        (f.metadata.get("kind"), f.evidence) for f in result.findings]


def test_bounded_inputs_and_bad_types():
    from app.privacy import MAX_FINDINGS, analyze_privacy

    big = "\n".join(f"email = person{i}@acme-corp.com" for i in range(5000))
    result = analyze_privacy(big)
    assert 0 < len(result.findings) <= MAX_FINDINGS
    assert analyze_privacy(None).errors
    assert analyze_privacy(12345).errors
    long_line = "x" * 100000 + f" {EMAIL}"
    assert all(len(f.evidence) <= 420
               for f in analyze_privacy(long_line).findings)
    assert EMAIL not in json.dumps(analyze_privacy(long_line).to_dict())


def test_privacy_paths_scanner_cli_and_models(tmp_path):
    from app.cli import build_parser, run_cli
    from app.privacy import PrivacyScanner, analyze_privacy_paths

    page = tmp_path / "index.html"
    page.write_text(BAD_COOKIES + BAD_SURFACE, encoding="utf-8")
    data = tmp_path / "customers.json"
    data.write_text(json.dumps({"records": BAD_PII}), encoding="utf-8")
    result = analyze_privacy_paths(
        [str(page), str(data), str(tmp_path / "missing.txt")])
    assert "privacy-tracking-cookie" in kinds(result.findings)
    assert "privacy-pii-payment-card" in kinds(result.findings)
    assert result.errors  # missing path recorded, not raised

    settings = RipperSettings(url="", privacy_paths=[str(page)])
    scan = PrivacyScanner(RipReport(url=""), settings).scan()
    assert scan.scanner_name == "privacy" and scan.findings
    assert settings.to_dict()["privacy_paths"] == [str(page)]
    empty = PrivacyScanner(RipReport(url=""), RipperSettings(url="")).scan()
    assert empty.findings == [] and empty.metadata.get("enabled") is False

    opts = build_parser().parse_args(
        ["--privacy", str(page), "--privacy", str(data)])
    assert opts.privacy_paths == [str(page), str(data)]

    report = ReconReport(url="", privacy={"summary": {"findings": 1}})
    assert report.to_dict()["privacy"] == {"summary": {"findings": 1}}

    out = tmp_path / "report.json"
    rc = run_cli(["--privacy", str(page), "--json", str(out), "--quiet"])
    assert rc == 2  # high findings present
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["privacy"]["summary"]["findings"] >= 1
    assert any(s["scanner_name"] == "privacy" for s in doc["scans"])
    assert all(f["tier"] == "observed"
               for s in doc["scans"] for f in s["findings"])
    assert "abc123sessionvalue" not in out.read_text(encoding="utf-8")

    hard = tmp_path / "hardened.txt"
    hard.write_text(HARD_PII + HARD_COOKIES + HARD_RETENTION + POLICY_FULL,
                    encoding="utf-8")
    out2 = tmp_path / "hard.json"
    assert run_cli(["--privacy", str(hard), "--json", str(out2),
                    "--quiet"]) == 0


def test_worker_aliases_and_universal_lane(tmp_path):
    from app.universal import run_universal_lanes

    payload = {"privacy": {"page": BAD_COOKIES}}
    path = tmp_path / "universal.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    settings = RipperSettings(url="", mode="audit",
                              universal_input_file=str(path))
    out = run_universal_lanes(settings)
    assert "privacy" in [r.scanner_name for r in out["scan_results"]]

    from app.cli import _VALID_SCANNERS
    assert {"privacy", "gdpr", "ccpa", "consent", "pii"} <= \
        set(_VALID_SCANNERS)
    worker_src = open("app/worker.py", encoding="utf-8").read()
    assert "PrivacyScanner" in worker_src
    assert '"gdpr": "privacy"' in worker_src
