"""Round 11 Privacy depth: egress/data-flow, consent signals (TCF/GPP/
consent-mode), tracker-SDK inventory, retention schedule cross-check,
DSAR export completeness, re-identification risk, sensitive inference.

Provided data only, offline, clean-room fixtures.  Raw personal data
must never appear in findings; absence findings are POSSIBLE at most.
"""
from __future__ import annotations

import base64
import json
import time


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


EMAIL = "alice.smith" + "@" + "acme-corp.com"
SSN = "219" + "-" + "09" + "-" + "9999"


# ------------------------------------------------------------------ egress

BAD_EGRESS = f"""\
site_domain = acme-corp.com
POST https://api.mixpanel.com/track?email={EMAIL}&phone=%2B14158675309
webhook_url = https://hooks.partner-analytics.io/ingest fields=email,ssn,date_of_birth
analytics_endpoint = https://api.segment.io/v1/track
analytics_payload_fields = email, precise_latitude, diagnosis
POST http://ads.example-network.net/pixel?user_email={EMAIL}&dob=1990-04-17
hashed_email (sha256) shared with Meta for ad matching
"""

HARD_EGRESS = f"""\
site_domain = acme-corp.com
POST https://api.acme-corp.com/v1/profile?email={EMAIL}
POST https://api.mixpanel.com/track fields=event_name,page_path,anonymous_id
POST https://api.sendgrid.net/v3/mail fields=email_template_id,email_domain,send_count
"""


def test_egress_pii_to_third_parties_and_cleartext():
    from app.privacy import analyze_egress

    findings = analyze_egress(BAD_EGRESS, source="har.json")
    got = kinds(findings)
    assert {
        "privacy-pii-egress-third-party",
        "privacy-pii-egress-cleartext",
        "privacy-hashed-identifier-shared",
    } <= got
    egress = [f for f in findings
              if f.metadata.get("kind") == "privacy-pii-egress-third-party"]
    domains = {f.metadata.get("destination_domain") for f in egress}
    assert "api.mixpanel.com" in domains
    assert "hooks.partner-analytics.io" in domains
    assert "api.segment.io" in domains  # endpoint + payload fields paired
    fields = {fld for f in egress for fld in f.metadata.get("fields", [])}
    assert {"email", "ssn"} <= fields
    # Sensitive-field egress is high severity.
    assert any(f.severity.value.lower() == "high" for f in egress)
    blob = json.dumps([f.to_dict() for f in findings])
    for raw in (EMAIL, "alice.smith", SSN, "1990-04-17", "4158675309"):
        assert raw not in blob, raw
    assert all(f.confidence != "VERIFIED" for f in findings)


def test_egress_first_party_and_non_pii_fields_clean():
    from app.privacy import analyze_egress

    # First-party API, non-PII analytics fields, template-id/domain
    # lookalikes.
    assert analyze_egress(HARD_EGRESS) == []
    # Unknown host with no site domain and no third-party context:
    # could be first-party, so no egress claim.
    assert analyze_egress(
        "POST https://unknown-host.example.org/collect fields=email") == []
    # "Share via email" beside a social link is not egress; an
    # explicit prose transfer to a third party is.
    assert analyze_egress(
        'Share via email <a href="https://connect.facebook.net/share">'
        "Share</a>") == []
    prose = analyze_egress(
        "site_domain = acme-corp.com\n"
        "We send email and phone to https://partner.example.net/ingest")
    assert "privacy-pii-egress-third-party" in kinds(prose)


# ------------------------------------------------------- consent signals

class _Bits:
    def __init__(self):
        self.bits = []

    def put(self, value, width):
        for i in range(width - 1, -1, -1):
            self.bits.append((value >> i) & 1)
        return self

    def put_str(self, text):  # two-letter code, A=0
        for ch in text:
            self.put(ord(ch.upper()) - 65, 6)
        return self

    def encode(self):
        bits = list(self.bits)
        while len(bits) % 8:
            bits.append(0)
        out = bytearray()
        for i in range(0, len(bits), 8):
            byte = 0
            for b in bits[i:i + 8]:
                byte = (byte << 1) | b
            out.append(byte)
        return base64.urlsafe_b64encode(bytes(out)).decode().rstrip("=")


def make_tcf(*, purposes=0b101000000000000000000000, created_days_ago=1,
             vendors=(1, 2, 3), max_vendor=10):
    now_ds = int((time.time() - created_days_ago * 86400) * 10)
    b = _Bits()
    b.put(2, 6).put(now_ds, 36).put(now_ds, 36)      # version, created, updated
    b.put(42, 12).put(1, 12).put(1, 6)               # cmp id/version/screen
    b.put_str("EN").put(100, 12).put(4, 6)           # language, vendor list, policy
    b.put(1, 1).put(0, 1).put(0, 12)                 # service-specific, stacks, features
    b.put(purposes, 24).put(0, 24)                   # purposes consent / LI
    b.put(0, 1).put_str("DE")                        # purpose-one, publisher CC
    for consented in (vendors, ()):                  # vendor consent, vendor LI
        b.put(max_vendor, 16).put(0, 1)              # max id, bitfield encoding
        for vid in range(1, max_vendor + 1):
            b.put(1 if vid in consented else 0, 1)
    b.put(0, 12)                                     # publisher restrictions
    return b.encode()


def test_tcf_string_parsing_and_findings():
    from app.privacy import analyze_consent_signals, parse_tcf_string

    fresh = make_tcf()
    parsed = parse_tcf_string(fresh)
    assert parsed["version"] == 2
    assert parsed["cmp_id"] == 42
    assert parsed["purposes_consented"] == [1, 3]
    assert parsed["vendors_consented"] == 3
    assert parsed["publisher_cc"] == "DE"
    assert parse_tcf_string("not-a-tcf!!!") is None
    assert parse_tcf_string("") is None
    # A well-formed fresh string with consent, alone, is not a finding,
    # and the raw string is never stored.
    assert analyze_consent_signals(f"euconsent-v2 = {fresh}") == []

    stale = make_tcf(created_days_ago=800)
    findings = analyze_consent_signals(f"tc_string = {stale}")
    assert "privacy-tcf-consent-stale" in kinds(findings)
    assert stale not in json.dumps([f.to_dict() for f in findings])

    bad = analyze_consent_signals("tc_string = not-a-tcf!!!")
    assert "privacy-tcf-string-invalid" in kinds(bad)


def test_tcf_no_consent_but_trackers_contradiction():
    from app.privacy import analyze_consent_signals

    none_consented = make_tcf(purposes=0, vendors=())
    doc = (f"euconsent-v2 = {none_consented}\n"
           '<script src="https://www.google-analytics.com/analytics.js">'
           "</script>\n")
    findings = analyze_consent_signals(doc)
    hit = [f for f in findings if f.metadata.get("kind")
           == "privacy-consent-signal-contradiction"]
    assert hit and hit[0].confidence == "LIKELY"


def test_gpp_and_consent_mode_v2():
    from app.privacy import analyze_consent_signals, parse_gpp_string

    # Header: type 3, version 1, then section-id bitfield padding.
    header = _Bits().put(3, 6).put(1, 6).put(0, 20).encode()
    gpp = f"{header}~CPXxRfAPXxRfAAfKABENB-CgAAAAAAAAAAYgAAAAAAAA~1YNN"
    parsed = parse_gpp_string(gpp)
    assert parsed["version"] == 1 and parsed["sections"] == 3
    assert parse_gpp_string("ZZZZ~nope") is None
    assert analyze_consent_signals(f"gpp_string = {gpp}") == []
    bad = analyze_consent_signals("gpp_string = ZZZZ~not valid!!")
    assert "privacy-gpp-string-invalid" in kinds(bad)
    assert "ZZZZ" not in json.dumps([f.to_dict() for f in bad])

    eea = ("target_regions = EEA, UK\n"
           "gtag('consent', 'default', {'ad_storage': 'denied', "
           "'analytics_storage': 'denied'})\n")
    findings = analyze_consent_signals(eea)
    hit = [f for f in findings if f.metadata.get("kind")
           == "privacy-consent-mode-v2-incomplete"]
    assert hit and hit[0].confidence == "POSSIBLE"
    complete = ("target_regions = EEA\n"
                "gtag('consent', 'default', {'ad_storage': 'denied', "
                "'ad_user_data': 'denied', 'ad_personalization': 'denied', "
                "'analytics_storage': 'denied'})\n")
    assert analyze_consent_signals(complete) == []

    auto = analyze_consent_signals(
        "on page load: gtag('consent', 'update', "
        "{'ad_storage': 'granted'}) automatically, no user interaction")
    assert "privacy-consent-auto-granted" in kinds(auto)


# ------------------------------------------------------------- tracker SDKs

BAD_SDK = """\
dependencies {
  implementation 'com.facebook.android:facebook-android-sdk:17.0.0'
  implementation "com.appsflyer:af-android-sdk:6.14.0"
}
pod 'Amplitude', '~> 8.0'
"@segment/analytics-next": "^1.60.0",
<uses-permission android:name="com.google.android.gms.permission.AD_ID"/>
<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>
advertising_id_collection = enabled
"""

HARD_SDK = """\
testImplementation 'com.amplitude:android-sdk:2.0.0'
devDependencies.@segment/analytics-next = ^1.60.0
implementation 'com.google.firebase:firebase-analytics:22.0.0'
consent_required_before_sdk_init = true
NSUserTrackingUsageDescription = We track to measure ads.
app_tracking_transparency_prompt = shown before tracking
advertising_id_collection = disabled
"""


def test_tracker_sdk_inventory_ad_id_and_consent_gate():
    from app.privacy import analyze_tracker_sdks

    findings = analyze_tracker_sdks(BAD_SDK, source="build.gradle")
    got = kinds(findings)
    assert {
        "privacy-tracker-sdk-inventory",
        "privacy-tracker-sdk-no-consent-gate",
        "privacy-ad-id-collection",
        "privacy-sdk-sensitive-permission-combo",
    } <= got
    vendors = {f.metadata.get("vendor") for f in findings
               if f.metadata.get("kind") == "privacy-tracker-sdk-inventory"}
    assert {"Meta", "AppsFlyer", "Amplitude", "Segment"} <= vendors
    gate = [f for f in findings if f.metadata.get("kind")
            == "privacy-tracker-sdk-no-consent-gate"][0]
    assert gate.confidence == "POSSIBLE"  # absence ceiling


def test_tracker_sdk_dev_only_and_gated_clean():
    from app.privacy import analyze_tracker_sdks

    findings = analyze_tracker_sdks(HARD_SDK)
    got = kinds(findings)
    # Production Firebase Analytics is inventoried, but gated: no
    # consent-gate / ad-id findings.  Dev/test-only SDKs not inventoried.
    assert got == {"privacy-tracker-sdk-inventory"}
    vendors = {f.metadata.get("vendor") for f in findings}
    assert vendors == {"Google"}


# --------------------------------------------- retention schedule cross-check

BAD_SCHEDULE = """\
retention_schedule: logs 30 days, backups 35 days, account data 2 years
log_retention_days = 365
backup_retention_days = 180
account_data_retention_days = 730
analytics_retention_days = 1095
erasure_period_days = 30
"""

HARD_SCHEDULE = """\
retention_schedule: logs 90 days, backups 35 days, account data 2 years
log_retention_days = 90
backup_retention_days = 35
account_data_retention_days = 730
erasure_period_days = 30
"""


def test_retention_schedule_cross_check():
    from app.privacy import analyze_retention_schedule

    findings = analyze_retention_schedule(BAD_SCHEDULE)
    got = kinds(findings)
    assert {
        "privacy-retention-schedule-mismatch",
        "privacy-retention-schedule-gap",
        "privacy-erasure-backup-lag",
    } <= got
    mismatches = {f.metadata.get("element"): f for f in findings
                  if f.metadata.get("kind")
                  == "privacy-retention-schedule-mismatch"}
    assert mismatches["logs"].metadata["stated_days"] == 30
    assert mismatches["logs"].metadata["actual_days"] == 365
    assert mismatches["backups"].metadata["actual_days"] == 180
    assert "account" not in mismatches  # actual matches the schedule
    gap = [f for f in findings
           if f.metadata.get("kind") == "privacy-retention-schedule-gap"][0]
    assert gap.confidence == "POSSIBLE"
    assert gap.metadata.get("element") == "analytics"


def test_retention_schedule_matching_and_absent_clean():
    from app.privacy import analyze_retention_schedule

    assert analyze_retention_schedule(HARD_SCHEDULE) == []
    # Config alone / schedule alone: nothing to cross-check.
    assert analyze_retention_schedule("log_retention_days = 365") == []
    assert analyze_retention_schedule(
        "retention_schedule: logs 30 days, backups 35 days") == []
    # Colon-style schedule entries cross-check the same way.
    colon = analyze_retention_schedule(
        "retention_schedule: logs: 30 days, backups: 35 days\n"
        "log_retention_days = 365\nbackup_retention_days = 35")
    assert {f.metadata.get("element") for f in colon} == {"logs"}


# ------------------------------------------------------------ DSAR exports

BAD_DSAR = """\
We collect precise geolocation, private messages, health data and
payment history to operate the service.
dsar_export_manifest: profile.json, preferences.json
export_format = pdf only
export_download_url = https://files.acme-corp.com/export.zip?public=true expires=never
dsar_response_days = 90
export_includes_other_users_messages = true
"""

HARD_DSAR = """\
We collect account profile data and usage analytics.
dsar_export_manifest: profile.json, account.json, usage_analytics.csv,
  consents.json, devices.json
export_format = json and csv (machine-readable)
export_download_link expires_in_hours = 24, authentication required
dsar_response_days = 30
"""


def test_dsar_export_completeness():
    from app.privacy import analyze_dsar_export

    findings = analyze_dsar_export(BAD_DSAR)
    got = kinds(findings)
    assert {
        "privacy-dsar-export-incomplete",
        "privacy-dsar-export-not-machine-readable",
        "privacy-dsar-export-link-unprotected",
        "privacy-dsar-response-period-excessive",
        "privacy-dsar-export-third-party-data",
    } <= got
    missing = {f.metadata.get("element") for f in findings
               if f.metadata.get("kind") == "privacy-dsar-export-incomplete"}
    assert {"location", "communications", "health", "payments"} <= missing
    assert all(f.confidence == "POSSIBLE" for f in findings
               if f.metadata.get("kind") == "privacy-dsar-export-incomplete")


def test_dsar_export_complete_and_no_manifest_clean():
    from app.privacy import analyze_dsar_export

    assert analyze_dsar_export(HARD_DSAR) == []
    # No recognisable export artifact: no absence findings.
    assert analyze_dsar_export("dsar_enabled = true\nexport your data") == []


# ------------------------------------------------------- re-identification

def _csv(rows, header="zip_code,age,gender,diagnosis"):
    return header + "\n" + "\n".join(",".join(map(str, r)) for r in rows)


UNIQUE_ROWS = [(94110 + i, 21 + i, "F" if i % 2 else "M",
                "flu" if i % 3 else "cold") for i in range(12)]
GENERALISED_ROWS = ([("941xx", "20-29", "F", "flu")] * 3 +
                    [("941xx", "20-29", "F", "cold")] * 3 +
                    [("902xx", "30-39", "M", "flu")] * 3 +
                    [("902xx", "30-39", "M", "cold")] * 3)


def test_reidentification_k_anonymity():
    from app.privacy import analyze_reidentification

    doc = "anonymised dataset for research\n" + _csv(UNIQUE_ROWS)
    findings = analyze_reidentification(doc)
    got = kinds(findings)
    assert {"privacy-reidentification-risk",
            "privacy-anonymisation-ineffective"} <= got
    risk = [f for f in findings
            if f.metadata.get("kind") == "privacy-reidentification-risk"][0]
    assert risk.metadata["k"] == 1
    assert risk.metadata["records"] == 12
    assert risk.metadata["unique_records"] == 12
    assert set(risk.metadata["quasi_identifiers"]) == {
        "zip_code", "age", "gender"}
    blob = json.dumps([f.to_dict() for f in findings])
    assert "94110" not in blob and "94115" not in blob  # values never stored


def test_reidentification_generalised_small_and_structured():
    from app.privacy import analyze_reidentification

    clean = _csv(GENERALISED_ROWS, header="zip_prefix,age_band,gender,diagnosis")
    assert analyze_reidentification(clean) == []
    # Too few records to judge: no finding from a tiny sample.
    assert analyze_reidentification(_csv(UNIQUE_ROWS[:6])) == []
    # Flattened structured records are grouped the same way.
    records = [{"zip_code": str(94110 + i), "age": 21 + i,
                "gender": "F" if i % 2 else "M"} for i in range(12)]
    findings = analyze_reidentification({"records": records})
    assert "privacy-reidentification-risk" in kinds(findings)
    # Direct identifiers alone are the PII lane's job, not re-id.
    emails = [{"email": f"person{i}@acme-corp.com"} for i in range(15)]
    assert analyze_reidentification({"customers": emails}) == []


def test_reidentification_homogeneous_class():
    from app.privacy import analyze_reidentification

    # k=6 per class, but one class shares a single sensitive value
    # (l-diversity 1): membership alone discloses the diagnosis.
    rows = ([("941xx", "20-29", "F", "rare-condition")] * 6 +
            [("902xx", "30-39", "M", "flu")] * 3 +
            [("902xx", "30-39", "M", "cold")] * 3)
    findings = analyze_reidentification(
        _csv(rows, header="zip_prefix,age_band,gender,diagnosis"))
    assert "privacy-reidentification-homogeneity" in kinds(findings)
    assert "rare-condition" not in json.dumps(
        [f.to_dict() for f in findings])


# ------------------------------------------------------ sensitive inference

BAD_INFERENCE = """\
audience_segment = pregnant_users, health_interest_diabetes
inferred_political_leaning = scored nightly
predicted_mental_health_risk = model v3
emotion_recognition = enabled in calls
exclude_audience for housing ads by race and age
inferred_age_under_18 = targeted with ads
"""

HARD_INFERENCE = """\
audience_segment = sports_fans, health_food_shoppers
inferred_language = en
predicted_churn_risk = model v2
We do not infer health conditions or political opinions.
"""


def test_sensitive_inference_categories():
    from app.privacy import analyze_sensitive_inference

    findings = analyze_sensitive_inference(BAD_INFERENCE)
    got = kinds(findings)
    assert {
        "privacy-sensitive-inference",
        "privacy-emotion-recognition",
        "privacy-discriminatory-targeting",
        "privacy-inferred-minor-targeting",
    } <= got
    categories = {f.metadata.get("element") for f in findings
                  if f.metadata.get("kind") == "privacy-sensitive-inference"}
    assert {"health", "political opinions"} <= categories
    assert analyze_sensitive_inference(HARD_INFERENCE) == []


# -------------------------------------------------------------- integration

def test_deep_lanes_wired_into_analyze_privacy():
    from app.privacy import analyze_privacy

    result = analyze_privacy({
        "har": BAD_EGRESS, "sdk": BAD_SDK, "schedule": BAD_SCHEDULE,
        "dsar": BAD_DSAR, "dataset": _csv(UNIQUE_ROWS),
        "inference": BAD_INFERENCE,
    })
    got = kinds(result.findings)
    assert {
        "privacy-pii-egress-third-party",
        "privacy-tracker-sdk-inventory",
        "privacy-retention-schedule-mismatch",
        "privacy-dsar-export-incomplete",
        "privacy-reidentification-risk",
        "privacy-sensitive-inference",
    } <= got
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert all(f.tier == "observed" for f in result.findings)
    assert set(result.summary["by_area"]) <= {
        "pii", "cookies", "retention", "rights"}
    blob = json.dumps(result.to_dict())
    for raw in (EMAIL, SSN, "94110"):
        assert raw not in blob


def test_deep_hardened_bundle_has_no_deep_findings():
    from app.privacy import analyze_privacy

    result = analyze_privacy({
        "har": HARD_EGRESS, "schedule": HARD_SCHEDULE,
        "dsar": HARD_DSAR, "inference": HARD_INFERENCE,
        "dataset": _csv(GENERALISED_ROWS,
                        header="zip_prefix,age_band,gender,diagnosis"),
    })
    deep = {k for k in kinds(result.findings) if k and any(
        s in k for s in ("egress", "dsar", "reidentification",
                         "inference", "schedule", "tcf", "gpp",
                         "hashed-identifier"))}
    assert deep == set(), [(f.metadata.get("kind"), f.evidence)
                           for f in result.findings]


def test_deep_inputs_bounded_and_malformed_safe():
    from app.privacy import MAX_FINDINGS, analyze_privacy

    big_csv = _csv([(90000 + i, 20 + i % 60, "F", "flu")
                    for i in range(20000)])
    result = analyze_privacy(big_csv)
    assert len(result.findings) <= MAX_FINDINGS
    for junk in ("tc_string = " + "A" * 5000,
                 "gpp_string = " + "~".join(["DBAB"] * 200),
                 "euconsent-v2 = ====,,,,",
                 "zip_code,age\n" + "x,y\n" * 100):
        analyze_privacy(junk)  # must not raise
