"""Wave 4 privacy deepening: pre-consent differential and consent-flow
analysis from operator-provided captures.

All captures and personal-data values below are synthetic, clean-room
local fixtures.  Nothing is fetched or probed.  Raw personal data,
cookie values, and TCF/GPP strings must never appear in findings or
summaries.
"""
from __future__ import annotations

import base64
import json
import time

import pytest


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


def check_ids(findings):
    return {f.metadata.get("check_id") for f in findings}


EMAIL = "alice.smith" + "@" + "acme-corp.com"
PHONE = "+1-415-867-5309"
SSN = "219" + "-" + "09" + "-" + "9999"
COOKIE_SECRET = "GA1.2.987654321.1700000000"
FBP_SECRET = "fb.1.1700000000.4242424242"


class _Bits:
    def __init__(self):
        self.bits = []

    def put(self, value, width):
        for i in range(width - 1, -1, -1):
            self.bits.append((value >> i) & 1)
        return self

    def put_str(self, text):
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
             vendors=(1, 2), max_vendor=10):
    now_ds = int((time.time() - created_days_ago * 86400) * 10)
    b = _Bits()
    b.put(2, 6).put(now_ds, 36).put(now_ds, 36)
    b.put(42, 12).put(1, 12).put(1, 6)
    b.put_str("EN").put(100, 12).put(4, 6)
    b.put(1, 1).put(0, 1).put(0, 12)
    b.put(purposes, 24).put(0, 24)
    b.put(0, 1).put_str("DE")
    for consented in (vendors, ()):
        b.put(max_vendor, 16).put(0, 1)
        for vid in range(1, max_vendor + 1):
            b.put(1 if vid in consented else 0, 1)
    b.put(0, 12)
    return b.encode()


def har_entry(method, url, *, req_headers=None, resp_headers=None,
              post_text="", status=200, started="2026-12-01T10:00:00.000Z"):
    return {
        "startedDateTime": started,
        "request": {
            "method": method,
            "url": url,
            "headers": [{"name": k, "value": v}
                        for k, v in (req_headers or {}).items()],
            "queryString": [],
            "cookies": [],
            "postData": {"text": post_text} if post_text else {},
        },
        "response": {
            "status": status,
            "headers": [{"name": k, "value": v}
                        for k, v in (resp_headers or {}).items()],
            "cookies": [],
        },
    }


def make_har(entries):
    return {"log": {"version": "1.2", "entries": list(entries)}}


# ------------------------------------------------------------------ fixtures

BAD_PRE_CONSENT_GRANTED_TCF = make_tcf(purposes=0b100000000000000000000000,
                                       vendors=(1, 3))
BAD_PRE_CONSENT_DENIED_TCF = make_tcf(purposes=0, vendors=())

BAD_FLOW = {
    "site_domain": "acme-corp.com",
    "pre_consent": {
        "log": {
            "entries": [
                har_entry(
                    "GET", "https://acme-corp.com/",
                    resp_headers={
                        "Set-Cookie": (
                            f"_ga={COOKIE_SECRET}; Domain=.acme-corp.com; "
                            "Path=/; Max-Age=63072000; Secure"
                        )
                    },
                ),
                har_entry(
                    "POST",
                    f"https://www.google-analytics.com/g/collect?tid=G-123&email={EMAIL}",
                    resp_headers={
                        "Set-Cookie": (
                            f"_fbp={FBP_SECRET}; Domain=.acme-corp.com; "
                            "Path=/; Max-Age=7776000; Secure"
                        )
                    },
                ),
                har_entry(
                    "POST",
                    "https://connect.facebook.net/tr?id=999",
                    post_text=json.dumps({"phone": PHONE, "ssn": SSN}),
                ),
            ]
        },
        "local_storage": {
            "ajs_anonymous_id": "anon-1234567890",
            "amp_device_id": "dev-abcdef",
            "theme": "dark",
        },
        "consent_state": {
            "tc_string": BAD_PRE_CONSENT_GRANTED_TCF,
            "ad_storage": "granted",
        },
        "banner": {
            "shown": True,
            "accept_button_present": True,
            "reject_button_present": False,
            "accept_clicks": 1,
            "reject_clicks": 3,
            "accept_layer": 1,
            "reject_layer": 2,
        },
        "consent_events": [
            {"type": "tracker_request", "vendor": "Google", "ts": 100},
            {"type": "consent_update", "state": "granted", "ts": 150},
            {"type": "banner_shown", "ts": 200},
            {"type": "user_accept", "ts": 500},
        ],
    },
    "post_reject": {
        "log": {
            "entries": [
                har_entry(
                    "POST",
                    "https://www.google-analytics.com/g/collect?tid=G-123",
                ),
                har_entry(
                    "GET",
                    "https://static.hotjar.com/c/hotjar-123.js",
                ),
            ]
        },
        "cookies": [
            {"name": "_ga", "domain": "acme-corp.com",
             "value": COOKIE_SECRET, "max_age": 63072000},
        ],
        "local_storage": {
            "ajs_anonymous_id": "anon-1234567890",
            "theme": "dark",
        },
        "consent_state": {
            "ad_storage": "denied",
            "analytics_storage": "denied",
        },
    },
    "post_accept": {
        "log": {
            "entries": [
                har_entry("POST", "https://www.google-analytics.com/g/collect?tid=G-123"),
                har_entry("GET", "https://connect.facebook.net/en_US/fbevents.js"),
            ]
        },
        "cookies": [
            {"name": "_ga", "domain": "acme-corp.com", "value": COOKIE_SECRET,
             "max_age": 63072000},
            {"name": "_fbp", "domain": "acme-corp.com", "value": FBP_SECRET,
             "max_age": 7776000},
        ],
        "consent_state": {
            "ad_storage": "granted",
            "analytics_storage": "granted",
            "ad_user_data": "granted",
            "ad_personalization": "granted",
        },
    },
    "withdrawn": {
        "log": {
            "entries": [
                har_entry("GET", "https://connect.facebook.net/en_US/fbevents.js"),
            ]
        },
        "cookies": [
            {"name": "_fbp", "domain": "acme-corp.com", "value": FBP_SECRET,
             "max_age": 7776000},
        ],
        "consent_state": {
            "ad_storage": "granted",
            "analytics_storage": "denied",
        },
    },
    "gpc": {
        "log": {
            "entries": [
                har_entry(
                    "GET", "https://acme-corp.com/",
                    req_headers={"Sec-GPC": "1"},
                ),
                har_entry(
                    "POST", "https://doubleclick.net/pagead/viewthroughconversion",
                    req_headers={"Sec-GPC": "1"},
                ),
            ]
        },
        "cookies": [
            {"name": "_fbp", "domain": "acme-corp.com", "value": FBP_SECRET,
             "max_age": 7776000},
        ],
        "consent_state": {
            "ad_user_data": "granted",
            "ad_personalization": "granted",
            "gpc_honored": False,
        },
    },
    "revisit": {
        "banner": {"shown": True},
        "log": {
            "entries": [
                har_entry("GET", "https://connect.facebook.net/en_US/fbevents.js"),
            ]
        },
        "consent_state": {
            "ad_storage": "granted",
        },
    },
    "post_customize": {
        "accepted_categories": ["necessary", "analytics"],
        "denied_categories": ["advertising", "marketing"],
        "log": {
            "entries": [
                har_entry("GET", "https://www.google-analytics.com/g/collect?tid=G-123"),
                har_entry("GET", "https://doubleclick.net/pagead/conversion"),
            ]
        },
        "cookies": [
            {"name": "_ga", "domain": "acme-corp.com", "value": COOKIE_SECRET,
             "max_age": 3600},
            {"name": "_fbp", "domain": "acme-corp.com", "value": FBP_SECRET,
             "max_age": 7776000},
        ],
    },
}


CLEAN_TCF_DENIED = make_tcf(purposes=0, vendors=())
CLEAN_TCF_GRANTED = make_tcf(purposes=0b100000000000000000000000, vendors=(1,))

CLEAN_FLOW = {
    "site_domain": "acme-corp.com",
    "pre_consent": {
        "log": {
            "entries": [
                har_entry(
                    "GET", "https://acme-corp.com/",
                    resp_headers={
                        "Set-Cookie": (
                            "sessionid=sessval123; Path=/; Secure; HttpOnly; "
                            "SameSite=Lax; Max-Age=3600"
                        )
                    },
                ),
                har_entry("GET", "https://cdn.cookielaw.org/scripttemplates/otSDKStub.js"),
                har_entry(
                    "GET",
                    "https://www.google-analytics.com/g/collect?v=2&tid=G-123&gcs=G100&gcd=13p3p3p3p5",
                ),
            ]
        },
        "cookies": [
            {"name": "OptanonConsent", "domain": "acme-corp.com", "value": "groups=C0001:1"},
            {"name": "__cf_bm", "domain": "acme-corp.com", "value": "bm-token"},
        ],
        "local_storage": {
            "theme": "light",
            "locale": "en-US",
            "cookie_consent": "pending",
        },
        "consent_state": {
            "tc_string": CLEAN_TCF_DENIED,
            "ad_storage": "denied",
            "analytics_storage": "denied",
            "ad_user_data": "denied",
            "ad_personalization": "denied",
        },
        "banner": {
            "shown": True,
            "accept_button_present": True,
            "reject_button_present": True,
            "accept_clicks": 1,
            "reject_clicks": 1,
            "accept_layer": 1,
            "reject_layer": 1,
        },
        "consent_events": [
            {"type": "consent_default", "state": "denied", "ts": 10},
            {"type": "banner_shown", "ts": 50},
            {"type": "user_accept", "ts": 400},
            {"type": "consent_update", "state": "granted", "ts": 420},
            {"type": "tracker_request", "vendor": "Google", "ts": 500},
        ],
    },
    "post_reject": {
        "log": {
            "entries": [
                har_entry("GET", "https://acme-corp.com/api/me"),
                har_entry(
                    "GET",
                    "https://www.google-analytics.com/g/collect?v=2&tid=G-123&gcs=G100",
                    resp_headers={
                        "Set-Cookie": "_ga=; Path=/; Max-Age=0"
                    },
                ),
            ]
        },
        "cookies": [
            {"name": "OptanonConsent", "domain": "acme-corp.com", "value": "groups=C0001:1"},
        ],
        "local_storage": {
            "theme": "light",
            "locale": "en-US",
            "cookie_consent": "rejected",
        },
        "consent_state": {
            "ad_storage": "denied",
            "analytics_storage": "denied",
            "ad_user_data": "denied",
            "ad_personalization": "denied",
        },
    },
    "post_accept": {
        "log": {
            "entries": [
                har_entry("POST", "https://www.google-analytics.com/g/collect?tid=G-123"),
                har_entry("GET", "https://connect.facebook.net/en_US/fbevents.js"),
            ]
        },
        "cookies": [
            {"name": "_ga", "domain": "acme-corp.com", "value": COOKIE_SECRET,
             "max_age": 3600},
            {"name": "_fbp", "domain": "acme-corp.com", "value": FBP_SECRET,
             "max_age": 3600},
        ],
        "consent_state": {
            "tc_string": CLEAN_TCF_GRANTED,
            "ad_storage": "granted",
            "analytics_storage": "granted",
            "ad_user_data": "granted",
            "ad_personalization": "granted",
        },
    },
    "withdrawn": {
        "log": {
            "entries": [
                har_entry(
                    "GET", "https://acme-corp.com/api/consent/revoke",
                    resp_headers={
                        "Set-Cookie": (
                            "_fbp=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
                        )
                    },
                ),
            ]
        },
        "cookies": [
            {"name": "_ga", "domain": "acme-corp.com", "value": "", "max_age": 0},
        ],
        "consent_state": {
            "ad_storage": "denied",
            "analytics_storage": "denied",
            "ad_user_data": "denied",
            "ad_personalization": "denied",
        },
    },
    "gpc": {
        "log": {
            "entries": [
                har_entry(
                    "GET", "https://acme-corp.com/",
                    req_headers={"Sec-GPC": "1"},
                ),
            ]
        },
        "cookies": [
            {"name": "sessionid", "domain": "acme-corp.com", "value": "sessval123"},
        ],
        "consent_state": {
            "ad_storage": "denied",
            "ad_user_data": "denied",
            "ad_personalization": "denied",
            "gpc_honored": True,
        },
    },
    "revisit": {
        "banner": {"shown": False},
        "log": {
            "entries": [
                har_entry("GET", "https://acme-corp.com/pricing"),
            ]
        },
        "consent_state": {
            "ad_storage": "denied",
            "analytics_storage": "denied",
        },
    },
    "post_customize": {
        "accepted_categories": ["necessary", "analytics"],
        "denied_categories": ["advertising", "marketing"],
        "log": {
            "entries": [
                har_entry("GET", "https://www.google-analytics.com/g/collect?tid=G-123"),
            ]
        },
        "cookies": [
            {"name": "_ga", "domain": "acme-corp.com", "value": COOKIE_SECRET,
             "max_age": 3600},
        ],
        "consent_state": {
            "ad_storage": "denied",
            "ad_user_data": "denied",
            "ad_personalization": "denied",
            "analytics_storage": "granted",
        },
    },
}


# ------------------------------------------------------------------ tests

def test_pre_consent_differential_and_consent_flow_all_checks():
    from app.privacy import (
        CONSENT_FLOW_CHECK_IDS,
        analyze_consent_flow,
        analyze_pre_consent_differential,
    )

    assert len(CONSENT_FLOW_CHECK_IDS) == 14

    findings = analyze_consent_flow(BAD_FLOW, source="capture.json")
    got = kinds(findings)
    expected = {
        "privacy-pre-consent-tracker-request",
        "privacy-pre-consent-tracking-cookie",
        "privacy-pre-consent-storage-identifier",
        "privacy-pre-consent-pii-egress",
        "privacy-pre-consent-tcf-mismatch",
        "privacy-post-reject-tracker-continues",
        "privacy-post-reject-cookie-persists",
        "privacy-post-reject-storage-persists",
        "privacy-consent-withdrawal-ineffective",
        "privacy-gpc-ignored-in-capture",
        "privacy-consent-accept-reject-asymmetry",
        "privacy-consent-state-not-persisted",
        "privacy-consent-partial-ignored",
        "privacy-consent-event-before-decision",
    }
    assert expected == set(CONSENT_FLOW_CHECK_IDS)
    assert expected <= got
    assert expected <= check_ids(findings)

    # Every finding obeys privacy lane tier/confidence/area/redaction rules.
    for f in findings:
        assert f.tier == "observed"
        assert f.category == "privacy"
        assert f.confidence != "VERIFIED"
        assert f.metadata.get("area") in {"pii", "cookies", "retention", "rights"}
        assert f.metadata.get("check_id") == f.metadata.get("kind")

    blob = json.dumps([f.to_dict() for f in findings])
    for secret in (
        EMAIL, "alice.smith", PHONE, "867-5309", SSN,
        COOKIE_SECRET, FBP_SECRET, BAD_PRE_CONSENT_GRANTED_TCF,
        "anon-1234567890", "dev-abcdef",
    ):
        assert secret not in blob, f"raw secret leaked: {secret}"

    # Differential helper returns pre-consent + reject delta findings.
    diff_findings = analyze_pre_consent_differential(BAD_FLOW, source="capture.json")
    assert {
        "privacy-pre-consent-tracker-request",
        "privacy-pre-consent-tracking-cookie",
        "privacy-pre-consent-storage-identifier",
        "privacy-pre-consent-pii-egress",
        "privacy-post-reject-tracker-continues",
        "privacy-post-reject-cookie-persists",
        "privacy-post-reject-storage-persists",
    } <= kinds(diff_findings)


def test_pre_consent_tcf_denied_but_tracker_fires():
    from app.privacy import analyze_consent_flow

    capture = {
        "site_domain": "acme-corp.com",
        "pre_consent": {
            "log": {"entries": [
                har_entry("GET", "https://connect.facebook.net/en_US/fbevents.js"),
            ]},
            "consent_state": {"euconsent-v2": BAD_PRE_CONSENT_DENIED_TCF},
        },
    }
    findings = analyze_consent_flow(capture)
    assert "privacy-pre-consent-tcf-mismatch" in kinds(findings)
    blob = json.dumps([f.to_dict() for f in findings])
    assert BAD_PRE_CONSENT_DENIED_TCF not in blob


def test_clean_flow_and_traps_zero_findings():
    from app.privacy import analyze_consent_flow, analyze_pre_consent_differential

    assert analyze_consent_flow(CLEAN_FLOW) == []
    assert analyze_pre_consent_differential(CLEAN_FLOW) == []

    # Deletion cookie in post_reject must not be flagged as persisting.
    deletion_trap = {
        "site_domain": "acme-corp.com",
        "pre_consent": {
            "log": {"entries": [har_entry("GET", "https://acme-corp.com/")]},
        },
        "post_reject": {
            "log": {"entries": [
                har_entry(
                    "GET", "https://acme-corp.com/",
                    resp_headers={"Set-Cookie": "_ga=; Max-Age=0; Path=/"},
                ),
            ]},
            "cookies": [
                {"name": "_fbp", "domain": "acme-corp.com", "expires_days": 0},
            ],
        },
    }
    assert analyze_consent_flow(deletion_trap) == []

    # Cookieless ping + CMP host + essential cookies only in pre_consent.
    ping_trap = {
        "site_domain": "acme-corp.com",
        "pre_consent": {
            "log": {"entries": [
                har_entry("GET", "https://consent.cookiebot.com/uc.js"),
                har_entry("GET", "https://cdn.onetrust.com/consent/abc.json"),
                har_entry(
                    "GET",
                    "https://www.google-analytics.com/g/collect?v=2&gcs=G100",
                ),
            ]},
            "cookies": [
                {"name": "CookieConsent", "domain": "acme-corp.com", "value": "x"},
                {"name": "aws-waf-token", "domain": "acme-corp.com", "value": "y"},
                {"name": "csrftoken", "domain": "acme-corp.com", "value": "z"},
            ],
        },
    }
    assert analyze_consent_flow(ping_trap) == []

    # Ordinary non-capture privacy data emits zero consent-flow findings.
    assert analyze_consent_flow({"records": f"email = {EMAIL}\n"}) == []
    assert analyze_consent_flow("<html><body>Hello</body></html>") == []


def test_accept_reject_asymmetry_and_decision_without_update():
    from app.privacy import analyze_consent_flow

    asym = {
        "pre_consent": {
            "banner": {
                "shown": True,
                "accept_button_present": True,
                "reject_button_present": True,
                "accept_clicks": 1,
                "reject_clicks": 2,
                "accept_layer": 1,
                "reject_layer": 2,
            },
            "consent_events": [
                {"type": "banner_shown", "ts": 10},
                {"type": "user_reject", "ts": 200},
                # No consent_update follows decision.
            ],
        }
    }
    got = kinds(analyze_consent_flow(asym))
    assert "privacy-consent-accept-reject-asymmetry" in got
    assert "privacy-consent-event-before-decision" in got

    sym = {
        "pre_consent": {
            "banner": {
                "shown": True,
                "accept_button_present": True,
                "reject_button_present": True,
                "accept_clicks": 1,
                "reject_clicks": 1,
                "accept_layer": 1,
                "reject_layer": 1,
            },
            "consent_events": [
                {"type": "banner_shown", "ts": 10},
                {"type": "user_reject", "ts": 200},
                {"type": "consent_update", "state": "denied", "ts": 210},
            ],
        }
    }
    assert analyze_consent_flow(sym) == []


def test_partial_consent_respects_accepted_analytics():
    from app.privacy import analyze_consent_flow

    analytics_only = {
        "site_domain": "acme-corp.com",
        "post_customize": {
            "accepted_categories": ["necessary", "analytics"],
            "denied_categories": ["advertising"],
            "log": {"entries": [
                har_entry("GET", "https://cdn.amplitude.com/libs/amplitude.js"),
            ]},
            "cookies": [
                {"name": "amp_abc", "domain": "acme-corp.com", "max_age": 3600},
            ],
        },
    }
    assert analyze_consent_flow(analytics_only) == []

    ad_fired = {
        "site_domain": "acme-corp.com",
        "post_customize": {
            "accepted_categories": ["necessary", "analytics"],
            "denied_categories": ["advertising"],
            "log": {"entries": [
                har_entry("GET", "https://analytics.tiktok.com/i18n/pixel/events.js"),
            ]},
        },
    }
    assert "privacy-consent-partial-ignored" in kinds(analyze_consent_flow(ad_fired))


def test_consent_flow_summary_and_analyze_privacy_wiring():
    from app.privacy import analyze_privacy

    res = analyze_privacy(BAD_FLOW)
    got = kinds(res.findings)
    assert "privacy-pre-consent-tracker-request" in got
    assert "privacy-post-reject-tracker-continues" in got
    assert "privacy-gpc-ignored-in-capture" in got

    cf = res.summary.get("consent_flow")
    assert isinstance(cf, dict)
    assert set(cf["phases_observed"]) >= {
        "pre_consent", "post_reject", "post_accept", "withdrawn", "gpc",
        "revisit", "post_customize",
    }
    assert cf["pre_consent_trackers"] >= 2
    assert cf["post_reject_continuing_trackers"] >= 1
    assert cf["gpc_ignored"] is True
    # No raw secrets in summary.
    summary_blob = json.dumps(res.summary)
    for secret in (EMAIL, PHONE, SSN, COOKIE_SECRET, FBP_SECRET,
                   BAD_PRE_CONSENT_GRANTED_TCF):
        assert secret not in summary_blob


def test_multi_file_capture_directory_and_cli(tmp_path):
    from app.cli import run_cli
    from app.privacy import analyze_privacy_paths

    cap_dir = tmp_path / "captures"
    cap_dir.mkdir()
    (cap_dir / "pre_consent.har.json").write_text(
        json.dumps(make_har([
            har_entry(
                "POST",
                f"https://www.google-analytics.com/g/collect?email={EMAIL}",
                resp_headers={
                    "Set-Cookie": f"_ga={COOKIE_SECRET}; Path=/; Secure"
                },
            ),
        ])),
        encoding="utf-8",
    )
    (cap_dir / "post_reject.har.json").write_text(
        json.dumps(make_har([
            har_entry(
                "POST",
                "https://www.google-analytics.com/g/collect?tid=G-123",
                resp_headers={
                    "Set-Cookie": f"_ga={COOKIE_SECRET}; Path=/; Secure"
                },
            ),
        ])),
        encoding="utf-8",
    )
    (cap_dir / "gpc.json").write_text(
        json.dumps({
            "log": {"entries": [
                har_entry("GET", "https://doubleclick.net/pixel",
                          req_headers={"Sec-GPC": "1"}),
            ]},
            "consent_state": {"ad_user_data": "granted"},
        }),
        encoding="utf-8",
    )

    result = analyze_privacy_paths([str(cap_dir)])
    got = kinds(result.findings)
    assert {
        "privacy-pre-consent-tracker-request",
        "privacy-pre-consent-tracking-cookie",
        "privacy-pre-consent-pii-egress",
        "privacy-post-reject-tracker-continues",
        "privacy-post-reject-cookie-persists",
        "privacy-gpc-ignored-in-capture",
    } <= got
    assert EMAIL not in json.dumps(result.to_dict())
    assert COOKIE_SECRET not in json.dumps(result.to_dict())

    out = tmp_path / "report.json"
    rc = run_cli(["--privacy", str(cap_dir), "--json", str(out), "--quiet"])
    assert rc == 2
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["privacy"]["summary"]["consent_flow"]["pre_consent_trackers"] >= 1
    assert COOKIE_SECRET not in out.read_text(encoding="utf-8")


def test_catalog_registers_wave4_privacy_consent_checks():
    from app.check_catalog import get, list_checks
    from app.privacy import CONSENT_FLOW_CHECK_IDS

    catalog_ids = {c.id for c in list_checks("privacy")}
    for cid in CONSENT_FLOW_CHECK_IDS:
        assert cid in catalog_ids, f"missing catalog entry: {cid}"
        defn = get(cid)
        assert defn.lane == "privacy"
        assert defn.tier_ceiling == "observed"


def test_malformed_and_bounded_inputs_never_raise():
    from app.privacy import analyze_consent_flow, analyze_pre_consent_differential

    for junk in (None, 123, [], {}, {"pre_consent": "not-a-dict"},
                 {"pre_consent": {"log": {"entries": "bad"}}},
                 {"pre_consent": {"consent_events": [None, 42, {"type": "x"}]}}):
        assert isinstance(analyze_consent_flow(junk), list)
        assert isinstance(analyze_pre_consent_differential(junk), list)

    # Bounded huge capture list must not hang or blow memory.
    huge = {
        "pre_consent": {
            "log": {"entries": [
                har_entry("GET", f"https://www.google-analytics.com/g/collect?i={i}")
                for i in range(5000)
            ]}
        }
    }
    res = analyze_consent_flow(huge)
    assert len(res) <= 100
    assert "privacy-pre-consent-tracker-request" in kinds(res)


def test_universal_input_runs_consent_flow(tmp_path):
    from app.models import RipperSettings
    from app.universal import run_universal_lanes

    p = tmp_path / "u.json"
    p.write_text(json.dumps({"privacy": BAD_FLOW}), encoding="utf-8")
    out = run_universal_lanes(RipperSettings(
        url="", mode="audit", universal_input_file=str(p)))
    privacy_scans = [r for r in out["scan_results"]
                     if r.scanner_name == "privacy"]
    assert privacy_scans
    assert "privacy-post-reject-tracker-continues" in kinds(
        privacy_scans[0].findings)
