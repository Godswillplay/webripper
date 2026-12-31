"""Wave12 JUICE: live cold wall-time follow-up.

Wave12 uncontended-ish live cold (real bundle, e1766ef): 277.9s scan,
551 findings/14 VERIFIED, 13/118 challenges, 2,711 phase requests.
Scanner phases sum to 177.6s; ~100s sits in validation/reporting and
endpoints spent 32.3s on 55 requests (bundle extraction CPU).

Profile (offline, downloaded bundles): _JS_WRAPPER_DEF finditer over
the 27 JS files took 5.0s of the ~10.4s extraction pass because the
alternation is tried at every character position. Anchoring it to a
non-identifier boundary gave identical matches on that corpus at
1.2s. The validator also capped loopback concurrency at 8 while
active probing already uses 12 on loopback.
"""
from __future__ import annotations

from app.models import RipperSettings


def test_wrapper_def_not_matched_inside_identifier():
    from app.scanners.endpoints import extract_js_wrappers
    # 'xconst' is not a declaration; the wrapper inside it must not
    # be extracted (pre-fix the regex matched 'const' mid-identifier).
    content = (
        'xconst postForm = (endpoint, payload) => '
        'fetch(endpoint, {method: "POST", body: JSON.stringify(payload)});'
    )
    assert extract_js_wrappers(content) == {}


def test_wrapper_def_still_extracts_real_wrappers():
    from app.scanners.endpoints import extract_js_wrappers
    content = (
        'const postForm = (endpoint, payload) => '
        'fetch(endpoint, {method: "POST", body: JSON.stringify(payload)});'
        'function loadThing(id) { return fetch("/api/things/" + id); }'
        'api.loadUser = function(id) { return fetch("/api/users/" + id); };'
    )
    wrappers = extract_js_wrappers(content)
    assert "postForm" in wrappers
    assert wrappers["postForm"]["method"] == "POST"


def test_validator_concurrency_loopback_matches_probe_cap():
    from app.validation.engine import validator_concurrency
    settings = RipperSettings(url="http://127.0.0.1:13011")
    assert validator_concurrency(settings, settings.url) == 12


def test_validator_concurrency_remote_stays_sequential():
    from app.validation.engine import validator_concurrency
    settings = RipperSettings(url="https://example.com")
    assert validator_concurrency(settings, settings.url) == 1


def test_validator_concurrency_delay_forces_sequential():
    from app.validation.engine import validator_concurrency
    settings = RipperSettings(url="http://127.0.0.1:13011", delay=0.5)
    assert validator_concurrency(settings, settings.url) == 1
