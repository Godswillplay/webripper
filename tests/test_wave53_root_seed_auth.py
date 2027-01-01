"""Wave 53: authenticated root-seed discovery.

Live root cause (AltoroJ): root-seeded authenticated scan reached
99/3V vs 157/6V seeded at the post-login landing page. Depth 2
visits the landing page but only records its links; the
authenticated area's pages/forms are never visited. Also, a
session supplied only as identity A never reached the crawler
(auth merge read only auth_cookie/auth_token), so that crawl ran
anonymous and the landing link never appeared at all.
"""
from app.models import RipperSettings
from app.ripper import WebRipper


def _ripper(**kw):
    settings = RipperSettings(url="http://127.0.0.1:9/app/", **kw)
    return WebRipper(settings=settings, progress_callback=lambda e: None)


def test_identity_a_cookie_feeds_crawler():
    r = _ripper(identity_a_cookie="JSESSIONID=abc")
    headers = r._merge_auth_headers({})
    assert headers["Cookie"] == "JSESSIONID=abc"


def test_auth_cookie_wins_over_identity_a():
    r = _ripper(auth_cookie="JSESSIONID=op",
                identity_a_cookie="JSESSIONID=abc")
    headers = r._merge_auth_headers({})
    assert headers["Cookie"] == "JSESSIONID=op"


def test_identity_a_token_feeds_crawler():
    r = _ripper(identity_a_token="tok123")
    headers = r._merge_auth_headers({})
    assert headers["Authorization"] == "Bearer tok123"


def test_authenticated_depth_floor():
    assert _ripper(depth=2, auth_cookie="s=1")._effective_depth() == 3
    assert _ripper(depth=2,
                   identity_a_cookie="s=1")._effective_depth() == 3
    assert _ripper(depth=2, auth_token="t")._effective_depth() == 3


def test_depth_unchanged_without_auth_or_explicit():
    assert _ripper(depth=2)._effective_depth() == 2
    assert _ripper(depth=1, auth_cookie="s=1")._effective_depth() == 1
    assert _ripper(depth=4, auth_cookie="s=1")._effective_depth() == 4
