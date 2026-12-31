"""Wave14: redirect slash-strip compensation + WHATWG proof.

Generic filter classes (clean-room fixtures, local only):
- Server strips ONE leading "/" then reflects the rest as Location:
  "//evil.com" becomes internal "/evil.com", but "///evil.com"
  compensates and leaves "//evil.com" (browser authority).
- Server requires a leading "/", strips it, then prefixes its
  origin with no separator: "@evil.com" is rejected, "/@evil.com"
  becomes "http://origin@evil.com" (userinfo host flip).
- Blocklist filters reject "//", backslash and ":" but pass a tab
  between slashes; WHATWG URL parsing removes ASCII tab/LF/CR
  anywhere, so "/<TAB>/evil.com" navigates to evil.com. Leading
  C0 controls are likewise stripped by browsers.
- Scheme-colon form "https:evil.com" (no slashes) navigates
  cross-origin when the page scheme differs, but is a relative
  path when the scheme matches the page. Proof must be
  base-scheme aware or it false-positives on same-scheme echoes.
- Origin + "/" + input (one leading slash stripped) never leaves
  the origin in a browser, however many slashes/backslashes/@
  the input carries: that shape is a secure control and must
  stay silent (no VERIFIED/LIKELY proof from path content).
"""
from __future__ import annotations

import http.server
import threading
from urllib.parse import parse_qs, urlparse

from app.models import Finding, RipperSettings, Severity


def _serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def test_browser_redirect_host_whatwg_edges():
    from app.validation.redirect import browser_redirect_host
    # Extra slashes are skipped by WHATWG special-scheme parsing.
    assert browser_redirect_host("///evil.com") == "evil.com"
    assert browser_redirect_host("////evil.com/x") == "evil.com"
    assert browser_redirect_host("https:///evil.com") == "evil.com"
    assert browser_redirect_host("https:////evil.com") == "evil.com"
    # Tab/LF/CR removed anywhere, leading C0/space stripped.
    assert browser_redirect_host("/\t/evil.com") == "evil.com"
    assert browser_redirect_host("\x01//evil.com") == "evil.com"
    assert browser_redirect_host("https:/\t/evil.com") == "evil.com"
    # Percent-encoded host bytes decode before comparison.
    assert browser_redirect_host("//evil%2ecom") == "evil.com"
    assert browser_redirect_host("//%65vil.com") == "evil.com"
    # Scheme-colon: cross-scheme leaves, same-scheme is a path.
    assert browser_redirect_host(
        "https:evil.com", base_scheme="http") == "evil.com"
    assert browser_redirect_host(
        "https:/evil.com", base_scheme="http") == "evil.com"
    assert browser_redirect_host(
        "https:evil.com", base_scheme="https") == ""
    assert browser_redirect_host(
        "http:evil.com", base_scheme="http") == ""
    assert browser_redirect_host(
        "http:evil.com", base_scheme="https") == "evil.com"
    # Origin + "/" + anything stays on the origin.
    assert browser_redirect_host(
        "http://127.0.0.1:18091/\\/evil.com") == "127.0.0.1"
    assert browser_redirect_host(
        "http://127.0.0.1:18091/@evil.com") == "127.0.0.1"
    assert browser_redirect_host(
        "http://127.0.0.1:18091///evil.com") == "127.0.0.1"
    assert browser_redirect_host(
        "http://127.0.0.1:18091/https://evil.com") == "127.0.0.1"


class _RedirectFixture(http.server.BaseHTTPRequestHandler):
    """One path per filter class; /redir-origin-slash is secure."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        target = (qs.get("returnTo") or ["/"])[0]
        host = self.headers.get("Host", "127.0.0.1")
        path = parsed.path
        if path == "/redir-strip-one":
            # Strips one leading slash, reflects the rest verbatim.
            location = target[1:] if target.startswith("/") else target
        elif path == "/redir-require-slash-prefix":
            # Requires "/", strips it, prefixes origin (no separator).
            if not target.startswith("/"):
                self.send_response(403)
                self.end_headers()
                return
            location = f"http://{host}{target[1:]}"
        elif path == "/redir-blocklist":
            if "//" in target or "\\" in target or ":" in target:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"blocked")
                return
            location = target
        elif path == "/redir-same-scheme-echo":
            # Only same-scheme colon form is reflected; a browser
            # on this http origin treats it as a relative path.
            if not (target.startswith("http:")
                    and not target.startswith("http://")):
                self.send_response(403)
                self.end_headers()
                return
            location = target
        elif path == "/redir-origin-slash":
            # Secure shape: origin + "/" + input, one leading
            # slash stripped. Browser never leaves the origin.
            stripped = target[1:] if target.startswith("/") else target
            location = f"http://{host}/{stripped}"
        else:  # /redir-secure allowlist
            if target != "/":
                self.send_response(403)
                self.end_headers()
                return
            location = "/"
        self.send_response(302)
        # http.server cannot emit raw C0/tab reliably in headers
        # on every platform; tab is legal obs-text-free HTAB.
        self.send_header("Location", location)
        self.end_headers()


def _finding(base, path, payload):
    return Finding(
        severity=Severity.MEDIUM, category="vulns",
        title=f"Open Redirect: returnTo @ {path}",
        description="candidate", evidence=f"Payload: {payload}",
        url=f"{base}{path}?returnTo={payload}",
        confidence="LIKELY",
        metadata={"vuln_type": "Open Redirect",
                  "parameter": "returnTo", "payload": payload,
                  "method": "GET"})


def test_redirect_validator_slash_strip_family_and_controls():
    from app.validation.engine import ValidationEngine
    srv, base = _serve(_RedirectFixture)
    try:
        engine = ValidationEngine(RipperSettings(url=base))
        for path, payload in (
                ("/redir-strip-one", "///evil.com"),
                ("/redir-require-slash-prefix", "/@evil.com"),
                ("/redir-blocklist", "/\t/evil.com")):
            finding = _finding(base, path, payload)
            engine.validate_finding(finding)
            assert finding.confidence == "VERIFIED", (
                path, finding.metadata)
        # Secure controls must stay silent: origin-slash prefix
        # (path content is not proof), same-scheme colon echo,
        # and the allowlist.
        for path, payload in (
                ("/redir-origin-slash", "\\/evil.com"),
                ("/redir-same-scheme-echo", "http:evil.com"),
                ("/redir-secure", "///evil.com")):
            finding = _finding(base, path, payload)
            engine.validate_finding(finding)
            assert finding.confidence != "VERIFIED", (
                path, finding.metadata)
    finally:
        srv.shutdown()


def test_redirect_scanner_payloads_cover_slash_strip_family():
    from app.scanners.vulns import _REDIRECT_PAYLOADS
    assert "///evil.com" in _REDIRECT_PAYLOADS
    assert "/@evil.com" in _REDIRECT_PAYLOADS
    assert "/\t/evil.com" in _REDIRECT_PAYLOADS
    assert "https:evil.com" in _REDIRECT_PAYLOADS
    assert "http:evil.com" in _REDIRECT_PAYLOADS
