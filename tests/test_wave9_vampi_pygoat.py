"""Wave9 VAmPI/PyGoat lane.

1. Seeded+auth parity: an operator who supplied BOTH test identities and
   enabled an auth-consuming lane (the seeded benchmark mode) must get
   the same auth-flow proofs (book-secret BOLA, registration mass
   assignment, templated-path SQLi) as cold --authorized, without
   needing the extra flag. Operator identities are never overwritten.
   A lone identity, or no auth lane, still does not authorize the
   state-changing proofs.

2. Lab-manager routing: start-lab flows return per-lab hostnames under
   ``*.localhost`` (Traefik Host routing). Browsers resolve those to
   loopback (RFC 6761); system DNS may not -- here it wildcard-resolves
   to a non-loopback address, which would send the manager session
   cookie off-box. The scanner must pin localhost names to loopback
   when connecting, preserving the Host header for routing.

Synthetic clean-room local fixtures only (127.0.0.1 ephemeral ports).
"""
from __future__ import annotations

import asyncio
import http.server
import json
import threading
import urllib.parse

import pytest

from app.models import FileResult, ReconReport, RipReport, RipperSettings
from app.scanners.auth_flow import AuthFlowScanner
from app.scanners.endpoints import EndpointScanner
from app.scanners.vulns import VulnScanner

from tests.test_wave8_vampi import _State, _handler, _recon


@pytest.fixture()
def api():
    state = _State()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield state, f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _seeded_settings(base: str, **kw) -> RipperSettings:
    """Seeded+auth benchmark shape: tokens + auth lanes, no --authorized."""
    s = RipperSettings(
        url=base, authorized=False, scan_bola=True,
        scan_api_security=True, scan_business_logic=True,
        auth_token="tok-seed_a",
        identity_a_token="tok-seed_a", identity_b_token="tok-seed_b")
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def _seed_users(state: _State) -> None:
    for name in ("seed_a", "seed_b"):
        state.users[name] = {"password": "BenchPass1",
                             "email": f"{name}@x.local", "admin": False}


def test_seeded_identity_pair_gets_auth_flow_proofs(api):
    state, base = api
    _seed_users(state)
    s = _seeded_settings(base)
    result = AuthFlowScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    verified = [f for f in result.findings if f.confidence == "VERIFIED"]
    kinds = " | ".join(f.title for f in verified)
    assert "SQL" in kinds, kinds
    assert "BOLA" in kinds or "Broken Object" in kinds, kinds
    assert "Mass assignment" in kinds, kinds
    # Operator-supplied identities untouched; their accounts intact.
    assert s.identity_a_token == "tok-seed_a"
    assert s.identity_b_token == "tok-seed_b"
    assert state.users["seed_a"]["admin"] is False
    assert state.users["seed_b"]["admin"] is False


def test_lone_identity_does_not_authorize_auth_flow(api):
    state, base = api
    _seed_users(state)
    s = _seeded_settings(base, identity_b_token="")
    result = AuthFlowScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    assert result.findings == []
    # No disposable registration happened.
    assert set(state.users) == {"seed_a", "seed_b"}


def test_identity_pair_without_auth_lane_does_not_authorize(api):
    state, base = api
    _seed_users(state)
    s = _seeded_settings(base, scan_bola=False, scan_api_security=False,
                         scan_business_logic=False)
    result = AuthFlowScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    assert result.findings == []
    assert set(state.users) == {"seed_a", "seed_b"}


def test_same_identity_twice_does_not_authorize(api):
    state, base = api
    _seed_users(state)
    s = _seeded_settings(base, identity_b_token="tok-seed_a")
    result = AuthFlowScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    assert result.findings == []
    assert set(state.users) == {"seed_a", "seed_b"}


# ---------------------------------------------------------------------------
# *.localhost lab routing
# ---------------------------------------------------------------------------

def test_localhost_resolver_pins_loopback():
    from app.localhost_resolver import LocalhostPinningResolver

    resolver = LocalhostPinningResolver()
    for host in ("localhost", "echo-lab.localhost", "a.b.localhost"):
        addrs = asyncio.run(resolver.resolve(host, 8012, family=0))
        assert addrs, host
        assert all(a["host"] == "127.0.0.1" for a in addrs), (host, addrs)
        assert all(a["port"] == 8012 for a in addrs)
        assert all(a["hostname"] == host for a in addrs)
    asyncio.run(resolver.close())


class _LabState:
    lab_port = 0
    lab_hits = []
    mgr_hits = []


def _manager_handler():
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, body, ctype="text/html"):
            raw = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            _LabState.mgr_hits.append((path, self.headers.get("Cookie", "")))
            if path == "/xss":
                return self._send(200, """<html><head>
<script src="/static/lab_manager.js"></script></head><body>
<button onclick="launchLab('echo_lab')">Access Lab</button>
</body></html>""")
            if path == "/static/lab_manager.js":
                return self._send(200, """
async function launchLab(imageName) {
  const response = await fetch(`/challenge/start-lab/${imageName}/`);
  const data = await response.json();
  if (data.status === 'ready') window.open(data.url);
}
""", "application/javascript")
            if path == "/challenge/start-lab/echo_lab/":
                if "sessionid=ok" not in (self.headers.get("Cookie") or ""):
                    return self._send(401, json.dumps(
                        {"status": "error", "message": "auth"}),
                        "application/json")
                # Traefik-style per-lab hostname under *.localhost.
                return self._send(200, json.dumps({
                    "status": "ready",
                    "url": f"http://echo-lab.localhost:{_LabState.lab_port}/",
                }), "application/json")
            return self._send(404, "nf")

    return H


def _lab_handler():
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, body):
            raw = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            p = urllib.parse.urlparse(self.path)
            _LabState.lab_hits.append(
                (p.path, self.headers.get("Host", "")))
            if p.path == "/":
                return self._send(
                    '<html><body><a href="/lab1">lab1</a></body></html>')
            if p.path == "/lab1":
                q = urllib.parse.parse_qs(p.query).get("q", [""])[0]
                return self._send(
                    f'<html><body><form method="GET" action="/lab1">'
                    f'<input name="q" value=""></form>'
                    f"<div>{q}</div></body></html>")
            return self._send("<html><body>nf</body></html>")

    return H


@pytest.fixture()
def manager_and_lab():
    _LabState.lab_hits = []
    _LabState.mgr_hits = []
    lab = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _lab_handler())
    _LabState.lab_port = lab.server_address[1]
    mgr = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                          _manager_handler())
    for srv in (lab, mgr):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{mgr.server_address[1]}"
    lab.shutdown()
    mgr.shutdown()


def test_manager_lab_localhost_hostname_followed_and_driven(
        manager_and_lab, tmp_path):
    mgr = manager_and_lab
    page = tmp_path / "xss.html"
    page.write_text("""<html><head>
<script src="/static/lab_manager.js"></script></head><body>
<button onclick="launchLab('echo_lab')">Access Lab</button>
</body></html>""")
    report = RipReport(url=mgr + "/xss", files=[FileResult(
        url=mgr + "/xss", status=200, local_path=str(page),
        content_type="text/html")])
    settings = RipperSettings(
        url=mgr + "/xss", authorized=True,
        auth_cookie="sessionid=ok; csrftoken=mgrcsrf123")
    ep_result = EndpointScanner(
        report, settings, fetch_discovered=True).scan()
    eps = [f for f in ep_result.findings if f.category == "endpoints"]
    lab_eps = [f for f in eps
               if "echo-lab.localhost" in (f.metadata.get("full_url") or "")]
    assert lab_eps, [(f.title, f.metadata.get("full_url")) for f in eps]
    assert any("/lab1" in (f.metadata.get("full_url") or "")
               and "q" in (f.metadata.get("params") or [])
               for f in lab_eps), lab_eps
    # Lab actually reached on loopback with Host routing preserved.
    assert _LabState.lab_hits, "lab origin never contacted"
    assert all(h.startswith("echo-lab.localhost")
               for _, h in _LabState.lab_hits), _LabState.lab_hits

    recon = ReconReport(url=mgr)
    recon.scan_results.append(ep_result)
    vuln = VulnScanner(report, settings)
    vuln._recon = recon
    result = vuln.scan()
    titles = [(f.title, f.confidence) for f in result.findings]
    xss = [f for f in result.findings if f.title.startswith("XSS: q @ /lab1")]
    assert xss and xss[0].confidence == "LIKELY", titles
    # Validator replay must also reach the *.localhost lab origin
    # (urllib pinning) and upgrade to VERIFIED.
    from app.validation.xss import XSSValidator
    out = XSSValidator(settings=settings).validate(xss[0])
    assert out.confidence == "VERIFIED", out.metadata.get("validation_note")
