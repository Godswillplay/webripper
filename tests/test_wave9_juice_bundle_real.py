"""Wave9 JUICE-BUNDLE: extractor vs a real minified Angular bundle.

Shapes copied from the shape (not the code) of the packaged
juice-shop 20.5.0 rolldown bundle: backtick literals everywhere,
``this.host`` service bases, minified single-letter locals reused by
every method/class (``let r=this.host+`/walletExploitAddress``` then
unrelated ``this._config=r`` constructor params), template-literal
fragments as concat operands, vendor regex-alphabet string literals,
and an index referencing many modulepreload/script bundles plus
lazy component chunks (total JS > the old 12-fetch budget).
All servers bind 127.0.0.1.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest

from app.bundle_discovery import analyze_bundle
from app.models import FileResult, RipperSettings, RipReport
from app.scanners.endpoints import EndpointScanner

# Minified-ish main bundle. The wallet service is FIRST, so its
# ``let r=...`` local is the nearest preceding ``r`` for every later
# class -- exactly how the real bundle poisoned placeholders into
# /api/Addresss//rest/web3/walletExploitAddress.
MAIN_BUNDLE = r"""
var routes=[{path:`search`,component:S},{path:`score-board`,component:B},
{path:`address/edit/:addressId`,component:A}];
class Wallet{constructor(e){this.http=e;this.hostServer=env.hostServer;
this.host=this.hostServer+`/rest/web3`}
send(t){let r=this.host+`/walletExploitAddress`,n={walletAddress:t};
return this.http.post(r,n)}
check(){let t=this.host+`/walletExploitAddress`;
return this.http.get(t)}}
class Address{http=inject(Http);hostServer=env.hostServer;
host=this.hostServer+`/api/Addresss`;
find(t){return this.http.get(this.host+`/`,{params:t})}
get(t){return this.http.get(`${this.host}/${t}`)}
del(t){return this.http.delete(`${this.host}/${t}`)}}
class Admin{constructor(e){this.http=e;this.hostServer=env.hostServer;
this.host=this.hostServer+`/rest/admin`}
version(){return this.http.get(this.host+`/application-version`)}}
class Overlay{constructor(t,e,n,r){this._config=r;this.value=r;
this._platform=t}}
class Session{constructor(e){this.http=e;this.hostServer=env.hostServer}
whoami(e){let t=e?`?fields=${e.join(`,`)}`:``;
return this.http.get(this.hostServer+`/rest/user/whoami`+t)}}
class Order{open(){let t=`${this.basketService.hostServer}/ftp/order_${this.orderId}.pdf`;
window.open(t,`_blank`)}}
const vendor=["/20","/40","/g,`","/UO~O$^/VO$","/assets/i18n/"];
function tpl(t){return `/${t}`}
const lazy=()=>import(`./coding-challenge-page.component-XYZ.js`);
"""

INDEX = """<html><head><title>shop</title>
<link rel="modulepreload" href="rolldown-runtime-AAA.js">
<link rel="modulepreload" href="chunk-111.js">
<link rel="modulepreload" href="chunk-222.js">
<link rel="modulepreload" href="chunk-333.js">
</head><body><app-root></app-root>
<script src="polyfills.js" type="module"></script>
<script src="scripts.js" defer></script>
<script src="main.js" type="module"></script>
</body></html>"""

_LAZY = ["hacking-instructor-AAA.js", "confetti-BBB.js",
         "faucet.module-CCC.js", "wallet-web3.module-DDD.js",
         "web3-sandbox.module-EEE.js",
         "coding-challenge-page.component-XYZ.js",
         "recycle.component-FFF.js", "about.component-GGG.js"]

MAIN_WITH_CHUNKS = MAIN_BUNDLE + "\n" + "\n".join(
    f"const l{i}=()=>import(`./{name}`);"
    for i, name in enumerate(_LAZY)) + r"""
class Snippets{constructor(e){this.http=e;this.hostServer=env.hostServer}
verdict(t){return this.http.post(this.hostServer+`/snippets/verdict`,t)}}
"""

FILES = {
    "/": (INDEX, "text/html"),
    "/main.js": (MAIN_WITH_CHUNKS, "text/javascript"),
    "/coding-challenge-page.component-XYZ.js": (
        "class C{constructor(e){this.http=e;"
        "this.hostServer=env.hostServer}"
        "fix(t){return this.http.get("
        "this.hostServer+`/snippets/fixes/${t}`)}}",
        "text/javascript"),
}
for _name in _LAZY + ["rolldown-runtime-AAA.js", "chunk-111.js",
                      "chunk-222.js", "chunk-333.js",
                      "polyfills.js", "scripts.js"]:
    FILES.setdefault("/" + _name, ("/* chunk */ var v=1;",
                                   "text/javascript"))


class _Handler(BaseHTTPRequestHandler):
    hits = None

    def log_message(self, *a):
        pass

    def do_GET(self):
        p = urlparse(self.path).path
        if self.hits is not None:
            self.hits[p] = self.hits.get(p, 0) + 1
        body, ctype = FILES.get(p, (INDEX, "text/html"))
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture()
def server():
    _Handler.hits = {}
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_minified_locals_do_not_poison_placeholders():
    surface = analyze_bundle(MAIN_BUNDLE, source="main.js")
    calls = {(c["method"], c["path"]) for c in surface.api_calls}
    # Minified param ``t`` is an id placeholder, not a constant.
    assert ("GET", "/api/Addresss/{id}") in calls, calls
    assert ("DELETE", "/api/Addresss/{id}") in calls, calls
    assert ("GET", "/api/Addresss/") in calls, calls
    # The one real wallet call survives; it must not leak elsewhere.
    assert ("POST", "/rest/web3/walletExploitAddress") in calls, calls
    leaked = [p for _m, p in calls
              if "walletExploitAddress" in p
              and p != "/rest/web3/walletExploitAddress"]
    assert not leaked, calls
    assert not any("//" in p for _m, p in calls), calls
    # Query-string local glued to the path is not part of the path.
    assert ("GET", "/rest/user/whoami") in calls, calls
    assert "/search" in surface.routes
    assert "/address/edit/:addressId" in surface.routes


def test_minified_paths_have_no_vendor_garbage_or_fragments():
    surface = analyze_bundle(MAIN_BUNDLE, source="main.js")
    for garbage in ("/20", "/40", "/g,`", "/UO~O$^/VO$",
                    "/assets/i18n/", "/{id}", "/application-version"):
        assert garbage not in surface.paths, (garbage, surface.paths)
    assert not any("walletExploitAddress" in p
                   and p != "/rest/web3/walletExploitAddress"
                   for p in surface.paths), surface.paths
    # ftp/order_${orderId}.pdf hints at the directory only.
    assert surface.well_known_candidates == ["/ftp/"], \
        surface.well_known_candidates


def test_lazy_chunks_beyond_index_scripts_are_fetched(server, tmp_path):
    index = tmp_path / "index.html"
    index.write_text(INDEX)
    report = RipReport(url=server + "/", files=[FileResult(
        url=server + "/", status=200, local_path=str(index),
        content_type="text/html")])
    result = EndpointScanner(
        report, RipperSettings(url=server + "/", authorized=True),
        fetch_discovered=True).scan()
    titles = {f.title for f in result.findings
              if f.category == "endpoints"}
    # 7 index scripts + 8 lazy chunks: the coding-challenge chunk
    # (6th lazy ref) must still be reached within budget.
    assert _Handler.hits.get(
        "/coding-challenge-page.component-XYZ.js", 0) >= 1, _Handler.hits
    assert "/snippets/fixes/{id}" in titles, sorted(titles)
