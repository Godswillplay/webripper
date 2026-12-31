"""Wave11 JUICE: cold-scan wall-time (bundle re-analysis + concurrency).

Profile (wave10 cold, real bundle): endpoints 20s/55req, secrets ~15s,
client_discovery ~9s, vulns 86-112s/1973req at semaphore 5. The same
bundle text was re-analyzed by several scanners (analyze_bundle x2,
analyze_client_code via client_discovery + spa_catalog, js_forms over
all script texts per HTML page, wrapper extraction in discovery and
again per file). These tests pin content-hash memoization with exact
parity (incl. source relabeling + mutation isolation) and loopback-only
vulns concurrency (remote/program targets keep the conservative cap).
"""
from __future__ import annotations

import time

from app.models import RipperSettings

BUNDLE = (
    'class S{constructor(h){this.host=h+"/api/Widgets"}'
    'list(){return this.http.get(this.host+"/search?q="+term)}'
    'one(id){return this.http.get(this.host+"/"+id)}}'
    'const routes=[{path:"search",component:X},'
    '{path:"admin",children:[{path:"users",component:Y}]}];'
    'fetch("/rest/products/search?q=apple");'
    'const apiKey="AIzaSyD12345678901234567890123456789012";'
) * 40

HTML = ('<html><body><form id="loginForm">'
        '<input name="email" id="email"><input name="password" id="pw">'
        '</form><script>function go(){var d={};'
        'd.email=document.getElementById("email").value;'
        'fetch("/rest/user/login",{method:"POST",'
        'body:JSON.stringify(d)})}</script></body></html>')


def test_analyze_bundle_memoized_with_source_relabel():
    from app import bundle_discovery as bd
    before = bd.bundle_cache_stats()
    a = bd.analyze_bundle(BUNDLE, source="main.js")
    b = bd.analyze_bundle(BUNDLE, source="chunk.js")
    after = bd.bundle_cache_stats()
    assert after["hits"] > before["hits"]
    assert a.routes == b.routes and a.paths == b.paths
    assert [c["path"] for c in a.api_calls] == \
        [c["path"] for c in b.api_calls]
    assert b.source == "chunk.js"
    assert all(c["source"] == "chunk.js" for c in b.api_calls)
    # Mutation isolation: caller edits must not poison the cache.
    b.routes.append("/poisoned")
    c = bd.analyze_bundle(BUNDLE, source="chunk.js")
    assert "/poisoned" not in c.routes


def test_analyze_client_code_memoized_with_source_relabel():
    from app import client_discovery as cd
    before = cd.client_cache_stats()
    a = cd.analyze_client_code(BUNDLE, source="main.js")
    b = cd.analyze_client_code(BUNDLE, source="spa_catalog")
    after = cd.client_cache_stats()
    assert after["hits"] > before["hits"]
    assert a.routes == b.routes
    assert [c["url"] for c in a.api_calls] == \
        [c["url"] for c in b.api_calls]
    assert b.sources == ["spa_catalog"]
    assert all(c["source"] == "spa_catalog" for c in b.api_calls)
    b.routes.append("/poisoned")
    assert "/poisoned" not in \
        cd.analyze_client_code(BUNDLE, source="x").routes


def test_js_form_requests_memoized_across_pages():
    from app.scanners import js_forms
    scripts = [BUNDLE]
    before = js_forms.js_forms_cache_stats()
    a = js_forms.extract_js_form_requests(
        HTML, scripts, "http://127.0.0.1/login")
    b = js_forms.extract_js_form_requests(
        HTML, scripts, "http://127.0.0.1/other")
    after = js_forms.js_forms_cache_stats()
    assert after["hits"] > before["hits"]
    strip = lambda rs: [{k: v for k, v in r.items() if k != "page_url"}
                        for r in rs]
    assert strip(a) == strip(b)
    assert all(r["page_url"] == "http://127.0.0.1/other" for r in b)
    assert any(r["url"].endswith("/rest/user/login") for r in a)


def test_endpoint_js_extractors_memoized():
    from app.scanners import endpoints as ep
    before = ep.js_extract_cache_stats()
    w1 = ep.extract_js_wrappers(BUNDLE)
    w2 = ep.extract_js_wrappers(BUNDLE)
    r1 = ep.extract_js_requests(BUNDLE)
    r2 = ep.extract_js_requests(BUNDLE)
    after = ep.js_extract_cache_stats()
    assert after["hits"] >= before["hits"] + 2
    assert w1 == w2 and r1 == r2


def test_repeat_bundle_analysis_is_cheap():
    from app import bundle_discovery as bd
    from app import client_discovery as cd
    big = BUNDLE * 60  # ~0.5MB minified-ish
    t0 = time.perf_counter()
    bd.analyze_bundle(big, source="a.js")
    cd.analyze_client_code(big, source="a.js")
    first = time.perf_counter() - t0
    t0 = time.perf_counter()
    bd.analyze_bundle(big, source="b.js")
    cd.analyze_client_code(big, source="b.js")
    second = time.perf_counter() - t0
    assert second < max(0.05, first * 0.25)


def test_vulns_concurrency_loopback_only():
    from app.perf_cache import active_probe_concurrency
    cfg = RipperSettings(url="http://127.0.0.1:3027")
    assert active_probe_concurrency(cfg, cfg.url, default=5) == 12
    cfg = RipperSettings(url="http://localhost:3000")
    assert active_probe_concurrency(cfg, cfg.url, default=5) == 12
    cfg = RipperSettings(url="https://example.com")
    assert active_probe_concurrency(cfg, cfg.url, default=5) == 5
    # Operator delay (rate limit) wins: fully sequential.
    cfg = RipperSettings(url="http://127.0.0.1:3027", delay=0.1)
    assert active_probe_concurrency(cfg, cfg.url, default=5) == 1
    # Proxy-routed traffic keeps the conservative cap.
    cfg = RipperSettings(url="http://127.0.0.1:3027",
                         proxy="http://127.0.0.1:8080")
    assert active_probe_concurrency(cfg, cfg.url, default=5) == 5
    # Explicit worker count above default is honored, capped.
    cfg = RipperSettings(url="https://example.com", workers=64)
    # settings noise profile already caps workers at 10
    assert active_probe_concurrency(cfg, cfg.url, default=5) == 10
    cfg = RipperSettings(url="https://example.com", workers=2)
    assert active_probe_concurrency(cfg, cfg.url, default=5) == 5


def test_validator_parallel_loopback_dedup_preserved():
    import threading
    from app.models import Finding, ReconReport, ScanResult, Severity
    from app.validation.engine import ValidationEngine

    class SlowValidator:
        name = "cors"

        def __init__(self):
            self.calls = 0
            self.lock = threading.Lock()
            self._anomalies = []

        def can_validate(self, finding):
            return True

        def validate(self, finding):
            with self.lock:
                self.calls += 1
            time.sleep(0.15)
            finding.confidence = "LIKELY"
            finding.metadata["validator"] = "cors"
            return finding

    cfg = RipperSettings(url="http://127.0.0.1:3027")
    engine = ValidationEngine(settings=cfg)
    fake = SlowValidator()
    engine.validators = [fake]
    engine._canary_validator = fake
    findings = [
        Finding(severity=Severity.MEDIUM, category="cors",
                title=f"CORS {i}", description="d",
                url=f"http://127.0.0.1:3027/p{i}", evidence="*")
        for i in range(12)]
    # Exact duplicate of #0 must reuse the cached verdict, no re-probe.
    findings.append(Finding(
        severity=Severity.MEDIUM, category="cors", title="CORS 0",
        description="d", url="http://127.0.0.1:3027/p0", evidence="*"))
    recon = ReconReport(url=cfg.url)
    recon.scan_results = [ScanResult(scanner_name="cors",
                                     findings=findings)]
    t0 = time.perf_counter()
    engine.validate_report(recon)
    elapsed = time.perf_counter() - t0
    assert fake.calls == 12  # duplicate deduped (cors: per-origin key
    # would collapse all 12 same-origin titles differ, so 12 reps)
    assert all(f.confidence == "LIKELY" for f in findings)
    assert elapsed < 1.2  # sequential would be 12 * 0.15 = 1.8s
