"""Wave48: base-path scope containment + Altoro-exposed generic gaps.

A directory-like target path (http://host/app/) declares a mount;
synthesized probes rebase under it and discovered surface outside it
is out of scope.  Entry-point seeds (/login, /xss) and root targets
keep origin scope.  Plus: shallow webapp-relative LFI payload,
DOM open-redirect taint check, JS sink dedup to one per file.
"""
from app.models import FileResult, RipReport, RipperSettings
from app.scope_path import (
    contained_probe_url,
    path_in_scope,
    rebase_probe_url,
    scope_prefix_for_url,
    scope_prefixes,
    scope_prefixes_for_urls,
)


def _settings(url, **kw):
    return RipperSettings(url=url, **kw)


# -- prefix derivation ----------------------------------------------------

def test_directory_path_declares_prefix():
    assert scope_prefix_for_url("http://h/app/") == "/app"
    # Deep directory seed page inside an app, not a mount.
    assert scope_prefix_for_url("http://h/lab/sql/") == ""


def test_entry_point_and_root_declare_no_prefix():
    assert scope_prefix_for_url("http://h/app") == ""
    assert scope_prefix_for_url("http://h/login") == ""
    assert scope_prefix_for_url("http://h/") == ""
    assert scope_prefix_for_url("http://h") == ""
    assert scope_prefix_for_url("http://h/#/route") == ""


def test_mixed_targets_disable_containment():
    assert scope_prefixes_for_urls(
        ["http://h/app/", "http://h/other/"]) == ["/app", "/other"]
    # One entry-point/root seed means origin scope.
    assert scope_prefixes_for_urls(["http://h/app/", "http://h/xss"]) == []
    assert scope_prefixes_for_urls(["http://h/app/", "http://h/"]) == []
    assert scope_prefixes_for_urls([]) == []


def test_opt_outs_disable_containment():
    assert scope_prefixes(_settings("http://h/app/")) == ["/app"]
    assert scope_prefixes(_settings(
        "http://h/app/", scope_path_containment=False)) == []
    assert scope_prefixes(_settings(
        "http://h/app/", include_external=True)) == []


def test_path_in_scope_segment_boundary():
    assert path_in_scope("/app", ["/app"])
    assert path_in_scope("/app/login.jsp", ["/app"])
    assert not path_in_scope("/app2/login", ["/app"])
    assert not path_in_scope("/", ["/app"])
    assert not path_in_scope("/manager/html", ["/app"])
    assert path_in_scope("/anything", [])


def test_rebase_probe_url():
    assert rebase_probe_url(
        "http://h", "/manager/html", "/app") == "http://h/app/manager/html"
    assert rebase_probe_url(
        "http://h", "/app/already", "/app") == "http://h/app/already"
    assert rebase_probe_url(
        "http://h", "/examples/x.jsp?guess=5", "/app"
    ) == "http://h/app/examples/x.jsp?guess=5"
    assert rebase_probe_url("http://h", "/manager/html", "") == \
        "http://h/manager/html"
    s = _settings("http://h/app/")
    assert contained_probe_url(s, "http://h", "/.env") == "http://h/app/.env"
    s2 = _settings("http://h/login")
    assert contained_probe_url(s2, "http://h", "/.env") == "http://h/.env"


# -- scanner wiring --------------------------------------------------------

def test_endpoint_scope_check_contains_root_paths():
    from app.scanners.endpoints import EndpointScanner
    s = _settings("http://127.0.0.1:9/app/")
    sc = EndpointScanner(RipReport(url=s.url), s)
    assert sc._is_in_scope_url("http://127.0.0.1:9/app/api/x")
    assert not sc._is_in_scope_url("http://127.0.0.1:9/api/x")
    assert not sc._is_in_scope_url("/pet/addPet")
    assert sc._is_in_scope_url("/app/pet/addPet")
    assert sc._is_in_scope_url("relative/path")


def test_endpoint_scope_check_entry_point_seed_unchanged():
    from app.scanners.endpoints import EndpointScanner
    s = _settings("http://127.0.0.1:9/xss")
    sc = EndpointScanner(RipReport(url=s.url), s)
    assert sc._is_in_scope_url("http://127.0.0.1:9/lab1")
    assert sc._is_in_scope_url("/anything")


def test_ripper_page_and_asset_containment():
    from app.ripper import WebRipper
    s = _settings("http://127.0.0.1:9/app/")
    ripper = WebRipper(settings=s, progress_callback=lambda e: None)
    ripper._origin = "http://127.0.0.1:9"
    assert ripper._is_page_in_scope("http://127.0.0.1:9/app/index.jsp")
    assert not ripper._is_page_in_scope("http://127.0.0.1:9/examples/")
    assert not ripper._is_asset_in_scope("http://127.0.0.1:9/static/x.js")
    assert ripper._is_asset_in_scope("http://127.0.0.1:9/app/x.js")
    # robots.txt governs the mount: origin fetch stays allowed.
    assert ripper._is_asset_in_scope("http://127.0.0.1:9/robots.txt")


def test_vuln_targets_contained():
    from app.scanners.vulns import VulnScanner

    class _SR:
        findings = []

    class _Recon:
        scan_results = [_SR()]

    s = _settings("http://127.0.0.1:9/app/")
    report = RipReport(url=s.url)
    report.files.append(FileResult(
        url="http://127.0.0.1:9/app/search.jsp?query=x",
        local_path="/nonexistent"))
    report.files.append(FileResult(
        url="http://127.0.0.1:9/examples/numguess.jsp?guess=5",
        local_path="/nonexistent"))
    targets = VulnScanner(report, s, recon=_Recon())._collect_targets()
    bases = {t["base_url"] for t in targets}
    assert "http://127.0.0.1:9/app/search.jsp" in bases
    assert not any("/examples/" in b for b in bases)


# -- generic gaps Altoro exposed ------------------------------------------

def test_lfi_shallow_webapp_payload_before_deep():
    from app.scanners.vulns import _LFI_PAYLOADS
    payloads = [p for p, _ in _LFI_PAYLOADS]
    assert "../WEB-INF/web.xml" in payloads
    assert payloads.index("../WEB-INF/web.xml") < \
        payloads.index("../../WEB-INF/web.xml")


def test_dom_redirect_evidence():
    from app.scanners.vulns import VulnScanner
    body = (
        '<script>function go(){var i=document.URL.indexOf("url=")+4;'
        'var d=document.URL.substring(i);'
        'window.opener.location.href=d;}</script>')
    assert VulnScanner._dom_redirect_evidence(body, "url")
    # No tie to this parameter: silent.
    assert not VulnScanner._dom_redirect_evidence(body, "next")
    # Sink without URL source: silent.
    assert not VulnScanner._dom_redirect_evidence(
        '<script>location.href = "/home";</script>', "url")
    # URLSearchParams form.
    body2 = ("<script>const u=new URLSearchParams(location.search)"
             ".get('return'); location.replace(u);</script>")
    assert VulnScanner._dom_redirect_evidence(body2, "return")


def test_js_sink_dedup_one_per_file(tmp_path):
    from app.scanners.javascript import JavaScriptScanner
    js = tmp_path / "bundle.js"
    js.write_text(
        ";".join(f"el{i}.innerHTML=userInput{i}" for i in range(10)),
        encoding="utf-8")
    report = RipReport(url="http://127.0.0.1/")
    report.files.append(FileResult(
        url="http://127.0.0.1/bundle.js", local_path=str(js)))
    res = JavaScriptScanner(
        report, _settings("http://127.0.0.1/")).scan()
    inner = [f for f in res.findings if f.title == "innerHTML assignment"]
    assert len(inner) == 1
    assert inner[0].metadata.get("occurrences", 0) >= 10
