"""Wave 27 lane B: the remaining nine CVE templates accounted for.

Wave 26 annotated 16/25 cve templates.  The last nine split three
ways, and none gets an invented range:

- range mode with vendor build schemes (Citrix build numbers,
  Exchange CU build bands, Ivanti R-trains, PAN-OS hotfix trains,
  vCenter U-trains): confirmed inside the affected bands, suppressed
  at/after the branch fix, POSSIBLE when no version is observable,
  and POSSIBLE (inconclusive, never suppressed) on trains the vendor
  never evaluated;
- disclosure mode (nginx/Tomcat/WordPress banners): the disclosed
  version is the finding, so any observed version confirms;
- unobservable mode (ServiceNow named release families): documented
  reason, always capped at POSSIBLE, never VERIFIED or suppressed.

Local fixtures only; no external scanning.
"""

from __future__ import annotations

import http.server
import socketserver
import threading

import pytest

from app.models import RipperSettings
from app.templates import (
    TemplateRunner,
    compare_versions,
    evaluate_version_check,
    load_builtin_corpus,
    parse_template_text,
    version_in_affected,
)
from app.templates.models import TemplateVersionCheck, TemplateVersionSource


# ------------------------------------------------------- unit: vendor forms

@pytest.mark.parametrize("a,b,expected", [
    ("8.0 Update 2d", "8.0U2d", 0),       # vCenter spelling alias
    ("8.0U2c", "8.0U2d", -1),
    ("7.0U3q", "7.0U3r", -1),
    ("11.1.2 hotfix 3", "11.1.2-h3", 0),   # PAN-OS spelling alias
    ("9.1R18.2", "9.1R18.4", -1),          # Ivanti R-train
    ("22.6R2.1", "22.6R2.2", -1),
    ("13.0.47.23", "13.0.47.24", -1),      # Citrix build
    ("15.2.858.5", "15.2.858.10", -1),     # Exchange CU build
])
def test_compare_vendor_forms(a, b, expected):
    assert compare_versions(a, b) == expected
    assert compare_versions(b, a) == -expected


@pytest.mark.parametrize("version,spec,expected", [
    ("7.0U3q", ">=7.0,<7.0U3r", True),     # trailing patch letter
    ("7.0U3r", ">=7.0,<7.0U3r", False),
    ("8.0U1e", ">=8.0,<8.0U1e || >=8.0U2,<8.0U2d", False),
    ("8.0U2c", ">=8.0,<8.0U1e || >=8.0U2,<8.0U2d", True),
    ("15.1.2176.12", ">=15.1,<15.1.2176.12 || >=15.1.2242,<15.1.2242.8",
     False),                                 # patched CU19, not CU20 band
    ("15.1.2242.4", ">=15.1,<15.1.2176.12 || >=15.1.2242,<15.1.2242.8",
     True),
    ("10.2.8-h2", ">=10.2.8,<10.2.8-h3", True),
    ("10.2.8-h3", ">=10.2.8,<10.2.8-h3", False),
])
def test_vendor_band_specs(version, spec, expected):
    assert version_in_affected(version, spec) is expected


def _check(mode="range", **kw):
    kw.setdefault("product", "Widget")
    kw.setdefault("sources", [TemplateVersionSource(
        type="body", regex=r"Widget ([0-9]+\.[0-9]+)")])
    return TemplateVersionCheck(mode=mode, **kw)


def test_disclosure_mode_any_version_confirms():
    check = _check(mode="disclosure")
    verdict = evaluate_version_check(check, {}, "Widget 99.9 banner")
    assert verdict.status == "confirmed" and verdict.mode == "disclosure"
    verdict = evaluate_version_check(check, {}, "Widget banner")
    assert verdict.status == "unobserved"
    assert "POSSIBLE" in verdict.reason


def test_unobservable_mode_never_confirms_or_refutes():
    check = _check(
        mode="unobservable", reason="named families, no numeric order",
        sources=[TemplateVersionSource(
            type="body", regex=r"(Zurich Patch [0-9]+)")])
    for body in ("Widget Zurich Patch 9", "Widget Zurich Patch 99",
                 "Widget sign in"):
        verdict = evaluate_version_check(check, {}, body)
        assert verdict.status == "unobservable", body
        assert "POSSIBLE" in verdict.reason
        assert "named families" in verdict.reason
    verdict = evaluate_version_check(check, {}, "Widget Zurich Patch 9")
    assert verdict.observed_version == "Zurich Patch 9"  # kept verbatim


def test_inconclusive_range_caps_not_suppresses():
    check = _check(affected=">=7.0,<7.0U3r", fixed_in="7.0U3r",
                   inconclusive="<7.0",
                   sources=[TemplateVersionSource(
                       type="body", regex=r"Widget ([0-9.]+U[0-9]+[a-z]?)")])
    assert evaluate_version_check(
        check, {}, "Widget 6.7U3").status == "inconclusive"
    assert evaluate_version_check(
        check, {}, "Widget 7.0U3q").status == "confirmed"
    assert evaluate_version_check(
        check, {}, "Widget 7.0U3r").status == "refuted"


def test_build_group_join():
    check = _check(
        affected=">=13.0,<13.0.47.24", fixed_in="13.0.47.24",
        sources=[TemplateVersionSource(
            type="body",
            regex=r"Widget (?P<version>[0-9]+\.[0-9]+) build "
                  r"(?P<build>[0-9]+\.[0-9]+)")])
    verdict = evaluate_version_check(check, {}, "Widget 13.0 build 47.23")
    assert verdict.status == "confirmed"
    assert verdict.observed_version == "13.0.47.23"
    verdict = evaluate_version_check(check, {}, "Widget 13.0 build 47.24")
    assert verdict.status == "refuted"


# ------------------------------------------------------------------- parser

_TEMPLATE = """
id: wr-test-widget
info:
  name: Widget surface
  severity: high
  tags: [cve]
http:
  - method: GET
    path:
      - "{{BaseURL}}/login"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ['Widget']
    version:
      product: Widget
      mode: MODE
      EXTRA
      extract:
        - type: body
          regex: 'Widget ([0-9]+\\.[0-9]+)'
    negative-control:
      method: GET
      path:
        - "{{BaseURL}}/wr-negative-control"
"""


def _parse(mode, extra=""):
    return parse_template_text(
        _TEMPLATE.replace("MODE", mode).replace("EXTRA", extra))


def test_parser_modes():
    tmpl = _parse("disclosure")
    assert tmpl.skip_reasons == []
    assert tmpl.requests[0].version_check.mode == "disclosure"

    tmpl = _parse("unobservable", "reason: 'named families only'")
    assert tmpl.skip_reasons == []
    check = tmpl.requests[0].version_check
    assert check.mode == "unobservable" and check.reason

    # Undocumented cap, unknown mode and range fields on a non-range
    # mode are all dropped with a recorded reason, never silent.
    for mode, extra in (("unobservable", ""),
                        ("banana", ""),
                        ("disclosure", "affected: '<2.0'")):
        tmpl = _parse(mode, extra)
        assert not tmpl.skipped
        assert tmpl.requests[0].version_check is None, (mode, extra)
        assert any("version" in r for r in tmpl.skip_reasons)

    tmpl = _parse("range", "affected: '<2.0'\n      inconclusive: '<1.0'")
    assert tmpl.requests[0].version_check.inconclusive == "<1.0"
    tmpl = _parse("range", "affected: '<2.0'\n      inconclusive: '>=x'")
    assert tmpl.requests[0].version_check is None
    assert any("inconclusive" in r for r in tmpl.skip_reasons)


# ------------------------------------------------------------------- runner

class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _run(template, path, body, headers=None):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == path:
                payload, status = body.encode(), 200
            else:
                payload, status = b"not here", 404
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = _Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        return TemplateRunner(
            settings=RipperSettings(url=base), max_requests=20,
        ).run([template], target_url=base)
    finally:
        server.shutdown()
        server.server_close()


# template id -> (probe path, confirmed, suppressed, capped)
# each case is (body, headers); capped = fingerprint matches but the
# version is unobserved / inconclusive / unobservable -> POSSIBLE.
FIXTURES = {
    "wr-cve-citrix-vpn-portal": ("/vpn/index.html",
        ("Citrix NetScaler 13.0 build 47.23 portal", {}),
        ("Citrix NetScaler 13.0 build 47.24 portal", {}),
        ("Citrix NetScaler portal", {})),
    "wr-cve-exchange-autodiscover": ("/autodiscover/autodiscover.xml",
        ("<Autodiscover><Response>ok</Response></Autodiscover>",
         {"X-OWA-Version": "15.2.858.5"}),
        ("<Autodiscover><Response>ok</Response></Autodiscover>",
         {"X-OWA-Version": "15.2.858.10"}),
        ("<Autodiscover><Response>ok</Response></Autodiscover>", {})),
    "wr-cve-ivanti-connect-secure": ("/dana-na/auth/url_default/welcome.cgi",
        ("Ivanti Connect Secure 9.1R18.2 sign in", {}),
        ("Ivanti Connect Secure 9.1R18.4 sign in", {}),
        ("Ivanti Connect Secure sign in", {})),
    "wr-cve-nginx-version": ("/",
        ("ok", {"Server": "nginx/1.24.0"}),
        None,  # disclosure: no patched state, any version confirms
        ("ok", {"Server": "nginx/"})),
    "wr-cve-panos-globalprotect": ("/global-protect/login.esp",
        ("GlobalProtect portal PAN-OS 11.1.2", {}),
        ("GlobalProtect portal PAN-OS 11.1.2-h3", {}),
        ("GlobalProtect portal", {})),
    "wr-cve-servicenow": ("/login.do",
        None,  # unobservable: never confirms
        None,  # ... and never suppresses
        ("ServiceNow Zurich Patch 9 login", {})),
    "wr-cve-tomcat-version": ("/wr-nonexistent-version-probe",
        ("Apache Tomcat/9.0.85 error page", {}),
        None,
        ("Apache Tomcat/ error page", {})),
    "wr-cve-vcenter": ("/ui/",
        ("VMware vSphere Client vCenter 8.0 Update 2c", {}),
        ("VMware vSphere Client vCenter 8.0U2d", {}),
        ("VMware vSphere Client", {})),
    "wr-cve-wordpress-readme": ("/readme.html",
        ("WordPress Version 6.5.2 readme", {}),
        None,
        ("WordPress Version readme", {})),
}

# Observed but vendor-unevaluated: capped POSSIBLE, not suppressed.
INCONCLUSIVE = {
    "wr-cve-citrix-vpn-portal": ("Citrix NetScaler 10.1.129.11 portal", {}),
    "wr-cve-exchange-autodiscover": (
        "<Autodiscover><Response>ok</Response></Autodiscover>",
        {"X-OWA-Version": "14.3.496.0"}),
    "wr-cve-ivanti-connect-secure": (
        "Ivanti Connect Secure 22.6R1.1 sign in", {}),
    "wr-cve-vcenter": ("VMware vSphere Client vCenter 6.7U3", {}),
}


def test_corpus_all_25_cve_templates_accounted():
    templates, skips = load_builtin_corpus()
    assert skips == []
    assert len(templates) == 192
    cve = [t for t in templates if t.id.startswith("wr-cve-")]
    assert len(cve) == 25
    modes = {}
    for tmpl in cve:
        checks = [r.version_check for r in tmpl.requests if r.version_check]
        assert checks, tmpl.id
        modes[tmpl.id] = checks[0].mode
    assert set(FIXTURES) <= set(modes)
    assert [tid for tid, m in modes.items() if m == "disclosure"] == [
        "wr-cve-nginx-version", "wr-cve-tomcat-version",
        "wr-cve-wordpress-readme"]
    assert [tid for tid, m in modes.items() if m == "unobservable"] == [
        "wr-cve-servicenow"]
    assert sum(1 for m in modes.values() if m == "range") == 21


def test_remaining_nine_three_ways():
    templates, _ = load_builtin_corpus()
    by_id = {t.id: t for t in templates}
    for tid, (path, confirmed, suppressed, capped) in sorted(
            FIXTURES.items()):
        template = by_id[tid]

        if confirmed is not None:
            report = _run(template, path, confirmed[0], confirmed[1])
            assert any(f.confidence == "VERIFIED"
                       and f.metadata.get("version_status") == "confirmed"
                       for f in report.findings), (
                tid, [(f.confidence, f.metadata.get("version_status"))
                      for f in report.findings])

        if suppressed is not None:
            report = _run(template, path, suppressed[0], suppressed[1])
            assert report.findings == [], tid
            assert any(s["version"]["status"] == "refuted"
                       for s in report.suppressed_matches), tid

        report = _run(template, path, capped[0], capped[1])
        assert report.findings, tid
        assert all(f.confidence == "POSSIBLE" for f in report.findings), (
            tid, [f.confidence for f in report.findings])
        expected = ("unobservable" if tid == "wr-cve-servicenow"
                    else "unobserved")
        assert all(f.metadata.get("version_status") == expected
                   for f in report.findings), tid
        assert report.suppressed_matches == [], tid


def test_inconclusive_trains_capped_not_suppressed():
    templates, _ = load_builtin_corpus()
    by_id = {t.id: t for t in templates}
    for tid, (body, headers) in sorted(INCONCLUSIVE.items()):
        path = FIXTURES[tid][0]
        report = _run(by_id[tid], path, body, headers)
        assert report.findings, tid
        assert all(f.confidence == "POSSIBLE" for f in report.findings), tid
        assert all(f.metadata.get("version_status") == "inconclusive"
                   for f in report.findings), tid
        assert report.suppressed_matches == [], tid
