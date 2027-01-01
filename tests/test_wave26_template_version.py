"""Wave 26 lane B: template version confirmation.

CVE templates are surface fingerprints; a patched product serves the
same page.  These tests pin the three-way grading: version inside the
affected range confirms (VERIFIED with a passing negative control),
version at/after fixed-in is suppressed as patched (never VERIFIED),
and no observable version stays fingerprint-only POSSIBLE.  Local
fixtures only; no external scanning.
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
    parse_version,
    version_in_affected,
)
from app.templates.models import TemplateVersionCheck, TemplateVersionSource


# ------------------------------------------------------------ unit: compare

@pytest.mark.parametrize("a,b,expected", [
    ("2.4.9", "2.4.49", -1),          # numeric, not lexical
    ("1.2", "1.2.0", 0),              # missing segment is zero
    ("v1.2.3", "1.2.3", 0),           # leading v ignored
    ("1.2.3+build5", "1.2.3", 0),     # build metadata never orders
    ("1.0-rc1", "1.0", -1),           # prerelease before release
    ("1.0-alpha", "1.0-beta", -1),
    ("11.1.2-h3", "11.1.2", 1),       # vendor hotfix after release
    ("11.1.2-h3", "11.1.3", -1),
    ("22.4R2.2", "22.4R2", 1),        # release-train marker
    ("8.0U2d", "8.0U2", 1),           # update + patch letter
    ("1.1.1q", "1.1.1p", 1),          # OpenSSL-style patch letters
    ("2023.11.3", "2023.11.4", -1),   # date-style versions
    ("2.426.2", "2.426.3", -1),
])
def test_compare_versions(a, b, expected):
    assert compare_versions(a, b) == expected
    assert compare_versions(b, a) == -expected


def test_parse_version_rejects_prose():
    for bad in ("", "hello", "version two", None, "1.2.3 " * 30):
        assert parse_version(bad) is None, bad
    assert compare_versions("banana", "1.0") is None


@pytest.mark.parametrize("version,spec,expected", [
    ("2.4.49", "==2.4.49", True),
    ("2.4.50", "==2.4.49", False),
    ("7.13.0", "<7.4.17 || >=7.5,<7.13.7", True),    # multi-branch OR
    ("7.13.7", "<7.4.17 || >=7.5,<7.13.7", False),   # branch fix refutes
    ("7.4.16", "<7.4.17 || >=7.5,<7.13.7", True),
    ("1.2.9", "1.2.x", True),
    ("1.3.0", "1.2.x", False),
    ("1.5", "1.0 - 2.0", True),
    ("2.5", "1.0..2.0", False),
    ("2.0", "1.0..2.0", True),
    ("3.0", "!=3.0", False),
    ("2.441", "<2.426.3 || >=2.427,<2.442", True),
    ("2.426.3", "<2.426.3 || >=2.427,<2.442", False),
    ("23.9.8", "<=23.9.8", True),
    ("23.9.9", ">23.9.8", True),
])
def test_version_in_affected(version, spec, expected):
    assert version_in_affected(version, spec) is expected


def test_bad_affected_spec_is_none_not_silent():
    assert version_in_affected("1.0", ">=banana") is None
    assert version_in_affected("banana", "<2.0") is None


# --------------------------------------------------------- unit: extraction

def _check(sources, affected="<2.0", fixed_in="2.0", product="Widget"):
    return TemplateVersionCheck(
        product=product, affected=affected, fixed_in=fixed_in,
        sources=sources)


def test_extract_header_body_meta_json():
    check = _check([
        TemplateVersionSource(type="header", header="X-Widget-Version"),
        TemplateVersionSource(type="body", regex=r"Widget ([0-9]+\.[0-9]+)"),
        TemplateVersionSource(type="meta", name="generator",
                              regex=r"Widget ([0-9]+\.[0-9]+)"),
        TemplateVersionSource(type="json", path="version.number"),
    ])
    verdict = evaluate_version_check(
        check, {"x-widget-version": "1.5"}, "<html>Widget 1.5</html>")
    assert verdict.status == "confirmed"
    assert {o["source"] for o in verdict.observed} == {
        "header X-Widget-Version", "body"}

    verdict = evaluate_version_check(
        check, {}, '<meta content="Widget 2.1" name="generator">')
    assert verdict.status == "refuted"
    assert "fixed-in" in verdict.reason

    verdict = evaluate_version_check(
        check, {}, '{"version": {"number": "1.9"}}')
    assert verdict.status == "confirmed"
    assert verdict.observed[0]["source"] == "json version.number"


def test_extract_named_group_and_conflict_and_unobserved():
    check = _check([
        TemplateVersionSource(
            type="body", regex=r"Widget (?P<version>[0-9]+\.[0-9]+)"),
        TemplateVersionSource(type="header", header="X-Widget"),
    ])
    verdict = evaluate_version_check(check, {"X-Widget": "2.5"},
                                     "Widget 1.5")
    assert verdict.status == "conflict"

    verdict = evaluate_version_check(check, {}, "Widget sign in")
    assert verdict.status == "unobserved"
    assert "POSSIBLE" in verdict.reason


def test_fixed_in_only_check():
    check = _check([TemplateVersionSource(type="header", header="X-W")],
                   affected="", fixed_in="3.0")
    assert evaluate_version_check(
        check, {"X-W": "2.9"}, "").status == "confirmed"
    assert evaluate_version_check(
        check, {"X-W": "3.0"}, "").status == "refuted"


# ------------------------------------------------------------------- parser

_TEMPLATE = """
id: wr-test-widget
info:
  name: Widget surface
  severity: high
  tags: [cve]
  classification:
    cve-id: CVE-2024-0001
    cwe-id: CWE-862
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
      affected: '<2.0'
      fixed-in: '2.0'
      extract:
        - type: body
          regex: 'Widget ([0-9]+\\.[0-9]+)'
        - type: header
          header: X-Widget-Version
    negative-control:
      method: GET
      path:
        - "{{BaseURL}}/wr-negative-control"
"""


def test_parser_version_block():
    tmpl = parse_template_text(_TEMPLATE)
    assert not tmpl.skipped and tmpl.skip_reasons == []
    check = tmpl.requests[0].version_check
    assert check is not None
    assert check.product == "Widget"
    assert check.affected == "<2.0" and check.fixed_in == "2.0"
    assert [s.type for s in check.sources] == ["body", "header"]


def test_parser_invalid_version_block_dropped_with_reason():
    bad = _TEMPLATE.replace("affected: '<2.0'", "affected: '>=banana'")
    tmpl = parse_template_text(bad)
    assert not tmpl.skipped  # template still runs fingerprint-only
    assert tmpl.requests[0].version_check is None
    assert any("version" in r for r in tmpl.skip_reasons)

    bad_regex = _TEMPLATE.replace(
        r"regex: 'Widget ([0-9]+\.[0-9]+)'", r"regex: '(a+)+$'")
    tmpl = parse_template_text(bad_regex)
    # Catastrophic source refused; header source keeps the check alive.
    assert tmpl.requests[0].version_check is not None
    assert [s.type for s in tmpl.requests[0].version_check.sources] == [
        "header"]
    assert any("catastrophic" in r for r in tmpl.skip_reasons)


def test_parser_top_level_version_fallback():
    text = _TEMPLATE.replace(
        "http:\n", "version:\n  product: Top\n  fixed-in: '9.9'\n"
        "  extract:\n    - type: header\n      header: X-Top\nhttp:\n")
    tmpl = parse_template_text(text)
    # Request-level block wins over the top-level fallback.
    assert tmpl.requests[0].version_check.product == "Widget"


# ------------------------------------------------------------------- runner

class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _run(template, path, body, headers=None, catchall=False):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if catchall or self.path == path:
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


def test_runner_vulnerable_version_confirms_verified():
    tmpl = parse_template_text(_TEMPLATE)
    report = _run(tmpl, "/login", "<html>Widget 1.5 sign in</html>")
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.confidence == "VERIFIED"
    assert finding.metadata["version_status"] == "confirmed"
    assert finding.metadata["version"]["observed_version"] == "1.5"
    assert finding.metadata["proof"]["version"]["status"] == "confirmed"
    assert report.suppressed_matches == []


def test_runner_patched_version_suppressed_never_verified():
    tmpl = parse_template_text(_TEMPLATE)
    report = _run(tmpl, "/login", "<html>Widget 2.0 sign in</html>")
    assert report.findings == []
    assert len(report.suppressed_matches) == 1
    suppressed = report.suppressed_matches[0]
    assert suppressed["template_id"] == "wr-test-widget"
    assert "patched" in suppressed["reason"]
    assert suppressed["version"]["status"] == "refuted"
    # Refutation happens before the negative control is spent.
    assert report.requests_sent == 1


def test_runner_missing_version_stays_possible():
    tmpl = parse_template_text(_TEMPLATE)
    report = _run(tmpl, "/login", "<html>Widget sign in</html>")
    assert len(report.findings) == 1
    finding = report.findings[0]
    # Negative control passed, but fingerprint alone no longer verifies.
    assert finding.confidence == "POSSIBLE"
    assert finding.metadata["version_status"] == "unobserved"
    assert finding.metadata["negative_control_matched"] is False
    assert not finding.metadata.get("proof_attached")


def test_runner_catchall_confirmed_version_still_not_verified():
    tmpl = parse_template_text(_TEMPLATE)
    report = _run(tmpl, "/login", "<html>Widget 1.5 sign in</html>",
                  catchall=True)
    assert report.findings
    assert all(f.confidence == "POSSIBLE" for f in report.findings)


def test_runner_no_negative_control_grades():
    no_nc = _TEMPLATE.split("    negative-control:")[0] + "\n"
    tmpl = parse_template_text(no_nc)
    report = _run(tmpl, "/login", "<html>Widget 1.5 sign in</html>")
    assert [f.confidence for f in report.findings] == ["LIKELY"]
    report = _run(tmpl, "/login", "<html>Widget sign in</html>")
    assert [f.confidence for f in report.findings] == ["POSSIBLE"]


def test_runner_template_without_version_check_unchanged():
    plain = _TEMPLATE.split("    version:")[0] + (
        "    negative-control:\n      method: GET\n      path:\n"
        "        - \"{{BaseURL}}/wr-negative-control\"\n")
    tmpl = parse_template_text(plain)
    assert tmpl.requests[0].version_check is None
    report = _run(tmpl, "/login", "<html>Widget sign in</html>")
    assert [f.confidence for f in report.findings] == ["VERIFIED"]
    assert "version_status" not in report.findings[0].metadata


# ------------------------------------------------------------------- corpus

# template id -> (probe path, vulnerable (body, headers),
#                 patched (body, headers), no-version (body, headers))
CORPUS_FIXTURES = {
    "wr-cve-apache-2449": ("/",
        ("ok", {"Server": "Apache/2.4.49"}),
        ("ok", {"Server": "Apache/2.4.51"}),
        ("ok", {"Server": "Apache/2.4.49"})),
    "wr-cve-apache-2450": ("/",
        ("ok", {"Server": "Apache/2.4.50"}),
        ("ok", {"Server": "Apache/2.4.51"}),
        ("ok", {"Server": "Apache/2.4.50"})),
    "wr-cve-jenkins-version": ("/login",
        ("Jenkins", {"X-Jenkins": "2.441"}),
        ("Jenkins", {"X-Jenkins": "2.442"}),
        ("Jenkins", {"X-Jenkins": "unknown"})),
    "wr-cve-teamcity": ("/login.html",
        ("<html>TeamCity 2023.11.3 login</html>", {}),
        ("<html>TeamCity 2023.11.4 login</html>", {}),
        ("<html>TeamCity login</html>", {})),
    "wr-cve-confluence-setup": ("/login.action",
        ('<meta name="ajs-version-number" content="7.13.0">'
         "Confluence Atlassian", {}),
        ('<meta name="ajs-version-number" content="7.13.7">'
         "Confluence Atlassian", {}),
        ("Confluence Atlassian", {})),
    "wr-cve-gitlab-signin": ("/users/sign_in",
        ("GitLab Sign in 13.10.2", {}),
        ("GitLab Sign in 13.10.3", {}),
        ("GitLab Sign in", {})),
    "wr-cve-drupal-core": ("/core/CHANGELOG.txt",
        ("Drupal 8.5.0, 2018-03-07", {}),
        ("Drupal 8.5.1, 2018-03-28", {}),
        ("Drupal core changelog", {})),
    "wr-cve-crushftp": ("/WebInterface/",
        ("<html>CrushFTP 10.6.0 WebInterface</html>", {}),
        ("<html>CrushFTP 10.7.1 WebInterface</html>", {}),
        ("<html>CrushFTP WebInterface</html>", {})),
    "wr-cve-screenconnect": ("/Host",
        ("<html>ScreenConnect 23.9.7 ConnectWise</html>", {}),
        ("<html>ScreenConnect 23.9.8 ConnectWise</html>", {}),
        ("<html>ScreenConnect ConnectWise</html>", {})),
    "wr-cve-papercut": ("/app",
        ("<html>PaperCut NG 22.0.5 log in</html>", {}),
        ("<html>PaperCut NG 22.0.9 log in</html>", {}),
        ("<html>PaperCut NG log in</html>", {})),
    "wr-cve-ofbiz": ("/webtools/control/main",
        ("<html>Apache OFBiz 18.12.09 webtools</html>", {}),
        ("<html>Apache OFBiz 18.12.11 webtools</html>", {}),
        ("<html>Apache OFBiz webtools</html>", {})),
    "wr-cve-goanywhere-mft": ("/GoAnywhere/",
        ("<html>GoAnywhere MFT 7.1.1</html>", {}),
        ("<html>GoAnywhere MFT 7.1.2</html>", {}),
        ("<html>GoAnywhere MFT</html>", {})),
    "wr-cve-moveit-transfer": ("/human.aspx",
        ("<html>MOVEit Transfer 2022.1.3 sign on</html>", {}),
        ("<html>MOVEit Transfer 2022.1.5 sign on</html>", {}),
        ("<html>MOVEit Transfer sign on</html>", {})),
    "wr-cve-glpi": ("/",
        ("<html>GLPI 9.5.1 - Authentication</html>", {}),
        ("<html>GLPI 9.5.2 - Authentication</html>", {}),
        ("<html>GLPI - Authentication</html>", {})),
    "wr-cve-fortinet-sslvpn": ("/remote/login",
        ("<html>FortiGate SSL VPN 7.4.2 login</html>", {}),
        ("<html>FortiGate SSL VPN 7.4.3 login</html>", {}),
        ("<html>FortiGate SSL VPN login</html>", {})),
    "wr-cve-f5-tmui": ("/tmui/login.jsp",
        ("<html>F5 BIG-IP 15.1.0.3 login</html>", {}),
        ("<html>F5 BIG-IP 15.1.0.4 login</html>", {}),
        ("<html>F5 BIG-IP login</html>", {})),
}


def test_corpus_loads_192_with_version_checks():
    templates, skips = load_builtin_corpus()
    assert skips == []
    assert len(templates) == 192
    checked = {t.id for t in templates
               if any(r.version_check for r in t.requests)}
    # Wave 27 annotated the remaining nine cve templates (range,
    # disclosure and unobservable modes), so every cve template now
    # carries a version block; this file pins the original sixteen.
    assert set(CORPUS_FIXTURES) <= checked
    cve = {t.id for t in templates if t.id.startswith("wr-cve-")}
    assert checked == cve and len(cve) == 25


def test_corpus_version_confirmation_three_ways():
    templates, _ = load_builtin_corpus()
    by_id = {t.id: t for t in templates}
    for tid, (path, vulnerable, patched, plain) in sorted(
            CORPUS_FIXTURES.items()):
        template = by_id[tid]

        report = _run(template, path, vulnerable[0], vulnerable[1])
        assert any(f.confidence == "VERIFIED"
                   and f.metadata.get("version_status") == "confirmed"
                   for f in report.findings), (
            tid, [(f.confidence, f.metadata.get("version_status"))
                  for f in report.findings])

        report = _run(template, path, patched[0], patched[1])
        assert all(f.confidence != "VERIFIED" for f in report.findings), tid
        assert report.findings == [], (
            tid, [(f.title, f.confidence) for f in report.findings])
        if not tid.startswith("wr-cve-apache-"):
            # Apache matchers pin the exact banner, so a patched banner
            # never matches; every other patched fixture must be an
            # explicit version suppression with a reason.
            assert any(s["version"]["status"] == "refuted"
                       for s in report.suppressed_matches), tid

        if tid.startswith("wr-cve-apache-"):
            continue  # banner matcher implies the version; no plain case
        report = _run(template, path, plain[0], plain[1])
        assert report.findings, tid
        assert all(f.confidence == "POSSIBLE" for f in report.findings), (
            tid, [f.confidence for f in report.findings])
        assert all(f.metadata.get("version_status") == "unobserved"
                   for f in report.findings), tid
