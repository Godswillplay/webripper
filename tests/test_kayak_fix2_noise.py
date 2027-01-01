"""kayak-fix2: per-page repeat collapse, browser Google keys, port proof.

Generic classes from a large-site standard scan:
1. Same inline-script sink / secret value repeated on every crawled
   page must collapse to one finding with count + URL sample.
2. Browser-context Google API keys (Maps/Firebase/reCAPTCHA) are
   public by design: INFO/POSSIBLE, never CRITICAL/VERIFIED, unless
   unrestricted use is separately proven. Server-config keys stay
   CRITICAL and verifiable.
3. Dangerous-service port findings require banner/protocol proof;
   bare TCP accept (CDN edge) downgrades to INFO unconfirmed.
"""
from app.dedup import (
    collapse_identical_content_findings,
    collapse_identical_content_scan_results,
)
from app.models import (
    FileResult, Finding, RipReport, RipperSettings, ScanResult, Severity,
)
from app.scanners.client_discovery import ClientDiscoveryScanner
from app.scanners.javascript import JavaScriptScanner
from app.scanners.portscan import PortScanner, _PROTOCOL_PROBES
from app.scanners.secrets import SecretScanner
from app.validation.secrets import SecretsValidator

GOOGLE_KEY = "AIza" + "B7K3M9Q2X5L8P4N6R1T0V3W7Z9A2C5E8G4J"  # AIza + 35
OAUTH_ID = ("123456789012-a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
            ".apps.googleusercontent.com")


def _report(tmp_path, files):
    report = RipReport(url="https://example.com")
    for rel, url, body, ct in files:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        report.files.append(FileResult(
            url=url, local_path=str(p), content_type=ct))
    return report


def _settings():
    return RipperSettings(url="https://example.com")


# ---------------------------------------------------------------------------
# 1. Identical content repeated per page collapses
# ---------------------------------------------------------------------------

def test_inline_innerhtml_collapses_across_pages(tmp_path):
    page = ("<html><body><script>\n"
            "el.innerHTML = location.search;\n"
            "</script></body></html>")
    files = [
        (f"page{i}.html", f"https://example.com/p{i}", page, "text/html")
        for i in range(12)
    ]
    res = JavaScriptScanner(_report(tmp_path, files), _settings()).scan()
    sinks = [f for f in res.findings if f.title == "innerHTML assignment"]
    assert len(sinks) == 1
    assert sinks[0].metadata["occurrences"] == 12
    assert sinks[0].metadata["affected_count"] == 12
    assert len(sinks[0].metadata["affected_urls"]) == 10  # sample cap


def test_distinct_sink_evidence_stays_separate(tmp_path):
    files = [
        ("a.js", "https://example.com/a.js",
         "el.innerHTML = location.search;\n", "application/javascript"),
        ("b.js", "https://example.com/b.js",
         "other.innerHTML = document.cookie;\n",
         "application/javascript"),
    ]
    res = JavaScriptScanner(_report(tmp_path, files), _settings()).scan()
    sinks = [f for f in res.findings if f.title == "innerHTML assignment"]
    assert len(sinks) == 2


def test_secret_and_oauth_collapse_across_pages(tmp_path):
    page = (f"<html><script>var k='{GOOGLE_KEY}';"
            f"var c='{OAUTH_ID}';</script></html>")
    files = [
        (f"page{i}.html", f"https://example.com/p{i}", page, "text/html")
        for i in range(8)
    ]
    res = SecretScanner(_report(tmp_path, files), _settings()).scan()
    google = [f for f in res.findings if f.title == "Google API Key"]
    oauth = [f for f in res.findings if f.title == "Google OAuth Client"]
    assert len(google) == 1
    assert google[0].metadata["occurrences"] == 8
    assert google[0].metadata["affected_count"] == 8
    assert len(oauth) == 1
    assert oauth[0].metadata["occurrences"] == 8


def test_central_collapse_content_only():
    def mk(cat, title, ev, url, sev=Severity.HIGH):
        return Finding(severity=sev, category=cat, title=title,
                       description="d", evidence=ev, url=url)
    findings = [
        mk("javascript", "innerHTML assignment", "el.innerHTML = x;",
           f"https://example.com/p{i}")
        for i in range(5)
    ] + [
        # Same payload proven on two endpoints = two instances.
        mk("vulns", "Reflected XSS", "<svg onload=1>",
           "https://example.com/a"),
        mk("vulns", "Reflected XSS", "<svg onload=1>",
           "https://example.com/b"),
        # Distinct evidence stays.
        mk("javascript", "innerHTML assignment", "el.innerHTML = y;",
           "https://example.com/c"),
    ]
    out = collapse_identical_content_findings(findings)
    sinks = [f for f in out if f.title == "innerHTML assignment"]
    assert len(sinks) == 2
    rep = max(sinks, key=lambda f: f.metadata.get("occurrences", 1))
    assert rep.metadata["occurrences"] == 5
    assert rep.metadata["affected_count"] == 5
    assert len([f for f in out if f.title == "Reflected XSS"]) == 2


def test_central_collapse_across_scan_results():
    def mk(url):
        return Finding(severity=Severity.INFO, category="secrets",
                       title="Google API Key", description="d",
                       evidence=GOOGLE_KEY, url=url)
    sr1 = ScanResult(scanner_name="secrets",
                     findings=[mk("https://example.com/a")])
    sr2 = ScanResult(scanner_name="secrets",
                     findings=[mk("https://example.com/b")])
    removed = collapse_identical_content_scan_results([sr1, sr2])
    assert removed == 1
    assert len(sr1.findings) + len(sr2.findings) == 1


# ---------------------------------------------------------------------------
# 2. Browser Google API keys: INFO/POSSIBLE, never VERIFIED
# ---------------------------------------------------------------------------

def test_browser_google_key_info_not_critical(tmp_path):
    files = [("app.js", "https://example.com/app.js",
              f"const mapsKey = '{GOOGLE_KEY}';\n",
              "application/javascript")]
    res = SecretScanner(_report(tmp_path, files), _settings()).scan()
    google = [f for f in res.findings if f.title == "Google API Key"]
    assert len(google) == 1
    assert google[0].severity == Severity.INFO
    assert google[0].metadata["browser_context"] is True
    assert "secret" not in google[0].metadata
    # Validator must not elevate it on entropy alone.
    v = SecretsValidator()
    assert v.can_validate(google[0]) is False
    v.validate(google[0])
    assert google[0].confidence != "VERIFIED"
    assert google[0].severity == Severity.INFO


def test_maps_script_tag_key_info(tmp_path):
    page = (f'<script src="https://maps.googleapis.com/maps/api/js'
            f'?key={GOOGLE_KEY}"></script>')
    files = [("index.html", "https://example.com/", page, "text/html")]
    res = SecretScanner(_report(tmp_path, files), _settings()).scan()
    google = [f for f in res.findings if f.title == "Google API Key"]
    assert len(google) == 1
    assert google[0].severity == Severity.INFO


def test_server_config_google_key_stays_critical_and_verifiable(tmp_path):
    files = [("prod.env", "https://example.com/prod.env",
              f"GOOGLE_API_KEY={GOOGLE_KEY}\n", "text/plain")]
    res = SecretScanner(_report(tmp_path, files), _settings()).scan()
    google = [f for f in res.findings if f.title == "Google API Key"]
    assert len(google) == 1
    assert google[0].severity == Severity.CRITICAL
    assert not google[0].metadata.get("browser_context")
    v = SecretsValidator()
    assert v.can_validate(google[0]) is True
    v.validate(google[0])
    assert google[0].confidence == "VERIFIED"


def test_browser_and_server_same_key_stay_separate(tmp_path):
    files = [
        ("app.js", "https://example.com/app.js",
         f"const k='{GOOGLE_KEY}';\n", "application/javascript"),
        ("prod.env", "https://example.com/prod.env",
         f"GOOGLE_API_KEY={GOOGLE_KEY}\n", "text/plain"),
    ]
    res = SecretScanner(_report(tmp_path, files), _settings()).scan()
    google = [f for f in res.findings if f.title == "Google API Key"]
    assert {f.severity for f in google} == {
        Severity.INFO, Severity.CRITICAL}


def test_validator_caps_oauth_and_unrestricted_proof_exception():
    oauth = Finding(
        severity=Severity.HIGH, category="secrets",
        title="Google OAuth Client", description="d", evidence=OAUTH_ID,
        url="https://example.com/app.js",
        metadata={"pattern_name": "Google OAuth Client"})
    v = SecretsValidator()
    assert v.can_validate(oauth) is False
    v.validate(oauth)
    assert oauth.severity == Severity.INFO
    assert oauth.confidence != "VERIFIED"

    proven = Finding(
        severity=Severity.CRITICAL, category="secrets",
        title="Google API Key", description="d", evidence=GOOGLE_KEY,
        url="https://example.com/app.js",
        metadata={"pattern_name": "Google API Key",
                  "browser_context": True,
                  "unrestricted_proof": True,
                  "secret": GOOGLE_KEY})
    assert v.can_validate(proven) is True


def test_client_discovery_google_key_info(tmp_path):
    files = [("app.js", "https://example.com/app.js",
              f"const k = '{GOOGLE_KEY}';\n", "application/javascript")]
    res = ClientDiscoveryScanner(
        _report(tmp_path, files), _settings()).scan()
    keys = [f for f in res.findings
            if f.title.startswith("Hardcoded key")]
    assert len(keys) == 1
    assert keys[0].severity == Severity.INFO
    assert keys[0].metadata["browser_context"] is True


# ---------------------------------------------------------------------------
# 3. Dangerous ports require banner/protocol proof
# ---------------------------------------------------------------------------

def _port_scanner():
    return PortScanner(RipReport(url="https://example.com"), _settings())


def _report_port(port, service, banner):
    scanner = _port_scanner()
    scanner._report_open_port("example.com", port, service, banner)
    assert len(scanner._findings) == 1
    return scanner._findings[0]


def test_tcp_accept_only_dangerous_port_downgrades_info():
    for port, service in [(6379, "Redis"), (27017, "MongoDB"),
                          (2375, "Docker"), (11211, "Memcached")]:
        f = _report_port(port, service, "")
        assert f.severity == Severity.INFO, (port, service)
        assert "DANGEROUS" not in f.title
        assert "unconfirmed" in f.title
        assert f.metadata["service_confirmed"] is False
        assert f.metadata["proof"] == "tcp-accept-only"


def test_generic_http_banner_does_not_prove_docker():
    f = _report_port(2375, "Docker",
                     "HTTP/1.1 403 Forbidden\r\nServer: CDN\r\n")
    assert f.severity == Severity.INFO
    assert "DANGEROUS" not in f.title


def test_banner_proven_dangerous_ports_keep_severity():
    f = _report_port(6379, "Redis", "+PONG")
    assert f.severity == Severity.CRITICAL
    assert f.title.startswith("DANGEROUS: Redis")
    assert f.metadata["service_confirmed"] is True

    f = _report_port(6379, "Redis", "-NOAUTH Authentication required.")
    assert f.severity == Severity.CRITICAL

    f = _report_port(11211, "Memcached", "VERSION 1.6.21")
    assert f.severity == Severity.HIGH
    assert f.title.startswith("DANGEROUS: Memcached")

    f = _report_port(2375, "Docker",
                     'HTTP/1.1 200 OK\r\n\r\n{"ApiVersion":"1.43"}')
    assert f.severity == Severity.CRITICAL

    f = _report_port(5984, "CouchDB",
                     'HTTP/1.1 200 OK\r\n\r\n{"couchdb":"Welcome"}')
    assert f.severity == Severity.HIGH


def test_identify_specific_service_beats_generic_http():
    scanner = _port_scanner()
    assert scanner._identify_service(
        2375, 'HTTP/1.1 200 OK\r\n\r\n{"ApiVersion":"1.43"}') == "Docker"
    assert scanner._identify_service(
        9200, 'HTTP/1.1 200 OK\r\nX-Elastic-Product: Elasticsearch\r\n'
    ) == "Elasticsearch"
    assert scanner._identify_service(
        5984, 'HTTP/1.1 200 OK\r\n\r\n{"couchdb":"Welcome"}') == "CouchDB"
    # Generic CDN HTTP answer on a dangerous port is just HTTP.
    assert scanner._identify_service(
        6379, "HTTP/1.1 400 Bad Request\r\nServer: CDN\r\n") == "HTTP"
    # Weak name-word patterns do not fire on unrelated ports/pages.
    assert scanner._identify_service(
        8080, "HTTP/1.1 200 OK\r\n\r\nkubelet telnet docs") == "HTTP"


def test_protocol_probes_cover_silent_dangerous_services():
    assert _PROTOCOL_PROBES[6379].startswith(b"PING")
    assert _PROTOCOL_PROBES[11211].startswith(b"version")
    assert b"/version" in _PROTOCOL_PROBES[2375]
