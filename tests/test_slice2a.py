"""
Tests for Slice 2a improvements:
  1. RipperWorker runs BOLAScanner's adjacent-ID check when scan_bola=True even without identities,
     while keeping identity-based BOLA/BFLA checks gated on configured identities.
  2. Directory listing (autoindex) detection in PathScanner (probed paths + crawled files) and
     ExposedFilesValidator, with proof snippets and false-positive filtering.
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
from unittest.mock import patch

import pytest

from app.models import FileResult, Finding, RipReport, RipperSettings, ReconReport, Severity
from app.scanners.bola import BOLAScanner
from app.scanners.paths import PathScanner, detect_directory_listing
from app.validation.exposed_files import ExposedFilesValidator
from app.worker import RipperWorker


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _Slice2aHandler(http.server.BaseHTTPRequestHandler):
    """Offline deterministic fixture server for Slice 2a tests."""

    def log_message(self, format, *args):
        pass

    def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # Adjacent-ID IDOR fixture
        users = {
            "1": {"id": 1, "username": "alice", "email": "alice@example.com"},
            "2": {"id": 2, "username": "bob", "email": "bob@example.com"},
            "3": {"id": 3, "username": "carol", "email": "carol@example.com"},
        }
        if self.path.startswith("/api/users/"):
            uid = self.path.split("/api/users/", 1)[1]
            if uid in users:
                self._send(200, json.dumps(users[uid]).encode("utf-8"), "application/json")
            else:
                self._send(404, b'{"error": "User not found"}', "application/json")
            return

        if self.path == "/admin":
            self._send(200, b'{"admin": true, "secret": "should-not-run"}', "application/json")
            return

        # Directory listing (autoindex) fixtures
        if self.path == "/":
            self._send(
                200,
                b"<html><head><title>Index of /</title></head>"
                b"<body><h1>Index of /</h1><pre><a href=\"uploads/\">uploads/</a></pre></body></html>",
            )
            return

        if self.path == "/uploads/":
            self._send(
                200,
                b'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">'
                b"<html><head><title>Index of /uploads/</title></head>"
                b'<body><h1>Index of /uploads/</h1><pre><a href="/">Parent Directory</a>\n'
                b'<a href="backup.sql">backup.sql</a>  2026-01-01 00:00  42K</pre></body></html>',
            )
            return

        if self.path == "/admin/":
            # Autoindex on an admin-named path must NOT be dropped by _looks_like_admin_page
            self._send(
                200,
                b"<html><head><title>Index of /admin/</title></head>"
                b'<body><h1>Index of /admin/</h1><hr><pre><a href="../">../</a>\n'
                b'<a href="users.csv">users.csv</a>  01-Jan-2026 00:00  1024</pre><hr></body></html>',
            )
            return

        if self.path == "/docs/":
            # Mentions "Index of /" in prose only — NOT a directory listing
            self._send(
                200,
                b"<html><head><title>Server Guide</title></head>"
                b"<body><p>Disable Index of / responses in production configs.</p></body></html>",
            )
            return

        if self.path == "/files/":
            # Same approximate length as "/" autoindex homepage, different listing
            self._send(
                200,
                b"<html><head><title>Index of /files/</title></head>"
                b"<body><h1>Index of /files/</h1><pre><a href=\"../\">../</a>\n"
                b"<a href=\"a.txt\">a.txt</a></pre></body></html>",
            )
            return

        self._send(404, b"Not Found", "text/plain")


@pytest.fixture(scope="module")
def slice2a_server():
    server = _ThreadedServer(("127.0.0.1", 0), _Slice2aHandler)
    host, port = server.server_address
    base = f"http://{host}:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield base
    server.shutdown()
    server.server_close()
    thread.join(timeout=2.0)


def _minimal_settings(base_url: str, tmp_path, **overrides) -> RipperSettings:
    defaults = dict(
        url=base_url,
        output_dir=str(tmp_path),
        scan_secrets=False,
        scan_headers=False,
        scan_tech=False,
        scan_endpoints=False,
        scan_paths=False,
        scan_cors=False,
        scan_javascript=False,
        scan_forms=False,
        scan_tls=False,
        scan_cookies=False,
        scan_subdomains=False,
        scan_ports=False,
        scan_waf=False,
        scan_dns=False,
        scan_emails=False,
        scan_screenshots=False,
        scan_github_dork=False,
        scan_vulns=False,
        scan_cves=False,
        scan_scenarios=False,
        scan_bola=False,
        scan_graphql=False,
        scan_llmapp=False,
        scan_mcptarget=False,
        use_external_tools=False,
        timeout=5,
        delay=0.0,
    )
    defaults.update(overrides)
    return RipperSettings(**defaults)


# ===========================================================================
# 1. Worker BOLA adjacent-ID without identities
# ===========================================================================

def test_worker_runs_bola_adjacent_id_without_identities_and_gates_identity_checks(slice2a_server, tmp_path):
    settings = _minimal_settings(slice2a_server, tmp_path, scan_bola=True, authorized=True)
    worker = RipperWorker(settings)
    events = []
    worker.progress.connect(events.append)

    recon = ReconReport(url=slice2a_server)
    rip_report = RipReport(
        url=slice2a_server,
        captured_requests=[
            {"url": f"{slice2a_server}/api/users/2", "method": "GET"},
            {"url": f"{slice2a_server}/admin", "method": "GET"},
        ],
    )

    with patch.object(BOLAScanner, "_test_candidate_bola") as mock_bola, \
         patch.object(BOLAScanner, "_test_candidate_bfla") as mock_bfla:
        worker._run_scanners(recon, rip_report, settings)

    # Identity-based checks must remain gated on configured identities
    mock_bola.assert_not_called()
    mock_bfla.assert_not_called()

    # Worker logs that adjacent-ID check runs while identity checks are skipped
    messages = [e.message for e in events]
    assert any("adjacent-ID" in m and "identity-based checks skipped" in m for m in messages)

    # Adjacent-ID IDOR finding is produced from the local fixture
    bola_results = [sr for sr in recon.scan_results if sr.scanner_name == "bola"]
    assert len(bola_results) == 1
    idor_findings = [
        f for f in bola_results[0].findings
        if f.metadata.get("classification") == "ADJACENT_ID_IDOR_UNAUTHENTICATED"
    ]
    assert len(idor_findings) == 1
    assert idor_findings[0].confidence == "VERIFIED"
    assert idor_findings[0].severity == Severity.CRITICAL


def test_worker_does_not_run_bola_when_disabled(slice2a_server, tmp_path):
    settings = _minimal_settings(slice2a_server, tmp_path, scan_bola=False)
    worker = RipperWorker(settings)
    recon = ReconReport(url=slice2a_server)
    rip_report = RipReport(
        url=slice2a_server,
        captured_requests=[{"url": f"{slice2a_server}/api/users/2", "method": "GET"}],
    )
    worker._run_scanners(recon, rip_report, settings)
    assert all(sr.scanner_name != "bola" for sr in recon.scan_results)


# ===========================================================================
# 2. Directory listing (autoindex) detection
# ===========================================================================

@pytest.mark.parametrize(
    "body,expected_fragment",
    [
        (
            b"<html><head><title>Index of /uploads/</title></head>"
            b'<body><h1>Index of /uploads/</h1><a href="/">Parent Directory</a></body></html>',
            "Index of /uploads/",
        ),
        (
            b'<html><head><title>Index of /assets</title></head><body><pre><a href="../">../</a></pre></body></html>',
            "Index of /assets",
        ),
        (
            b'<html><body><H1>host - /pub/</H1><hr><pre><A HREF="/">[To Parent Directory]</A></pre></body></html>',
            "Parent Directory",
        ),
        (
            b"<!DOCTYPE HTML><html><head><title>Directory listing for /</title></head>"
            b"<body><h1>Directory listing for /</h1><ul><li><a href='a.txt'>a.txt</a></li></ul></body></html>",
            "Directory listing for /",
        ),
        (
            b"Index of /backups/\nParent Directory\ndb.sql.gz\n",
            "Index of /backups/",
        ),
    ],
)
def test_detect_directory_listing_positive_signatures(body, expected_fragment):
    snippet = detect_directory_listing(body)
    assert snippet is not None
    assert expected_fragment.lower() in snippet.lower()


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html><head><title>Docs</title></head><body><p>Disable Index of / in nginx.</p></body></html>",
        b"<html><head><title>CLI</title></head><body><p>Return to the Parent Directory with cd ..</p></body></html>",
        b'{"message": "Index of / disabled", "hint": "Parent Directory"}',
        b"<html><head><title>Welcome</title></head><body><h1>Hello World</h1></body></html>",
    ],
)
def test_detect_directory_listing_negative_cases(body):
    assert detect_directory_listing(body) is None


def test_path_scanner_flags_autoindex_on_probed_paths(slice2a_server):
    settings = RipperSettings(url=slice2a_server, timeout=5, delay=0.0)
    scanner = PathScanner(RipReport(url=slice2a_server), settings)
    with patch("app.scanners.paths.load_wordlist", return_value=["/uploads/", "/admin/", "/files/", "/docs/"]):
        res = scanner.scan()

    dir_findings = {
        f.url: f for f in res.findings
        if f.metadata.get("directory_listing") is True
    }
    assert f"{slice2a_server}/uploads/" in dir_findings
    assert f"{slice2a_server}/admin/" in dir_findings
    assert f"{slice2a_server}/files/" in dir_findings
    assert f"{slice2a_server}/docs/" not in dir_findings

    uploads = dir_findings[f"{slice2a_server}/uploads/"]
    assert uploads.severity == Severity.MEDIUM
    assert uploads.category == "paths"
    assert uploads.metadata["cwe"] == "CWE-548"
    assert "Index of /uploads/" in uploads.metadata["proof_snippet"]
    assert uploads.metadata["proof_snippet"] in uploads.evidence
    assert "Parent Directory" in uploads.metadata["proof_snippet"]

    admin = dir_findings[f"{slice2a_server}/admin/"]
    assert "Index of /admin/" in admin.metadata["proof_snippet"]


def test_path_scanner_flags_autoindex_in_crawled_files_and_dedups(slice2a_server, tmp_path):
    uploads_html = tmp_path / "uploads.html"
    uploads_html.write_text(
        "<html><head><title>Index of /uploads/</title></head>"
        '<body><h1>Index of /uploads/</h1><a href="/">Parent Directory</a></body></html>',
        encoding="utf-8",
    )
    root_html = tmp_path / "index.html"
    root_html.write_text(
        "<html><head><title>Index of /</title></head>"
        '<body><h1>Index of /</h1><a href="uploads/">uploads/</a></body></html>',
        encoding="utf-8",
    )
    report = RipReport(
        url=slice2a_server,
        files=[
            FileResult(
                url=f"{slice2a_server}/",
                status=200,
                content_type="text/html",
                local_path=str(root_html),
            ),
            FileResult(
                url=f"{slice2a_server}/uploads/",
                status=200,
                content_type="text/html",
                local_path=str(uploads_html),
            ),
        ],
    )
    settings = RipperSettings(url=slice2a_server, timeout=5, delay=0.0)
    scanner = PathScanner(report, settings)
    with patch("app.scanners.paths.load_wordlist", return_value=["/uploads/"]):
        res = scanner.scan()

    dir_findings = [f for f in res.findings if f.metadata.get("directory_listing") is True]
    urls = [f.url for f in dir_findings]
    # Root discovered via crawled file; /uploads/ deduplicated between probe and crawled file
    assert urls.count(f"{slice2a_server}/") == 1
    assert urls.count(f"{slice2a_server}/uploads/") == 1


def test_exposed_files_validator_verifies_directory_listing(slice2a_server):
    validator = ExposedFilesValidator(RipperSettings(url=slice2a_server, timeout=5))
    finding = Finding(
        severity=Severity.MEDIUM,
        confidence="LIKELY",
        category="paths",
        title="Directory Listing Enabled: /uploads/",
        description="Directory listing (autoindex) is enabled",
        url=f"{slice2a_server}/uploads/",
        metadata={"status_code": 200, "directory_listing": True},
    )
    validated = validator.validate(finding)
    assert validated.confidence == "VERIFIED"
    assert validated.metadata["proof_attached"] is True
    assert validated.metadata["proof"]["response"]["signature_verified"] == "Directory Listing (Autoindex)"
