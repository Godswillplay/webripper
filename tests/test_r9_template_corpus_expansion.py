"""Round 9 lane 3: template corpus expansion validation.

Local fixtures only. Every corpus template is original WebRipper wording
(clean-room; no third-party template text or ids), must parse under the
safe YAML subset parser, and must carry a negative control so a match
only grades VERIFIED when the control does not match.
"""

from __future__ import annotations

import http.server
import re
import socketserver
import threading
from collections import Counter
from pathlib import Path

from app.cli import build_parser
from app.models import RipperSettings
from app.templates import (
    TemplateRunner,
    builtin_corpus_dir,
    filter_templates,
    load_builtin_corpus,
)

ROOT = Path(__file__).resolve().parent.parent
CORPUS = Path(builtin_corpus_dir())

# 44 templates shipped before round 9; the lane adds 100+.
MIN_TOTAL = 144
MIN_PER_CATEGORY = {
    "exposure": 30,
    "debug": 25,
    "misconfig": 30,
    "api": 18,
    "cloud": 14,
    "auth": 10,
    "cve": 10,
}
MIN_PER_TAG = {
    "exposure": 20,
    "misconfig": 25,
    "api": 20,
    "cloud": 14,
    "auth": 10,
    "headers": 8,
    "secrets": 8,
    "admin": 10,
}


def _corpus_files():
    return sorted(CORPUS.rglob("*.yaml"))


def test_corpus_count_and_category_coverage():
    templates, skips = load_builtin_corpus()
    assert skips == [], skips
    assert len(templates) >= MIN_TOTAL, len(templates)
    by_category = Counter(
        Path(t.source_path).parent.name for t in templates)
    for category, minimum in MIN_PER_CATEGORY.items():
        assert by_category[category] >= minimum, (category, by_category)
    # Every on-disk category is represented in the loaded corpus.
    on_disk = {p.parent.name for p in _corpus_files()}
    assert on_disk == set(by_category)


def test_every_template_parses_with_unique_id_and_negative_control():
    templates, skips = load_builtin_corpus()
    assert skips == []
    ids = [t.id for t in templates]
    assert len(set(ids)) == len(ids), "duplicate template ids"
    files = _corpus_files()
    assert len(files) == len(templates)
    for t in templates:
        assert t.id.startswith("wr-"), t.id
        # Filename mirrors the id so the corpus stays greppable.
        assert Path(t.source_path).stem == t.id, t.source_path
        assert t.info.name and t.info.description and t.info.remediation, t.id
        assert t.info.severity in {
            "critical", "high", "medium", "low", "info"}, t.id
        assert len(t.info.tags) >= 2, t.id
        assert t.info.cwe_ids or t.info.cve_ids, t.id
        assert not t.unsupported_features and not t.skip_reasons, t.id
        assert t.requests, t.id
        for req in t.requests:
            assert req.paths, t.id
            assert len(req.matchers) >= 2, t.id
            types = {m.type for m in req.matchers}
            assert "status" in types, t.id
            assert types - {"status"}, t.id
            for m in req.matchers:
                if m.type in {"word", "header"}:
                    assert m.words, (t.id, m.type)
                if m.type == "regex":
                    assert m.regex, t.id
                    for pattern in m.regex:
                        re.compile(pattern)
            control = req.negative_control
            assert control is not None, t.id
            assert "wr-corpus-negative-control" in control.path, t.id
            assert control.path not in req.paths, t.id
            assert control.method == req.method, t.id


def test_tag_and_severity_selection_coverage():
    templates, _ = load_builtin_corpus()
    for tag, minimum in MIN_PER_TAG.items():
        assert len(filter_templates(templates, tags=[tag])) >= minimum, tag
    for severity in ("critical", "high", "medium", "low"):
        assert len(filter_templates(
            templates, severity=[severity])) >= 8, severity


def test_documented_template_count_matches_corpus():
    templates, _ = load_builtin_corpus()
    count = len(templates)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    corpus_readme = (CORPUS / "README.md").read_text(encoding="utf-8")
    assert f"({count} checks" in readme
    agent_guide = (ROOT / "AGENT_GUIDE.md").read_text(encoding="utf-8")
    assert f"{count}-check corpus" in agent_guide
    assert f"{count} original HTTP check templates" in corpus_readme
    help_text = build_parser().format_help()
    assert f"({count} checks" in help_text


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start(handler_cls):
    server = _ThreadedServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


# New round-9 templates exercised end-to-end against a local fixture:
# probe path -> body that must satisfy the template's matchers.
_FIXTURE_BODIES = {
    "/.git/credentials": b"https://user:fixture@example.invalid/repo.git\n",
    "/api/docs": b"<html>Swagger UI fixture bundle</html>",
    "/": b"<html>fixture home</html>",
}


def test_new_templates_verify_against_fixture_and_soft404_is_suppressed():
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = _FIXTURE_BODIES.get(self.path)
            if body is None:
                body, status = b"not here", 404
            else:
                status = 200
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    templates, _ = load_builtin_corpus()
    wanted = {"wr-exposed-git-credentials", "wr-api-swagger-ui-alt",
              "wr-misconfig-csp-missing"}
    selected = [t for t in templates if t.id in wanted]
    assert {t.id for t in selected} == wanted

    server, base = _start(Handler)
    try:
        report = TemplateRunner(
            settings=RipperSettings(url=base), max_requests=50,
        ).run(selected, target_url=base)
    finally:
        server.shutdown()
        server.server_close()
    # All three probes match the fixture (the CSP check is a header-absence
    # check on the 200 landing page; its control path 404s).
    titles = {f.title for f in report.findings}
    assert any("Git credentials" in t for t in titles), titles
    assert any("API documentation UI" in t for t in titles), titles
    assert any("Content-Security-Policy" in t for t in titles), titles
    # Presence matches grade VERIFIED via the negative control. The CSP
    # header-absence match has no evidence quote to receipt, so the proof
    # gate deliberately keeps it at POSSIBLE.
    by_title = {f.title: f for f in report.findings}
    for title, finding in by_title.items():
        expected = "POSSIBLE" if "Content-Security-Policy" in title else "VERIFIED"
        assert finding.confidence == expected, (title, finding.confidence)

    class Soft404(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b"https://user:fixture@example.invalid Swagger UI"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server, base = _start(Soft404)
    try:
        report = TemplateRunner(
            settings=RipperSettings(url=base), max_requests=50,
        ).run(selected, target_url=base)
    finally:
        server.shutdown()
        server.server_close()
    # Catch-all host: negative controls match too, so nothing is VERIFIED.
    assert all(f.confidence != "VERIFIED" for f in report.findings), [
        (f.title, f.confidence) for f in report.findings]
