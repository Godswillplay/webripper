"""Round-10 adversarial QA: hostile targets/fixtures vs WebRipper itself.

Every case here is a local fixture: malicious response shapes, poisoned
imports (HAR/YAML/source maps), credential-bearing text headed for the
ledger/reports, ANSI/control characters, catastrophic regexes and
archive bombs.  WebRipper must degrade, not crash, hang or leak.
"""
from __future__ import annotations

import asyncio
import io
import json
import tarfile
import zipfile

import pytest

SECRET = "s3cr3t-value-12345"


# ---------------------------------------------------------------------------
# Ledger redaction (app/ledger.py)
# ---------------------------------------------------------------------------

class TestLedgerRedaction:
    def test_redact_url_invalid_ipv6_does_not_leak_userinfo(self):
        from app.ledger import redact_url
        out = redact_url(f"https://user:{SECRET}@[::1")
        assert SECRET not in out
        assert "user" not in out

    @pytest.mark.parametrize("query", [
        f"client_secret={SECRET}",
        f"refresh_token={SECRET}",
        f"id_token={SECRET}",
        f"accessToken={SECRET}",
        f"X-Amz-Signature={SECRET}",
        f"X-Amz-Credential={SECRET}",
        f"code={SECRET}",
        f"jwt={SECRET}",
        f"sessionid={SECRET}",
        f"a=1;token={SECRET}",
        f"api-key={SECRET}",
        f"private_key={SECRET}",
    ])
    def test_redact_url_sensitive_query_variants(self, query):
        from app.ledger import redact_url
        assert SECRET not in redact_url(f"https://example.com/cb?{query}")

    def test_redact_url_strips_ansi_and_controls(self):
        from app.ledger import redact_url
        out = redact_url("https://example.com/p\x1b[31mRED\x07\x00?q=\x1b]8;;http://evil\x07x")
        assert "\x1b" not in out and "\x07" not in out and "\x00" not in out

    @pytest.mark.parametrize("body", [
        '{"password": "%s"}' % SECRET,
        '{"access_token":"%s"}' % SECRET,
        "Authorization: Bearer %s" % SECRET,
        "authorization: Basic %s" % SECRET,
        "Cookie: session=%s; other=also-secret-678" % SECRET,
        "Set-Cookie: session=%s; Path=/" % SECRET,
        "password='%s'" % SECRET,
        '{"client_secret": "%s"}' % SECRET,
    ])
    def test_snippet_redacts_credentials(self, body):
        from app.ledger import TrafficLedger
        led = TrafficLedger()
        led.record(method="GET", url="https://example.com/", status=200,
                   response_body=body)
        snippet = led.rows[0].body_snippet
        assert SECRET not in snippet
        assert "also-secret-678" not in snippet

    def test_snippet_strips_ansi(self):
        from app.ledger import TrafficLedger
        led = TrafficLedger()
        led.record(method="GET", url="https://example.com/", status=200,
                   response_body="ok \x1b[2J\x1b[Hfake prompt\x07")
        assert "\x1b" not in led.rows[0].body_snippet
        assert "\x07" not in led.rows[0].body_snippet

    @pytest.mark.parametrize("name", [
        "Authorization ", " authorization", "X-Amz-Security-Token",
        "X-Goog-Api-Key", "Cookie2", "X-Session-Token",
    ])
    def test_redact_headers_name_variants(self, name):
        from app.ledger import redact_headers
        out = redact_headers({name: SECRET, "X-Ok": "fine"})
        assert SECRET not in json.dumps(out)

    def test_redact_headers_strips_ansi_in_names_and_values(self):
        from app.ledger import redact_headers
        out = redact_headers({"X-Test\x1b[31m": "v\x1b[2Jalue"})
        assert "\x1b" not in json.dumps(out)


# ---------------------------------------------------------------------------
# HAR / raw import (app/traffic_import.py)
# ---------------------------------------------------------------------------

def _har(entry):
    return {"log": {"entries": [entry]}}


class TestTrafficImportHostile:
    def test_deeply_nested_json_does_not_crash(self):
        from app.traffic_import import import_har
        surface = import_har("[" * 100_000 + "]" * 100_000)
        assert surface.exchanges == []
        assert surface.errors  # reported, not raised

    def test_infinite_status_does_not_crash(self):
        from app.traffic_import import import_har
        surface = import_har(
            '{"log":{"entries":[{"request":{"url":"https://e.com/"},'
            '"response":{"status":1e999}}]}}')
        assert len(surface.exchanges) == 1
        assert surface.exchanges[0].status == 0

    @pytest.mark.parametrize("bad_body", [123, 4.5, True, ["x"], {"a": 1}])
    def test_non_string_post_body_does_not_crash(self, bad_body):
        from app.traffic_import import import_har
        surface = import_har(_har({
            "request": {"url": "https://e.com/", "method": "POST",
                        "postData": {"text": bad_body}},
            "response": {},
        }))
        assert len(surface.exchanges) == 1

    def test_deeply_nested_body_json_does_not_crash(self):
        from app.traffic_import import import_har
        body = "[" * 100_000 + "]" * 100_000
        surface = import_har(_har({
            "request": {"url": "https://e.com/", "method": "POST",
                        "postData": {"text": body}},
            "response": {},
        }))
        assert len(surface.exchanges) == 1

    def test_ansi_in_header_and_cookie_names_stripped(self):
        from app.traffic_import import import_har
        surface = import_har(_har({
            "request": {
                "url": "https://e.com/",
                "headers": [{"name": "X-Evil\x1b[31m", "value": "v"},
                            {"name": "Cookie", "value": "sess\x1b[2J=abc"}],
            },
            "response": {},
        }))
        blob = json.dumps(surface.to_dict())
        assert "\x1b" not in blob

    def test_oversized_base64_response_not_fully_decoded(self):
        # 8M base64 chars -> ~6MB decoded; cap is 1MB, and the recorded
        # size must reflect the cap without materialising the whole blob
        # first (checked via response_bytes staying at the cap).
        from app.traffic_import import MAX_BODY_BYTES, import_har
        surface = import_har(_har({
            "request": {"url": "https://e.com/"},
            "response": {"content": {"text": "QQ==" * 2_000_000,
                                     "encoding": "base64"}},
        }))
        assert surface.exchanges[0].response_bytes <= MAX_BODY_BYTES


# ---------------------------------------------------------------------------
# YAML template loader (app/templates/yaml_loader.py)
# ---------------------------------------------------------------------------

class TestYamlHostile:
    def test_deep_flow_nesting_raises_parse_error_not_recursion(self):
        from app.templates.yaml_loader import YamlParseError, load_yaml
        with pytest.raises(YamlParseError):
            load_yaml("x: " + "[" * 5000 + "]" * 5000)

    def test_deep_block_nesting_raises_parse_error_not_recursion(self):
        from app.templates.yaml_loader import YamlParseError, load_yaml
        doc = "\n".join("  " * i + f"k{i}:" for i in range(2000))
        with pytest.raises(YamlParseError):
            load_yaml(doc)

    def test_reasonable_nesting_still_parses(self):
        from app.templates.yaml_loader import load_yaml
        assert load_yaml("x: " + "[" * 20 + "1" + "]" * 20)["x"] is not None
        doc = "\n".join("  " * i + f"k{i}:" for i in range(20)) + "\n" + "  " * 20 + "v: 1"
        assert isinstance(load_yaml(doc), dict)


# ---------------------------------------------------------------------------
# Report settings / userinfo redaction (app/report.py)
# ---------------------------------------------------------------------------

class TestReportRedaction:
    def test_strip_userinfo_invalid_ipv6(self):
        from app.report import _strip_userinfo
        assert SECRET not in _strip_userinfo(f"https://user:{SECRET}@[::1")

    @pytest.mark.parametrize("settings", [
        {"token": SECRET},
        {"cookie": SECRET},
        {"api_token": SECRET},
        {"custom_headers": [f"Authorization: Bearer {SECRET}"]},
        {"custom_headers": {"Authorization ": f"Bearer {SECRET}"}},
        {"headers": {"X-Amz-Security-Token": SECRET}},
        {"proxy": f"http://user:{SECRET}@[::1"},
    ])
    def test_redact_settings_variants(self, settings):
        from app.report import _redact_settings
        assert SECRET not in json.dumps(_redact_settings(settings))


# ---------------------------------------------------------------------------
# Renderers: ANSI/control injection into drafts (app/renderers.py)
# ---------------------------------------------------------------------------

class TestRendererControlChars:
    def test_redact_text_strips_ansi_but_keeps_newlines(self):
        from app.renderers import redact_text
        out = redact_text("line1\n\x1b[31mred\x1b[0m\x07\x00line2\tend")
        assert "\x1b" not in out and "\x07" not in out and "\x00" not in out
        assert "\n" in out and "\t" in out

    def test_csv_export_has_no_ansi(self):
        from app.models import Finding, Severity
        from app.renderers import render_csv
        f = Finding(title="t\x1b[2Jitle", severity=Severity.HIGH,
                    category="c", description="d\x07", evidence="e\x1b[31m",
                    url="https://e.com/", remediation="r")
        assert "\x1b" not in render_csv([f])


# ---------------------------------------------------------------------------
# Source maps (app/ripper.py)
# ---------------------------------------------------------------------------

class TestSourceMapHostile:
    def _ripper(self, tmp_path):
        from app.models import RipperSettings
        from app.ripper import WebRipper
        out = tmp_path / "out"
        out.mkdir()
        settings = RipperSettings(url="https://example.com", output_dir=str(out))
        return WebRipper(settings, progress_callback=lambda p: None), out

    @pytest.mark.parametrize("payload", [
        '["not", "a", "dict"]',
        '"just a string"',
        '{"sources": "notalist", "sourcesContent": "alsonot"}',
        '{"sources": [123, null, {"x": 1}], "sourcesContent": [1, 2, 3]}',
        '{"sources": ["a.js"], "sourcesContent": [{"nested": true}]}',
        "[" * 100_000 + "]" * 100_000,
    ])
    def test_malformed_source_map_does_not_crash(self, tmp_path, payload):
        ripper, _ = self._ripper(tmp_path)
        asyncio.run(ripper._handle_source_map(
            payload, "https://example.com/app.js.map"))


# ---------------------------------------------------------------------------
# Template regex ReDoS (app/templates/runner.py)
# ---------------------------------------------------------------------------

class TestTemplateRegexRedos:
    def test_catastrophic_pattern_does_not_hang(self):
        from app.templates.models import TemplateMatcher
        from app.templates.runner import _HTTPResult, _evaluate_matcher
        matcher = TemplateMatcher(type="regex", regex=[r"(a+)+$"])
        resp = _HTTPResult(status=200, headers={}, body="a" * 40 + "b")
        matched, _ = _evaluate_matcher(matcher, resp)
        assert matched is False

    def test_normal_regex_still_matches(self):
        from app.templates.models import TemplateMatcher
        from app.templates.runner import _HTTPResult, _evaluate_matcher
        matcher = TemplateMatcher(type="regex", regex=[r"version\s+\d+\.\d+"])
        resp = _HTTPResult(status=200, headers={}, body="version 1.2 here")
        matched, quote = _evaluate_matcher(matcher, resp)
        assert matched is True and quote


# ---------------------------------------------------------------------------
# Archive bombs in tool extraction (app/tools/base.py, installer.py)
# ---------------------------------------------------------------------------

def _zip_bytes(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members:
            zf.writestr(name, data)
    return buf.getvalue()


class TestArchiveBombs:
    def test_zip_total_uncompressed_cap(self, tmp_path, monkeypatch):
        import app.tools.base as base
        monkeypatch.setattr(base, "_MAX_EXTRACT_BYTES", 10_000, raising=False)
        archive = tmp_path / "bomb.zip"
        archive.write_bytes(_zip_bytes([("big.bin", b"A" * 200_000)]))
        dest = tmp_path / "dest"
        assert base._extract_zip(archive, dest) is False
        assert not (dest / "big.bin").exists()

    def test_zip_member_count_cap(self, tmp_path, monkeypatch):
        import app.tools.base as base
        monkeypatch.setattr(base, "_MAX_EXTRACT_MEMBERS", 5, raising=False)
        archive = tmp_path / "many.zip"
        archive.write_bytes(_zip_bytes([(f"f{i}.txt", b"x") for i in range(50)]))
        assert base._extract_zip(archive, tmp_path / "dest") is False

    def test_tar_total_uncompressed_cap(self, tmp_path, monkeypatch):
        import app.tools.base as base
        monkeypatch.setattr(base, "_MAX_EXTRACT_BYTES", 10_000, raising=False)
        archive = tmp_path / "bomb.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            data = b"A" * 200_000
            info = tarfile.TarInfo("big.bin")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        dest = tmp_path / "dest"
        assert base._extract_tar(archive, dest) is False
        assert not (dest / "big.bin").exists()

    def test_installer_zip_bomb_rejected(self, tmp_path, monkeypatch):
        import app.tools.installer as installer
        monkeypatch.setattr(installer, "_MAX_EXTRACT_BYTES", 10_000, raising=False)
        archive = tmp_path / "bomb.zip"
        archive.write_bytes(_zip_bytes([("big.bin", b"A" * 200_000)]))
        with zipfile.ZipFile(archive) as zf:
            with pytest.raises(RuntimeError):
                installer._safe_extract_zip(zf, str(tmp_path / "dest"))
        assert not (tmp_path / "dest" / "big.bin").exists()

    def test_small_archive_still_extracts(self, tmp_path):
        import app.tools.base as base
        archive = tmp_path / "ok.zip"
        archive.write_bytes(_zip_bytes([("a.txt", b"hello")]))
        dest = tmp_path / "dest"
        assert base._extract_zip(archive, dest) is True
        assert (dest / "a.txt").read_bytes() == b"hello"


class TestDeepJsonImports:
    def test_session_store_safe_loads_deep(self):
        from app.session_store import _safe_json_loads
        assert _safe_json_loads("[" * 100_000 + "]" * 100_000, {"d": 1}) == {"d": 1}

    def test_watch_diff_deep_json_is_value_error(self):
        from app.watch.diff import HistoricalDiffEngine
        with pytest.raises(ValueError):
            HistoricalDiffEngine._extract_findings("[" * 100_000 + "]" * 100_000)
