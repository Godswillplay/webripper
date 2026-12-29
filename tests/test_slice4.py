"""Tests for Slice 4: tool detector honesty and passive form/API schema analysis."""

from __future__ import annotations

import json
import socket
import sys
import urllib.request
from pathlib import Path

import pytest

from app.models import FileResult, ReconReport, RipReport, RipperSettings, ToolStatus
from app.report import generate_html_report
from app.scanners.forms import FormScanner
from app.tools import detector


# ---------------------------------------------------------------------------
# 1. Tool detector honesty
# ---------------------------------------------------------------------------


class TestToolDetectorHonesty:
    def test_working_script_reports_installed_and_version(self, tmp_path):
        script = tmp_path / "sqlmap.py"
        script.write_text(
            "import sys\nprint('sqlmap version 1.8.4')\nsys.exit(0)\n",
            encoding="utf-8",
        )

        ok, version, reason = detector._probe_tool(str(script), ["--version"], timeout=5)
        assert ok is True
        assert version == "1.8.4"
        assert reason == ""

    def test_working_script_without_numeric_version(self, tmp_path):
        script = tmp_path / "tool.py"
        script.write_text("print('custom build ok')\n", encoding="utf-8")

        ok, version, reason = detector._probe_tool(str(script), ["--version"], timeout=5)
        assert ok is True
        assert version == "installed"
        assert reason == ""

    def test_failing_script_reports_not_installed_with_reason(self, tmp_path):
        script = tmp_path / "broken.py"
        script.write_text(
            "import sys\n"
            "print('missing dependency foo', file=sys.stderr)\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )

        ok, version, reason = detector._probe_tool(str(script), ["--version"], timeout=5)
        assert ok is False
        assert version == ""
        assert "exited with code 1" in reason
        assert "missing dependency foo" in reason

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim test")
    def test_broken_cmd_shim_reports_not_installed_with_reason(self, tmp_path):
        shim = tmp_path / "broken_tool.cmd"
        shim.write_text(
            "@echo off\r\n"
            "nonexistent_webripper_interp_xyz.exe %*\r\n",
            encoding="utf-8",
        )

        ok, version, reason = detector._probe_tool(str(shim), ["--version"], timeout=5)
        assert ok is False
        assert version == ""
        assert reason != ""
        assert "exited with code" in reason

    def test_missing_perl_interpreter_reports_not_installed_with_reason(self, tmp_path, monkeypatch):
        script = tmp_path / "nikto.pl"
        script.write_text("#!/usr/bin/perl\nprint 'Nikto 2.5.0';\n", encoding="utf-8")
        monkeypatch.setattr(detector.shutil, "which", lambda _name: None)

        ok, version, reason = detector._probe_tool(str(script), ["-Version"], timeout=5)
        assert ok is False
        assert version == ""
        assert "missing interpreter" in reason
        assert "perl" in reason

    def test_timeout_reports_not_installed_with_reason(self, tmp_path):
        script = tmp_path / "slow.py"
        script.write_text("import time\ntime.sleep(5)\n", encoding="utf-8")

        ok, version, reason = detector._probe_tool(str(script), ["--version"], timeout=0.2)
        assert ok is False
        assert version == ""
        assert "timed out" in reason

    def test_unexecutable_garbage_binary_reports_not_installed_with_reason(self, tmp_path):
        fake_bin = tmp_path / ("fake.exe" if sys.platform == "win32" else "fake")
        fake_bin.write_text("not a real executable", encoding="utf-8")

        ok, version, reason = detector._probe_tool(str(fake_bin), ["--version"], timeout=5)
        assert ok is False
        assert version == ""
        assert reason != ""

    def test_detect_all_tools_working_failing_missing(self, tmp_path, monkeypatch):
        working = tmp_path / "sqlmap.py"
        working.write_text("print('1.9.2')\n", encoding="utf-8")

        failing = tmp_path / "failing.py"
        failing.write_text(
            "import sys\nprint('bad runtime shim', file=sys.stderr)\nsys.exit(2)\n",
            encoding="utf-8",
        )

        def fake_find(name: str):
            if name == "sqlmap":
                return str(working)
            if name == "httpx":
                return str(failing)
            return None

        monkeypatch.setattr(detector, "_find_tool", fake_find)

        statuses = {t.name: t for t in detector.detect_all_tools()}

        sqlmap = statuses["sqlmap"]
        assert sqlmap.installed is True
        assert sqlmap.version == "1.9.2"
        assert sqlmap.path == str(working)
        assert sqlmap.reason == ""
        assert "reason" not in sqlmap.to_dict()

        httpx = statuses["httpx"]
        assert httpx.installed is False
        assert httpx.version == ""
        assert httpx.path == str(failing)
        assert "exited with code 2" in httpx.reason
        assert "bad runtime shim" in httpx.reason
        assert httpx.to_dict()["reason"] == httpx.reason

        nmap = statuses["nmap"]
        assert nmap.installed is False
        assert nmap.path == ""
        assert "not found" in nmap.reason

    def test_report_renders_tool_failure_reason(self):
        recon = ReconReport(
            url="https://example.com",
            tool_status=[
                ToolStatus(
                    name="httpx",
                    installed=False,
                    path="/tmp/httpx",
                    reason="version command exited with code 127: missing lib",
                )
            ],
        )
        html = generate_html_report(recon)
        assert "version command exited with code 127: missing lib" in html


# ---------------------------------------------------------------------------
# 2. Passive HTML form & OpenAPI/JSON schema analysis
# ---------------------------------------------------------------------------


def _forbid_network(monkeypatch):
    def _boom(*_args, **_kwargs):
        raise AssertionError("Passive FormScanner must not make network requests")

    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)


class TestPassiveFormAndSchemaAnalysis:
    def test_html_hidden_and_readonly_sensitive_fields(self, tmp_path, monkeypatch):
        _forbid_network(monkeypatch)
        page = tmp_path / "checkout.html"
        page.write_text(
            """
            <form action="/checkout" method="POST">
                <input type="hidden" name="csrf_token" value="safe-token">
                <input type="hidden" name="product_sku" value="SKU-123">
                <input type="hidden" name="price" value="99.99">
                <input type="hidden" name="total">
                <input type="hidden" name="amount" value="50">
                <input type="hidden" name="totalAmount" value="149.99">
                <input type="hidden" name="role" value="user">
                <input type="hidden" name="is_admin" value="false">
                <input type="text" name="unit_price" value="10.00" readonly>
                <input type="text" name="discount" value="5" disabled>
            </form>
            """,
            encoding="utf-8",
        )
        report = RipReport(url="https://shop.local/checkout")
        report.files.append(
            FileResult(
                url="https://shop.local/checkout",
                local_path=str(page),
                content_type="text/html",
            )
        )

        res = FormScanner(report, RipperSettings(url="https://shop.local")).scan()
        hidden_by_name = {
            f.metadata["field_name"]: f
            for f in res.findings
            if f.metadata.get("field_source") == "html_hidden_input"
        }
        assert set(hidden_by_name.keys()) == {
            "price",
            "total",
            "amount",
            "totalAmount",
            "role",
            "is_admin",
        }
        for name, finding in hidden_by_name.items():
            assert finding.confidence == "POSSIBLE"
            assert finding.category == "forms"
            assert name in finding.evidence
            assert finding.metadata["cwe"] == "CWE-472"
            assert finding.metadata["form_method"] == "POST"

        # Readonly input is submitted and flagged; disabled input is not submitted
        readonly_findings = [
            f for f in res.findings if f.metadata.get("field_source") == "html_readonly_input"
        ]
        assert len(readonly_findings) == 1
        assert readonly_findings[0].metadata["field_name"] == "unit_price"
        assert readonly_findings[0].confidence == "POSSIBLE"
        assert all(f.metadata.get("field_name") != "discount" for f in res.findings)

    def test_openapi3_flags_request_fields_and_skips_readonly_and_response_only(
        self, tmp_path, monkeypatch
    ):
        _forbid_network(monkeypatch)
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "Shop API", "version": "1.0.0"},
            "paths": {
                "/api/orders": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {"$ref": "#/components/schemas/OrderResponse"}
                                    }
                                },
                            }
                        }
                    },
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/CreateOrder"}
                                }
                            }
                        }
                    },
                },
                "/api/users": {
                    "patch": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "display_name": {"type": "string"},
                                            "role": {"type": "string"},
                                            "is_admin": {"type": "boolean"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                },
                "/api/checkout": {
                    "get": {
                        "parameters": [
                            {"name": "discount", "in": "query", "schema": {"type": "number"}},
                            {"name": "currency", "in": "query", "schema": {"type": "string"}},
                        ]
                    }
                },
            },
            "components": {
                "schemas": {
                    "CreateOrder": {
                        "type": "object",
                        "properties": {
                            "description": {"type": "string"},
                            "price": {"type": "number"},
                            "totalAmount": {"type": "number"},
                            "total": {"type": "number", "readOnly": True},
                            "items": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "sku": {"type": "string"},
                                        "unit_price": {"type": "number"},
                                    },
                                },
                            },
                        },
                    },
                    "OrderResponse": {
                        "type": "object",
                        "properties": {
                            "amount": {"type": "number"},
                            "total": {"type": "number"},
                        },
                    },
                }
            },
        }
        spec_file = tmp_path / "openapi.json"
        spec_file.write_text(json.dumps(spec), encoding="utf-8")

        report = RipReport(url="https://shop.local")
        report.files.append(
            FileResult(
                url="https://shop.local/openapi.json",
                local_path=str(spec_file),
                content_type="application/json",
            )
        )

        res = FormScanner(report, RipperSettings(url="https://shop.local")).scan()
        assert res.metadata["schemas_scanned"] == 1

        field_paths = {f.metadata["field_path"] for f in res.findings}
        assert field_paths == {
            "price",
            "totalAmount",
            "items[].unit_price",
            "role",
            "is_admin",
            "discount",
        }
        for finding in res.findings:
            assert finding.confidence == "POSSIBLE"
            assert finding.evidence
            assert finding.metadata["cwe"] == "CWE-472"
            assert finding.url == "https://shop.local/openapi.json"

    def test_swagger2_and_standalone_json_schema(self, tmp_path, monkeypatch):
        _forbid_network(monkeypatch)
        swagger = {
            "swagger": "2.0",
            "paths": {
                "/pay": {
                    "post": {
                        "parameters": [
                            {
                                "in": "body",
                                "name": "body",
                                "schema": {"$ref": "#/definitions/CheckoutBody"},
                            },
                            {"in": "formData", "name": "isAdmin", "type": "boolean"},
                        ]
                    }
                }
            },
            "definitions": {
                "CheckoutBody": {
                    "type": "object",
                    "properties": {
                        "amount": {"type": "number"},
                        "note": {"type": "string"},
                    },
                }
            },
        }
        json_schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "UserUpdate",
            "type": "object",
            "properties": {
                "username": {"type": "string"},
                "role": {"type": "string"},
                "balance": {"type": "number", "readOnly": True},
            },
        }
        swagger_path = tmp_path / "swagger.json"
        schema_path = tmp_path / "user.schema.json"
        swagger_path.write_text(json.dumps(swagger), encoding="utf-8")
        schema_path.write_text(json.dumps(json_schema), encoding="utf-8")

        report = RipReport(url="https://shop.local")
        report.files.append(
            FileResult(
                url="https://shop.local/swagger.json",
                local_path=str(swagger_path),
                content_type="application/json",
            )
        )
        report.files.append(
            FileResult(
                url="https://shop.local/user.schema.json",
                local_path=str(schema_path),
                content_type="application/schema+json",
            )
        )

        res = FormScanner(report, RipperSettings(url="https://shop.local")).scan()
        assert res.metadata["schemas_scanned"] == 2

        found = {f.metadata["field_name"] for f in res.findings}
        assert found == {"amount", "isAdmin", "role"}
        assert all(f.confidence == "POSSIBLE" for f in res.findings)

    def test_non_schema_json_and_invalid_json_ignored(self, tmp_path, monkeypatch):
        _forbid_network(monkeypatch)
        data_json = tmp_path / "product.json"
        data_json.write_text(json.dumps({"price": 10, "role": "display"}), encoding="utf-8")
        bad_json = tmp_path / "broken.json"
        bad_json.write_text("{not valid json", encoding="utf-8")

        report = RipReport(url="https://shop.local")
        report.files.append(
            FileResult(url="https://shop.local/product.json", local_path=str(data_json))
        )
        report.files.append(
            FileResult(url="https://shop.local/broken.json", local_path=str(bad_json))
        )

        res = FormScanner(report, RipperSettings(url="https://shop.local")).scan()
        assert res.metadata["schemas_scanned"] == 0
        assert res.findings == []

    def test_cyclic_ref_terminates_cleanly(self, tmp_path, monkeypatch):
        _forbid_network(monkeypatch)
        cyclic = {
            "openapi": "3.0.0",
            "paths": {
                "/api/node": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Node"}
                                }
                            }
                        }
                    }
                }
            },
            "components": {
                "schemas": {
                    "Node": {
                        "type": "object",
                        "properties": {
                            "price": {"type": "number"},
                            "parent": {"$ref": "#/components/schemas/Node"},
                        },
                    }
                }
            },
        }
        spec_file = tmp_path / "cyclic.json"
        spec_file.write_text(json.dumps(cyclic), encoding="utf-8")

        report = RipReport(url="https://shop.local")
        report.files.append(
            FileResult(url="https://shop.local/cyclic.json", local_path=str(spec_file))
        )

        res = FormScanner(report, RipperSettings(url="https://shop.local")).scan()
        assert [f.metadata["field_name"] for f in res.findings] == ["price"]
