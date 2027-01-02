"""
ExposedFilesValidator — Proof-based verification for exposed files and path candidates.

Methodology:
  1. Sends a request to a randomized non-existent path to detect soft-404 / catch-all routing.
  2. Sends a request to the target sensitive path candidate (e.g. /.git/HEAD, /.env, /config.json).
  3. Rejects false positives:
     - Target does not return HTTP 200.
     - Soft-404 detected and target response is identical or highly similar to the catch-all page.
     - Content is generic HTML (e.g. <!DOCTYPE html>) when a non-HTML file was requested.
  4. Confirms ONLY if:
     - Target path returns HTTP 200.
     - Target response is distinct from baseline.
     - Target response contains authentic content signatures (.git/HEAD 'ref: refs/', .env KEY=value, valid non-empty JSON, SQL dump statements).
"""

from __future__ import annotations

import difflib
import json
import re
import urllib.parse
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urljoin, urlparse

from ..models import Finding
from .base import BaseValidator, HTTPResponse
from .negative_control import fired_control, silent_control


_RANDOM_BASELINE_PATH = "/wr_probe_nonexistent_catchall_404_test_7f9b8c"


class ExposedFilesValidator(BaseValidator):
    """Validator for candidate exposed files and sensitive paths."""

    name = "exposed_files"

    def can_validate(self, finding: Finding) -> bool:
        """Match exposed files and sensitive path candidates strictly by category."""
        cat = (finding.category or "").lower()
        return cat in ("paths", "exposed_files")

    def validate(self, finding: Finding) -> Finding:
        """Perform soft-404 detection, distinctness check, and authentic signature verification."""
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        orig_status = meta.get("status_code", meta.get("status"))
        try:
            orig_status_int = int(orig_status) if orig_status is not None else None
        except (TypeError, ValueError):
            orig_status_int = None

        if orig_status_int in (301, 302, 303, 307, 308, 403):
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                f"Skipped verification: path returned HTTP {orig_status_int} (redirect/forbidden does not confirm exposed content)."
            )
            return finding

        target_url = finding.url or meta.get("url", "")
        if not target_url:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "No target URL provided for path verification."
            return finding

        parsed = urlparse(target_url)
        if not parsed.scheme or not parsed.netloc:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "Invalid or schemeless target URL for path verification."
            return finding

        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        parent_dir = parsed.path.rsplit("/", 1)[0] + "/" if "/" in parsed.path else "/"
        if not parent_dir.startswith("/"):
            parent_dir = "/" + parent_dir
        baseline_url = f"{base_origin}{parent_dir}{_RANDOM_BASELINE_PATH.lstrip('/')}"

        # -------------------------------------------------------------------
        # 1. Baseline Request to Detect Soft-404 / Catch-All
        # -------------------------------------------------------------------
        baseline = self.send_request(baseline_url, method="GET", allow_redirects=False)
        is_soft_404 = (baseline.status == 200)

        # -------------------------------------------------------------------
        # 2. Target Path Request
        # -------------------------------------------------------------------
        target_resp = self.send_request(target_url, method="GET", allow_redirects=False)

        if target_resp.status != 200:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = (
                f"Target path returned HTTP {target_resp.status} (expected 200 for exposed file verification)."
            )
            return finding

        # -------------------------------------------------------------------
        # 3. Distinctness from Baseline Check
        # -------------------------------------------------------------------
        if is_soft_404:
            # If server serves 200 for random non-existent paths, target MUST diverge
            if target_resp.body_hash == baseline.body_hash:
                finding.confidence = "POSSIBLE"
                finding.metadata["validation_note"] = (
                    "Soft-404 catch-all detected: target response body is identical to non-existent path baseline."
                )
                return finding

            # Compute similarity ratio
            matcher = difflib.SequenceMatcher(None, baseline.body[:2000], target_resp.body[:2000])
            similarity = matcher.ratio()
            if similarity > 0.85:
                finding.confidence = "POSSIBLE"
                finding.metadata["validation_note"] = (
                    f"Soft-404 catch-all detected: target body has {similarity:.1%} similarity to 404 template."
                )
                return finding

        # -------------------------------------------------------------------
        # 4. Authentic Signature Verification
        # -------------------------------------------------------------------
        sig_verified, sig_name, sig_detail = self._verify_authentic_signature(parsed.path, target_resp.body)

        if not sig_verified:
            finding.confidence = "POSSIBLE"
            # Existence was observed; exposure was not proven.
            finding.metadata["verified"] = False
            finding.metadata["existence_only"] = True
            finding.metadata["validation_note"] = (
                f"Path returned HTTP 200 but failed authentic content signature verification ({sig_detail})."
            )
            return finding

        # -------------------------------------------------------------------
        # 5. Proof Packaging & Verification
        # -------------------------------------------------------------------
        verbatim_quote: Optional[str] = None
        if sig_detail and sig_detail in target_resp.body:
            verbatim_quote = sig_detail
        elif sig_detail.startswith("Matched: "):
            cand = sig_detail[len("Matched: "):]
            if cand and cand in target_resp.body:
                verbatim_quote = cand
        elif sig_detail == "[core] section found" and "[core]" in target_resp.body:
            verbatim_quote = "[core]"

        resp_info: Dict[str, Any] = {
            "status": target_resp.status,
            "body_hash": target_resp.body_hash,
            "content_length": len(target_resp.body),
            "content_type": target_resp.header("content-type"),
            "signature_verified": sig_name,
        }
        if verbatim_quote:
            idx = target_resp.body.find(verbatim_quote)
            s_start = max(0, idx - 200)
            s_end = min(len(target_resp.body), idx + len(verbatim_quote) + 200)
            resp_info["body_snippet"] = target_resp.body[s_start:s_end]
            resp_info["headers"] = dict(target_resp.raw_headers or target_resp.headers)

        self.package_proof(
            finding=finding,
            request_info={
                "method": "GET",
                "url": target_url,
                "verification_type": "soft404_differential_authentic_signature",
            },
            response_info=resp_info,
            observed_delta=(
                f"Target path returned HTTP 200 with authentic {sig_name} signature ('{sig_detail}'). "
                f"Distinct from non-existent path baseline (baseline status: {baseline.status}, "
                f"body length delta: {len(target_resp.body) - len(baseline.body):+d} bytes)."
            ),
            extra={
                "soft_404_detected_on_host": is_soft_404,
                "signature_name": sig_name,
            },
            evidence_quote=verbatim_quote,
            negative_control=(
                fired_control if verbatim_quote
                and verbatim_quote in baseline.body
                else silent_control)(
                    "nonexistent_path_baseline",
                    baseline_status=baseline.status,
                    baseline_url=baseline_url,
                    soft_404=is_soft_404),
        )
        return finding

    def _verify_authentic_signature(self, path: str, body: str) -> Tuple[bool, str, str]:
        """Verify that body contains authentic signatures appropriate for the requested path."""
        path_lower = path.lower()
        body_stripped = body.strip()
        body_lower = body_stripped.lower()

        # Reject HTML catch-all for binary/config requests
        is_html = (
            body_lower.startswith("<!doctype html")
            or body_lower.startswith("<html")
            or ("<head>" in body_lower and "<body>" in body_lower)
        )

        # 1. Git Repository
        if ".git/head" in path_lower:
            if "ref: refs/" in body:
                return True, "Git HEAD Reference", "ref: refs/"
            return False, "Git HEAD", "Missing 'ref: refs/' signature"

        if ".git/config" in path_lower:
            if "[core]" in body:
                return True, "Git Config File", "[core] section found"
            return False, "Git Config", "Missing '[core]' section"

        # 2. Environment Variables (.env)
        if ".env" in path_lower:
            if is_html:
                return False, ".env File", "HTML response body received instead of env key=value pairs"
            bait_vals = (
                "changeme", "placeholder", "example", "dummy", "sample",
                "your_key", "your_token", "your_password", "your-api-key",
                "your_api_key", "akiaiosfodnn7example", "process.env.", "os.environ",
                "todo", "replace_me", "insert_key_here",
            )
            for env_match in re.finditer(r'^[A-Z0-9_]{2,}\s*=\s*(.+)$', body, re.MULTILINE):
                val = env_match.group(1).strip().strip('"\'')
                val_l = val.lower()
                if not val or any(b in val_l for b in bait_vals):
                    continue
                return True, "Environment Variables (.env)", f"Matched: {env_match.group(0)[:30]}"
            return False, ".env File", "No valid non-placeholder KEY=value pairs found"

        # 3. JSON Configuration or OpenAPI / Swagger
        if path_lower.endswith(".json") or "swagger" in path_lower or "openapi" in path_lower:
            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    error_envelope_keys = frozenset({
                        "error", "err", "errors", "message", "msg", "detail", "details",
                        "status", "status_code", "statuscode", "code", "ok", "success",
                        "path", "timestamp", "trace", "request_id",
                    })
                    keys_l = {str(k).lower() for k in data.keys()}
                    has_err_signal = bool(keys_l & {"error", "err", "errors", "status", "status_code", "statuscode", "code", "detail"})
                    if has_err_signal and keys_l <= error_envelope_keys:
                        return False, "JSON Error Response", "Generic JSON error/status envelope"
                    # Check for non-trivial JSON structure (not generic error JSON)
                    if any(k in data for k in ("openapi", "swagger", "paths", "info", "database", "secret", "version", "name")):
                        return True, "Valid JSON Config/Schema", f"Keys: {list(data.keys())[:5]}"
                    if len(data) >= 2:
                        return True, "Valid JSON Structure", f"Keys: {list(data.keys())[:5]}"
                elif isinstance(data, list) and len(data) > 0:
                    return True, "Valid JSON List", f"Length: {len(data)}"
            except Exception:
                pass
            if path_lower.endswith(".json"):
                return False, "JSON File", "Invalid JSON syntax"

        # 4. SQL Dumps & Backup Files (.sql, .dump, .bak)
        if any(path_lower.endswith(ext) for ext in (".sql", ".dump")):
            sql_match = re.search(r'\b(CREATE TABLE|INSERT INTO|DROP TABLE|BEGIN TRANSACTION)\b', body, re.IGNORECASE)
            if sql_match:
                return True, "SQL Dump File", sql_match.group(0)
            return False, "SQL Backup", "Missing SQL DDL/DML statements"

        if any(path_lower.endswith(ext) for ext in (".bak", ".old", ".orig", ".backup", ".swp")):
            if is_html:
                return False, "Backup File", "HTML response body received instead of backup file"
            sql_match = re.search(r'\b(CREATE TABLE|INSERT INTO|DROP TABLE|BEGIN TRANSACTION)\b', body, re.IGNORECASE)
            if sql_match:
                return True, "SQL Backup File", sql_match.group(0)
            cfg_match = re.search(
                r'(?:<\?php|\bdefine\s*\(|DB_PASS|SECRET_KEY|API_KEY|\[core\]|\[database\]|^[A-Z0-9_]{2,}\s*=\s*.+|(?:password|secret|token)\s*[:=]\s*\S+)',
                body,
                re.IGNORECASE | re.MULTILINE,
            )
            if cfg_match:
                return True, "Backup Config/Source File", cfg_match.group(0)[:40]
            if body.startswith(("PK\x03\x04", "\x1f\x8b")):
                return True, "Backup Archive/Data File", f"Size: {len(body_stripped)} bytes"
            return False, "Backup File", "Missing authentic backup/config/source signatures"

        # 5. PHP Info
        if "phpinfo" in path_lower:
            if "php version" in body_lower and ("configuration" in body_lower or "php extension" in body_lower):
                return True, "phpinfo() Diagnostic", "PHP Version & Configuration tables confirmed"
            return False, "phpinfo()", "Missing PHP diagnostic signatures"

        # 6. Legitimate HTML Diagnostic / Admin / API UI Endpoints
        if ("swagger" in path_lower or "openapi" in path_lower) and is_html:
            if any(k in body_lower for k in ("swagger-ui", "swaggeruibundle", "openapi", "redoc")):
                return True, "Swagger / OpenAPI UI", "Swagger/OpenAPI UI assets confirmed"
            return False, "Swagger UI", "Missing Swagger/OpenAPI UI markers"

        if "phpmyadmin" in path_lower:
            if "phpmyadmin" in body_lower and any(k in body_lower for k in ("pma_", "welcome to phpmyadmin", "<form", "server:")):
                return True, "phpMyAdmin Interface", "phpMyAdmin interface markers confirmed"
            return False, "phpMyAdmin", "Missing phpMyAdmin markers"

        if "server-status" in path_lower:
            if any(k in body_lower for k in ("apache server status", "server uptime", "total accesses", "requests currently being processed")):
                return True, "Apache Server Status", "Apache server-status telemetry confirmed"
            return False, "Apache Server Status", "Missing server-status telemetry"

        if "elmah" in path_lower:
            elmah_markers = ("error log for", "asp.net error log", "<errorlog", "powered by elmah")
            if any(m in body_lower for m in elmah_markers) or (
                "elmah" in body_lower and "status code" in body_lower and is_html
            ):
                return True, "ELMAH Error Log", "ELMAH diagnostic log confirmed"
            return False, "ELMAH", "Missing ELMAH signatures"

        if any(k in path_lower for k in ("/console", "/h2-console", "/web-console")):
            if any(k in body_lower for k in ("werkzeug", "interactive console", "h2 console", "jboss", "management console", "jdbc:h2")):
                return True, "Exposed Debug/Admin Console", "Console interface signatures confirmed"
            return False, "Console Endpoint", "Missing console signatures"

        if any(seg in path_lower for seg in ("/admin", "/administrator", "/wp-admin", "/dashboard")):
            if not is_html:
                return False, "Admin Endpoint", "Non-HTML response without administrative UI signatures"
            not_found_markers = ("404 not found", "page not found", "cannot get", "not found</title>")
            if any(nf in body_lower for nf in not_found_markers):
                return False, "Admin Endpoint", "Generic 404 response"
            has_password_input = bool(re.search(r"<input\b[^>]*\btype\s*=\s*['\"]?password\b", body_lower))
            strong_admin_markers = (
                "admin panel", "control panel", "django administration",
                "phpmyadmin", "adminer", "cpanel", "wp-login",
            )
            title_m = re.search(r"<title[^>]*>(.*?)</title>", body_lower, re.S)
            title_admin = bool(
                title_m and any(w in title_m.group(1) for w in ("admin", "login", "sign in", "console", "dashboard"))
            )
            if has_password_input or title_admin or any(am in body_lower for am in strong_admin_markers):
                return True, "Admin / Management Endpoint", "Administrative interface signatures confirmed"
            return False, "Admin Endpoint", "Generic page missing administrative UI signatures"

        # 6.4 Prometheus metrics exposition: HELP/TYPE + samples is
        # authentic telemetry (process/runtime internals), wherever
        # it is mounted. A lone word "metrics" is not enough.
        if ("# HELP " in body and "# TYPE " in body
                and re.search(r"^[a-zA-Z_:][a-zA-Z0-9_:]*"
                              r"(\{[^}]*\})?\s+[0-9.eE+-]+\s*$",
                              body, re.MULTILINE)):
            m = re.search(r"# (?:HELP|TYPE) [^\n]+", body)
            return True, "Prometheus Metrics Exposition", \
                m.group(0) if m else "# HELP"

        # 6.5 Directory Listing (Autoindex)
        from ..scanners.paths import detect_directory_listing
        dir_snippet = detect_directory_listing(body)
        if dir_snippet:
            return True, "Directory Listing (Autoindex)", dir_snippet

        # 7. Specific sensitive-content signatures, any path: private
        # keys, credential material and config secrets are proof of
        # exposure wherever they appear.
        secret_bait = (
            "akiaiosfodnn7example", "changeme", "placeholder", "example",
            "dummy", "sample", "process.env", "os.environ", "your_", "todo",
        )
        for secret_match in re.finditer(
            r"(-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----|"
            r"aws_secret_access_key\s*=\s*\S+|AKIA[0-9A-Z]{16}|"
            r"(?:DB_PASS(?:WORD)?|SECRET_KEY|API_SECRET|PRIVATE_KEY)\s*[:=]\s*\S+|"
            r"^[^:\s]+:\$(?:apr1|1|5|6|2[aby])\$[^:\s]+)",
            body, re.IGNORECASE | re.MULTILINE,
        ):
            hit = secret_match.group(0)
            hit_l = hit.lower()
            if any(b in hit_l for b in secret_bait):
                continue
            return True, "Sensitive Credential Material", hit[:40]

        # 8. Endpoint existence is NOT a vulnerability proof.  A generic
        # non-HTML 200 (e.g. an ordinary JSON API endpoint such as
        # /checkout or /profile) only proves the endpoint exists, so it
        # must never be upgraded to VERIFIED without a sensitive
        # signature above.
        return False, "Endpoint Existence Only", (
            "Path returned HTTP 200 but no sensitive-content signature; "
            "existence alone is not an exposed-file proof")
