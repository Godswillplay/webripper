"""
HTML form and OpenAPI/JSON schema passive security scanner for WebRipper Recon.

Analyzes downloaded HTML forms for CSRF vulnerabilities, insecure login forms,
hidden/readonly client-supplied field exposure, file upload risks, and external
form actions. Also passively inspects downloaded OpenAPI/Swagger and JSON Schema
documents for client-supplied price/total/amount/role-like fields without sending
any mutation requests.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Set, Tuple
from urllib.parse import urljoin, urlparse

from .base import BaseScanner
from ..models import Confidence, Finding, ScanResult, Severity

_RE_FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_RE_ACTION = re.compile(r"""(?<![\w-])action\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_RE_METHOD = re.compile(r"""(?<![\w-])method\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_RE_INPUT = re.compile(r"<input\b([^>]*)>", re.IGNORECASE)
_RE_TYPE = re.compile(r"""(?<![\w-])type\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_RE_NAME = re.compile(r"""(?<![\w-])name\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_RE_VALUE = re.compile(r"""(?<![\w-])value\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_RE_AUTOCOMPLETE = re.compile(r"""(?<![\w-])autocomplete\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_RE_BOOL_READONLY = re.compile(r"""(?<![\w-])readonly(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?(?=[\s/>]|$)""", re.IGNORECASE)
_RE_BOOL_DISABLED = re.compile(r"""(?<![\w-])disabled(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?(?=[\s/>]|$)""", re.IGNORECASE)

_RE_CAMEL_BOUNDARY = re.compile(r"([a-z0-9])([A-Z])")
_RE_SENSITIVE_FIELD = re.compile(
    r"(?:^|[_\-])("
    r"user_?id|account_?id|admin|is_?admin|is_?staff|is_?superuser|is_?owner"
    r"|role|roles|privilege|permission|permissions"
    r"|price|unit_?price|total|sub_?total|grand_?total|amount|cost"
    r"|discount|fee|tax|balance|credit|credits|internal"
    r")(?:[_\-]|$)"
)

_CSRF_NAMES = {
    "csrf", "csrftoken", "csrf_token", "_csrf", "_csrf_token", "csrf-token",
    "csrfmiddlewaretoken", "xsrf", "xsrf_token", "_token",
    "authenticity_token", "nonce", "__requestverificationtoken",
    "anti-forgery", "antiforgery",
}

_OPENAPI_HTTP_METHODS = ("get", "post", "put", "patch", "delete")
_MAX_SCHEMA_DEPTH = 6


def _extract_attr(pattern: re.Pattern, text: str, default: str = "") -> str:
    m = pattern.search(text)
    if not m:
        return default
    for g in m.groups():
        if g is not None:
            return g
    return default


def _normalize_field_name(name: str) -> str:
    """Split camelCase boundaries and lowercase for sensitive field matching."""
    return _RE_CAMEL_BOUNDARY.sub(r"\1_\2", (name or "").strip()).lower()


def _is_sensitive_field(name: str) -> bool:
    """Return True if a field name resembles a client-tamperable price/total/role attribute."""
    norm = _normalize_field_name(name)
    return bool(norm and _RE_SENSITIVE_FIELD.search(norm))


def _resolve_local_ref(doc: Dict[str, Any], ref: str) -> Any:
    """Resolve a local JSON Pointer reference (e.g. '#/components/schemas/Order')."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    node: Any = doc
    for part in ref[2:].split("/"):
        unescaped = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and unescaped in node:
            node = node[unescaped]
        else:
            return None
    return node


def _is_schema_document(doc: Any) -> bool:
    """Return True if parsed JSON looks like an OpenAPI/Swagger or JSON Schema document."""
    if not isinstance(doc, dict):
        return False
    if isinstance(doc.get("openapi"), str) and (
        isinstance(doc.get("paths"), dict) or isinstance(doc.get("components"), dict)
    ):
        return True
    if isinstance(doc.get("swagger"), str) and (
        isinstance(doc.get("paths"), dict) or isinstance(doc.get("definitions"), dict)
    ):
        return True
    if isinstance(doc.get("$schema"), str):
        return True
    if doc.get("type") == "object" and isinstance(doc.get("properties"), dict):
        return True
    for key in ("definitions", "$defs"):
        defs = doc.get(key)
        if isinstance(defs, dict) and any(
            isinstance(v, dict) and isinstance(v.get("properties"), dict) for v in defs.values()
        ):
            return True
    return False


class FormScanner(BaseScanner):
    """Analyzes HTML forms and OpenAPI/JSON schemas for CSRF, insecure submissions, and sensitive client-supplied fields."""

    @property
    def name(self) -> str:
        return "forms"

    @property
    def description(self) -> str:
        return "Analyzes HTML forms and OpenAPI/JSON schemas for CSRF, insecure login, sensitive client-supplied fields, and file uploads"

    def scan(self) -> ScanResult:
        start = time.time()
        html_exts = (".html", ".htm", ".php", ".asp", ".aspx", ".jsp")
        html_files = []
        json_files = []
        for f in self._get_downloaded_files():
            lower_lp = f.local_path.lower()
            ct = (getattr(f, "content_type", "") or "").lower()
            url_path = urlparse(getattr(f, "url", "") or "").path.lower()
            if lower_lp.endswith(html_exts) or "text/html" in ct or url_path.endswith(html_exts):
                html_files.append(f)
            elif lower_lp.endswith(".json") or "json" in ct or url_path.endswith(".json"):
                json_files.append(f)

        self._log(
            f"Scanning {len(html_files)} HTML files and {len(json_files)} JSON files for form/schema vulnerabilities..."
        )

        for f in html_files:
            self._scan_file(f.local_path, f.url)

        schemas_scanned = 0
        for f in json_files:
            if self._scan_schema_file(f.local_path, f.url):
                schemas_scanned += 1

        # Also inspect captured requests and discovered endpoint/path parameters
        # so business-logic field checks see every discovered route source.
        self._scan_discovered_endpoint_fields()

        self._log(f"Form scan complete: {len(self._findings)} findings")
        return self._build_result(
            start,
            files_scanned=len(html_files),
            schemas_scanned=schemas_scanned,
        )

    def _scan_discovered_endpoint_fields(self) -> None:
        """Passively flag sensitive client-supplied field names seen in captured requests and recon endpoints."""
        from urllib.parse import parse_qs

        seen: Set[Tuple[str, str]] = set()
        for existing in self._findings:
            meta = existing.metadata if isinstance(getattr(existing, "metadata", None), dict) else {}
            fname = str(meta.get("field_name", "") or "").lower()
            loc = str(meta.get("location") or meta.get("form_action") or existing.url or "").lower()
            if fname:
                seen.add((loc, fname))

        def _emit(field_name: str, endpoint_url: str, method: str, source_kind: str) -> None:
            key = (endpoint_url.lower(), field_name.lower())
            if key in seen:
                return
            seen.add(key)
            self._add_finding(Finding(
                severity=Severity.MEDIUM,
                category="forms",
                title=f"Client-supplied sensitive API field: {field_name}",
                description=(
                    f"Parameter '{field_name}' on {method} {endpoint_url} may allow client-side "
                    f"tampering if pricing, totals, or roles are not enforced server-side."
                ),
                evidence=f"{method} {endpoint_url} param={field_name}",
                url=endpoint_url,
                confidence=Confidence.POSSIBLE.value,
                remediation=(
                    "Do not trust client-supplied pricing, total, or authorization/role fields. "
                    "Compute totals and enforce roles strictly server-side."
                ),
                metadata={
                    "field_name": field_name,
                    "field_source": source_kind,
                    "location": f"{method} {endpoint_url}",
                    "method": method,
                    "cwe": "CWE-472",
                    "owasp": "A04:2021 Insecure Design",
                },
            ))

        # 1. Captured runtime requests (query strings + POST JSON/form bodies)
        for req in (getattr(self._report, "captured_requests", None) or []):
            if not isinstance(req, dict):
                continue
            u = str(req.get("url", "") or "").strip()
            if not u:
                continue
            method = str(req.get("method", "GET") or "GET").upper()
            parsed = urlparse(u)
            base_u = f"{parsed.scheme}://{parsed.netloc}{parsed.path}" if parsed.netloc else u
            for qname in parse_qs(parsed.query, keep_blank_values=True).keys():
                if _is_sensitive_field(qname):
                    _emit(qname, base_u, method, "captured_request_query")
            raw_body = req.get("post_data") or req.get("body")
            body_keys: List[str] = []
            if isinstance(raw_body, dict):
                body_keys = [str(k) for k in raw_body.keys()]
            elif isinstance(raw_body, str):
                s = raw_body.strip()
                if s.startswith("{"):
                    try:
                        parsed_body = json.loads(s)
                        if isinstance(parsed_body, dict):
                            body_keys = [str(k) for k in parsed_body.keys()]
                    except Exception:
                        pass
                elif "=" in s:
                    body_keys = list(parse_qs(s, keep_blank_values=True).keys())
            for bname in body_keys:
                if _is_sensitive_field(bname):
                    _emit(bname, base_u, method, "captured_request_body")

        # 2. Recon findings (EndpointScanner & PathScanner)
        if self._recon and hasattr(self._recon, "scan_results"):
            for sr in self._recon.scan_results:
                for f in getattr(sr, "findings", []) or []:
                    cat = getattr(f, "category", "")
                    if cat not in ("endpoints", "paths"):
                        continue
                    meta = f.metadata if isinstance(getattr(f, "metadata", None), dict) else {}
                    if meta.get("type") == "graphql_operation":
                        continue
                    ep_url = f.url or meta.get("full_url", "") or f.title
                    if not ep_url:
                        continue
                    method = str(meta.get("method", "GET") or "GET").upper()
                    inferred_set = {
                        str(ip).lower() for ip in (meta.get("inferred_params") or []) if isinstance(ip, str)
                    }
                    for pname in (meta.get("params") or []):
                        if isinstance(pname, str) and pname.lower() not in inferred_set and _is_sensitive_field(pname):
                            _emit(pname, ep_url, method, f"{cat}_metadata_param")
                    for jk in (meta.get("json_keys") or []):
                        if isinstance(jk, str) and _is_sensitive_field(jk):
                            _emit(jk, ep_url, method, f"{cat}_json_key")
                    for lp in (meta.get("link_params") or []):
                        if not isinstance(lp, dict):
                            continue
                        lp_url = str(lp.get("url", "") or ep_url)
                        for qname in (lp.get("params") or {}).keys():
                            if isinstance(qname, str) and _is_sensitive_field(qname):
                                _emit(qname, lp_url, "GET", f"{cat}_link_query")
                    for frm in (meta.get("forms") or []):
                        if not isinstance(frm, dict):
                            continue
                        f_action = str(frm.get("action", "") or ep_url)
                        f_method = str(frm.get("method", "GET") or "GET").upper()
                        f_fields = frm.get("fields") or []
                        has_csrf_field = False
                        has_pw_field = False
                        for fld in f_fields:
                            if not isinstance(fld, dict):
                                continue
                            fname = str(fld.get("name", "") or "").strip()
                            ftype = str(fld.get("type", "text") or "text").lower()
                            if ftype == "password":
                                has_pw_field = True
                            if ftype == "hidden" and fname.lower() in _CSRF_NAMES:
                                has_csrf_field = True
                            if fname and _is_sensitive_field(fname):
                                _emit(fname, f_action, f_method, f"{cat}_form_{ftype}")
                        if f_method == "POST" and not has_csrf_field:
                            csrf_key = (f_action.lower(), "__csrf__")
                            if csrf_key not in seen:
                                seen.add(csrf_key)
                                self._add_finding(Finding(
                                    severity=Severity.HIGH if has_pw_field else Severity.MEDIUM,
                                    category="forms",
                                    title="Form missing CSRF token",
                                    description=f"POST form at {f_action} has no anti-CSRF token.",
                                    evidence=f"POST {f_action} fields={[fl.get('name') for fl in f_fields if isinstance(fl, dict)]}",
                                    url=ep_url,
                                    remediation="Add a hidden CSRF token field validated server-side.",
                                    metadata={
                                        "form_action": f_action,
                                        "form_method": f_method,
                                        "field_source": f"{cat}_form",
                                        "cwe": "CWE-352",
                                        "owasp": "A01:2021 Broken Access Control",
                                    },
                                ))

    def _scan_file(self, filepath: str, url: str) -> None:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                html = f.read(500_000)
        except (OSError, IOError):
            return

        target_host = urlparse(self._settings.url).hostname or ""

        for form_match in _RE_FORM.finditer(html):
            form_html = form_match.group(0)
            form_attrs = form_match.group(1)
            form_body = form_match.group(2)

            action = _extract_attr(_RE_ACTION, form_attrs, "")
            method = (_extract_attr(_RE_METHOD, form_attrs, "GET") or "GET").upper()

            inputs = _RE_INPUT.findall(form_body)
            has_password = False
            has_csrf = False
            has_file = False
            sensitive_inputs: List[Tuple[str, str, str, str]] = []

            for inp_attrs in inputs:
                inp_type = (_extract_attr(_RE_TYPE, inp_attrs, "text") or "text").lower()
                inp_name_raw = _extract_attr(_RE_NAME, inp_attrs, "").strip()
                inp_name = inp_name_raw.lower()
                inp_value = _extract_attr(_RE_VALUE, inp_attrs, "")
                is_readonly = _RE_BOOL_READONLY.search(inp_attrs) is not None
                is_disabled = _RE_BOOL_DISABLED.search(inp_attrs) is not None

                if inp_type == "password":
                    has_password = True
                    ac_present = _RE_AUTOCOMPLETE.search(inp_attrs) is not None
                    ac_val = _extract_attr(_RE_AUTOCOMPLETE, inp_attrs, "").lower()
                    if not ac_present or ac_val not in ("off", "new-password", "current-password"):
                        self._add_finding(Finding(
                            severity=Severity.LOW,
                            category="forms",
                            title="Password field allows autocomplete",
                            description="Password field without autocomplete='off' may be cached by the browser.",
                            evidence=f"<input {inp_attrs[:150]}>",
                            file_path=filepath, url=url,
                            remediation="Add autocomplete='new-password' or autocomplete='off' to password fields.",
                            metadata={
                                "exploit": "On shared/public computers, browser autocomplete fills in saved passwords. An attacker who gains brief physical access can see autofilled credentials.",
                                "impact": "Credential exposure on shared devices",
                                "form_action": urljoin(url, action) if action else url,
                                "cwe": "CWE-524", "owasp": "A04:2021 Insecure Design",
                                "time_to_exploit": "~1 minute with physical access",
                            },
                        ))

                if inp_type == "file":
                    has_file = True

                if inp_type == "hidden":
                    if inp_name in _CSRF_NAMES:
                        has_csrf = True
                    elif inp_name_raw:
                        sensitive_inputs.append((inp_name_raw, inp_name, inp_value, "hidden"))
                elif is_readonly and not is_disabled and inp_name_raw and inp_type not in (
                    "submit", "button", "reset", "image", "file",
                ):
                    sensitive_inputs.append((inp_name_raw, inp_name, inp_value, "readonly"))

            # Resolve full action URL (form identity for dedup:
            # same form via crawl + catalog is one instance)
            full_action = urljoin(url, action) if action else url

            # CSRF check (POST forms without CSRF token)
            if method == "POST" and not has_csrf:
                sev = Severity.HIGH if has_password else Severity.MEDIUM
                self._add_finding(Finding(
                    severity=sev,
                    category="forms",
                    title="Form missing CSRF token",
                    description=f"POST form at {action or 'current page'} has no anti-CSRF token.",
                    evidence=form_html[:300],
                    file_path=filepath, url=url,
                    remediation="Add a hidden CSRF token field that is validated server-side. Use framework-provided CSRF protection (e.g., Django {% csrf_token %}, Rails authenticity_token).",
                    metadata={
                        "form_action": full_action,
                        "form_method": method,
                        "exploit": "Attacker creates evil.com with a hidden auto-submitting form: <form action='TARGET/change-password' method='POST'><input name='password' value='hacked123'></form><script>document.forms[0].submit()</script>. When a logged-in victim visits evil.com, their password is changed without their knowledge.",
                        "impact": "Account takeover via CSRF — attacker performs actions as the victim (password change, email change, fund transfer)",
                        "cwe": "CWE-352", "owasp": "A01:2021 Broken Access Control",
                        "time_to_exploit": "~5 minutes",
                    },
                ))

            # Login over HTTP
            if has_password and urlparse(full_action).scheme.lower() == "http":
                self._add_finding(Finding(
                    severity=Severity.CRITICAL,
                    category="forms",
                    title="Login form submits over HTTP",
                    description=f"Login form action is unencrypted HTTP: {full_action}",
                    evidence=f"action=\"{action or ''}\"",
                    file_path=filepath, url=url,
                    remediation="Change form action to HTTPS. Enforce HTTPS across the entire site with HSTS.",
                    metadata={
                        "exploit": "Attacker on the same network (WiFi, corporate LAN) runs Wireshark or tcpdump. When victim submits login, their username and password appear in plaintext in the network capture. Tools like Bettercap automate this with ARP spoofing.",
                        "impact": "Credential theft via network sniffing — full account compromise",
                        "form_action": full_action,
                        "cwe": "CWE-319", "owasp": "A02:2021 Cryptographic Failures",
                        "time_to_exploit": "~2 minutes on shared network",
                    },
                ))

            # External form action (including protocol-relative //evil.org)
            if action and ("://" in action or action.startswith("//")):
                action_host = urlparse(action).hostname or ""
                if action_host and target_host and action_host.lower() != target_host.lower():
                    self._add_finding(Finding(
                        severity=Severity.MEDIUM,
                        category="forms",
                        title="Form posts to external domain",
                        description=f"Form submits data to external domain: {action_host}",
                        evidence=f"action=\"{action}\"",
                        file_path=filepath, url=url,
                        remediation="Verify the external endpoint is trusted. Consider proxying through your own server.",
                        metadata={
                            "exploit": "If the external domain is compromised or the action URL is manipulated via DOM XSS, form data (including credentials) is sent to the attacker.",
                            "impact": "Data exfiltration to third party",
                            "cwe": "CWE-201", "owasp": "A04:2021 Insecure Design",
                            "time_to_exploit": "Depends on external domain compromise",
                        },
                    ))

            # File upload
            if has_file:
                self._add_finding(Finding(
                    severity=Severity.MEDIUM,
                    category="forms",
                    title="File upload form detected",
                    description="File upload may allow malicious file types if server-side validation is weak.",
                    evidence=form_html[:200],
                    file_path=filepath, url=url,
                    remediation="Validate file type, size, and content server-side. Store uploads outside the web root. Rename uploaded files. Scan for malware.",
                    metadata={
                        "exploit": "Attacker uploads a PHP webshell disguised as image.php.jpg or uses double extensions. If the server executes it, attacker gets remote code execution: system('whoami'), file access, database dumps, reverse shells.",
                        "impact": "Remote code execution if upload validation is bypassed",
                        "cwe": "CWE-434", "owasp": "A04:2021 Insecure Design",
                        "time_to_exploit": "~10 minutes to test bypass techniques",
                    },
                ))

            # Sensitive client-supplied hidden/readonly fields
            for hname_raw, hname_lower, hvalue, input_kind in sensitive_inputs:
                if _is_sensitive_field(hname_raw):
                    label = "hidden" if input_kind == "hidden" else "readonly"
                    title = f"Sensitive {label} field: {hname_lower}"
                    self._add_finding(Finding(
                        severity=Severity.MEDIUM,
                        category="forms",
                        title=title,
                        description=f"{label.capitalize()} field '{hname_raw}' contains a value that may be tampered with client-side.",
                        evidence=f"type=\"{input_kind}\" name=\"{hname_raw}\" value=\"{hvalue}\"",
                        file_path=filepath, url=url,
                        confidence=Confidence.POSSIBLE.value,
                        remediation="Never trust client-supplied hidden or readonly field values. Compute prices/totals and enforce roles strictly server-side.",
                        metadata={
                            "field_name": hname_raw,
                            "field_source": f"html_{input_kind}_input",
                            "form_action": action,
                            "form_method": method,
                            "exploit": "Attacker opens browser DevTools, modifies the hidden/readonly field value (e.g., changes role='user' to role='admin' or price='100' to price='1'), and submits. If the server trusts the field, the attacker escalates privileges or manipulates business logic.",
                            "impact": "Privilege escalation, price manipulation, or business logic bypass",
                            "cwe": "CWE-472", "owasp": "A04:2021 Insecure Design",
                            "time_to_exploit": "~1 minute with browser DevTools",
                        },
                    ))

    def _scan_schema_file(self, filepath: str, url: str) -> bool:
        """Passively inspect a downloaded OpenAPI/Swagger or JSON Schema file.

        Returns True if the file was recognized as a schema document.
        """
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read(2_000_000)
        except (OSError, IOError):
            return False

        stripped = raw.lstrip()
        if not stripped.startswith("{"):
            return False

        try:
            doc = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            return False

        if not _is_schema_document(doc):
            return False

        seen: Set[Tuple[str, str]] = set()

        def emit(
            field_name: str,
            field_path: str,
            location: str,
            source_kind: str,
            schema_node: Any,
            method: str = "",
        ) -> None:
            dedup_key = (location, field_path)
            if dedup_key in seen:
                return
            seen.add(dedup_key)

            type_hint = ""
            if isinstance(schema_node, dict) and isinstance(schema_node.get("type"), str):
                type_hint = f" (type={schema_node['type']})"
            evidence = f"{location} {field_path}{type_hint}"
            meta: Dict[str, Any] = {
                "field_name": field_name,
                "field_path": field_path,
                "field_source": source_kind,
                "location": location,
                "exploit": "Client submits a modified value for this price, total, amount, or role field; if the server binds or trusts it without server-side recalculation or authorization checks, business logic bypass or privilege escalation may occur.",
                "impact": "Price/total manipulation, privilege escalation, or mass-assignment/business logic bypass",
                "cwe": "CWE-472",
                "owasp": "A04:2021 Insecure Design",
            }
            if method:
                meta["method"] = method

            self._add_finding(Finding(
                severity=Severity.MEDIUM,
                category="forms",
                title=f"Client-supplied sensitive API field: {field_name}",
                description=f"Schema field '{field_path}' at {location} may allow client-side tampering if not enforced server-side.",
                evidence=evidence,
                file_path=filepath,
                url=url,
                confidence=Confidence.POSSIBLE.value,
                remediation="Do not trust client-supplied pricing, total, or authorization/role fields. Compute totals and enforce roles strictly server-side, and exclude server-owned attributes from writable request schemas.",
                metadata=meta,
            ))

        def walk_schema(
            schema_node: Any,
            location: str,
            source_kind: str,
            prefix: str = "",
            method: str = "",
            depth: int = 0,
            active_refs: Set[str] | None = None,
        ) -> None:
            if not isinstance(schema_node, dict) or depth > _MAX_SCHEMA_DEPTH:
                return
            refs = active_refs if active_refs is not None else set()

            ref = schema_node.get("$ref")
            if isinstance(ref, str):
                if ref in refs:
                    return
                target = _resolve_local_ref(doc, ref)
                if isinstance(target, dict):
                    next_refs = refs | {ref}
                    walk_schema(target, location, source_kind, prefix, method, depth + 1, next_refs)
                return

            for comb in ("allOf", "oneOf", "anyOf"):
                entries = schema_node.get(comb)
                if isinstance(entries, list):
                    for entry in entries:
                        walk_schema(entry, location, source_kind, prefix, method, depth + 1, refs)

            props = schema_node.get("properties")
            if isinstance(props, dict):
                for prop_name, prop_schema in props.items():
                    if not isinstance(prop_name, str):
                        continue
                    if isinstance(prop_schema, dict) and prop_schema.get("readOnly") is True:
                        continue
                    full_path = f"{prefix}.{prop_name}" if prefix else prop_name
                    if _is_sensitive_field(prop_name):
                        emit(prop_name, full_path, location, source_kind, prop_schema, method=method)
                    walk_schema(prop_schema, location, source_kind, full_path, method, depth + 1, refs)

            items = schema_node.get("items")
            if isinstance(items, dict):
                arr_prefix = f"{prefix}[]" if prefix else "[]"
                walk_schema(items, location, source_kind, arr_prefix, method, depth + 1, refs)

        paths = doc.get("paths")
        if isinstance(paths, dict) and paths:
            for api_path, path_item in paths.items():
                if not isinstance(path_item, dict):
                    continue
                path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
                for http_method in _OPENAPI_HTTP_METHODS:
                    op = path_item.get(http_method)
                    if not isinstance(op, dict):
                        continue
                    method_upper = http_method.upper()
                    op_location = f"{method_upper} {api_path}"

                    # OpenAPI 3.x requestBody
                    req_body = op.get("requestBody")
                    if isinstance(req_body, dict):
                        if isinstance(req_body.get("$ref"), str):
                            req_body = _resolve_local_ref(doc, req_body["$ref"])
                        content = req_body.get("content") if isinstance(req_body, dict) else None
                        if isinstance(content, dict):
                            for media_type, media_obj in content.items():
                                if isinstance(media_obj, dict) and isinstance(media_obj.get("schema"), dict):
                                    walk_schema(
                                        media_obj["schema"],
                                        f"{op_location} requestBody ({media_type})",
                                        "openapi_request_body",
                                        method=method_upper,
                                    )

                    # Parameters (path-level + operation-level)
                    op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
                    for param in list(path_params) + list(op_params):
                        if not isinstance(param, dict):
                            continue
                        if isinstance(param.get("$ref"), str):
                            param = _resolve_local_ref(doc, param["$ref"])
                        if not isinstance(param, dict):
                            continue
                        param_in = str(param.get("in", "")).lower()
                        if param_in == "body" and isinstance(param.get("schema"), dict):
                            walk_schema(
                                param["schema"],
                                f"{op_location} body",
                                "openapi_request_body",
                                method=method_upper,
                            )
                        elif param_in in ("query", "formdata", "header"):
                            pname = param.get("name")
                            if isinstance(pname, str) and _is_sensitive_field(pname):
                                pschema = param.get("schema") if isinstance(param.get("schema"), dict) else param
                                emit(
                                    pname,
                                    pname,
                                    f"{op_location} {param_in} parameter",
                                    "openapi_parameter",
                                    pschema,
                                    method=method_upper,
                                )
        else:
            # Standalone JSON Schema or OpenAPI/Swagger with schemas but no paths
            if isinstance(doc.get("properties"), dict):
                walk_schema(doc, doc.get("title") or "schema", "json_schema")
            for container_key in ("definitions", "$defs"):
                container = doc.get(container_key)
                if isinstance(container, dict):
                    for schema_name, schema_obj in container.items():
                        walk_schema(schema_obj, f"{container_key}.{schema_name}", "json_schema")
            components = doc.get("components")
            if isinstance(components, dict) and isinstance(components.get("schemas"), dict):
                for schema_name, schema_obj in components["schemas"].items():
                    walk_schema(schema_obj, f"components.schemas.{schema_name}", "json_schema")

        return True
