"""Client-side discovery scanner.

Parses downloaded JS bundles, inline scripts and source maps for SPA
routes, API calls, GraphQL operations, feature flags and hardcoded keys.
Routes/API calls are emitted as ``endpoints`` findings so the shared
discovery consumer (hypothesis planner, access/business scanners) picks
them up like any other discovered surface.  Key values are never stored:
findings carry only a hash fingerprint and length.
"""

from __future__ import annotations

import os
import time
from typing import List
from urllib.parse import urljoin, urlparse

from .base import BaseScanner
from ..client_discovery import (
    ClientSurface, analyze_client_code, analyze_source_map)
from ..models import Finding, ScanResult, Severity

_JS_EXTS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte")
_MAX_FILE_BYTES = 4_000_000  # framework bundles carry routes past 1-2MB


class ClientDiscoveryScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "client_discovery"

    @property
    def description(self) -> str:
        return ("Extracts SPA routes, API calls, GraphQL operations, "
                "feature flags and hardcoded keys from JS bundles/source maps")

    def _surface(self) -> ClientSurface:
        surface = ClientSurface()
        files = []
        if self._report:
            files = (getattr(self._report, "files", None)
                     or getattr(self._report, "downloaded_files", None) or [])
        _bytes = 0
        for f in files:
            if _bytes >= 20_000_000:
                break
            local = getattr(f, "local_path", "") or ""
            if getattr(f, "error", "") or not local:
                continue
            lower = local.lower()
            ct = (getattr(f, "content_type", "") or "").lower()
            is_map = lower.endswith(".map")
            is_js = lower.endswith(_JS_EXTS) or "javascript" in ct
            is_html = lower.endswith((".html", ".htm")) or "text/html" in ct
            if not (is_map or is_js or is_html):
                continue
            try:
                with open(local, "r", encoding="utf-8", errors="ignore") as fh:
                    content = fh.read(_MAX_FILE_BYTES)
            except OSError:
                continue
            _bytes += len(content)
            source = os.path.basename(local)
            if is_map:
                surface.merge(analyze_source_map(content, source=source))
            elif is_html:
                # Inline scripts only; markup itself is endpoint scanner turf.
                import re
                for m in re.finditer(
                        r"<script\b[^>]*>(.*?)</script>", content,
                        re.IGNORECASE | re.DOTALL):
                    if m.group(1).strip():
                        surface.merge(analyze_client_code(
                            m.group(1), source=source))
            else:
                surface.merge(analyze_client_code(content, source=source))
        return surface

    def scan(self) -> ScanResult:
        start = time.time()
        surface = self._surface()
        base = getattr(self._settings, "url", "") or ""

        def _full(path: str) -> str:
            if path.startswith(("http://", "https://")):
                return path
            if not base:
                return path
            # Relative API refs resolve under the app context path
            # (/WebGoat/service/...), not the origin root.
            from ..catalog_discovery import resolve_relative
            return resolve_relative(base, path)

        # Base-path containment: bundle/source-map route strings
        # that resolve to the origin root outside the declared
        # mount are vendored-library noise, not target surface.
        from ..scope_path import path_in_scope, scope_prefixes
        _prefixes = scope_prefixes(self._settings)
        _target_netloc = urlparse(base).netloc.lower()

        def _contained(url: str) -> bool:
            if not _prefixes:
                return True
            parsed = urlparse(url or "")
            if parsed.scheme.lower() not in ("http", "https"):
                return True
            if parsed.netloc.lower() != _target_netloc:
                return True
            return path_in_scope(parsed.path or "/", _prefixes)

        for route in surface.routes:
            if not _contained(_full(route)):
                continue
            self._add_finding(Finding(
                severity=Severity.INFO, category="endpoints", title=route,
                description="Client-side route discovered in JS bundle/source map",
                evidence=f"ROUTE {route}", url=_full(route),
                confidence="INFO",
                metadata={
                    "method": "ROUTE", "full_url": _full(route),
                    "source_files": ["client_discovery"],
                    "params": [p.lstrip(":") for p in route.split("/")
                               if p.startswith(":")],
                    "client_route": True,
                },
            ))
        for call in surface.api_calls:
            url = _full(call["url"])
            if not _contained(url):
                continue
            params = list(call.get("params") or [])
            self._add_finding(Finding(
                severity=Severity.INFO, category="endpoints",
                title=call["path"],
                description=(f"API call from client code: "
                             f"{call['method']} {call['url']}"),
                evidence=f"{call['method']} {call['url']}", url=url,
                confidence="INFO",
                metadata={
                    "method": call["method"], "full_url": url,
                    "source_files": [call.get("source") or "client_discovery"],
                    "params": params,
                    "param_sources": {p: "captured" for p in params},
                    "client_api_call": True,
                },
            ))
        for op in surface.graphql_operations:
            self._add_finding(Finding(
                severity=Severity.INFO, category="endpoints",
                title=f"GraphQL: {op['name']}",
                description=(f"GraphQL {op['operation_type']} operation "
                             f"'{op['name']}' found in client code"),
                evidence=op["name"], url=base, confidence="INFO",
                metadata={"type": "graphql_operation",
                          "operation_type": op["operation_type"],
                          "source_files": [op.get("source") or "client_discovery"]},
            ))
        if surface.feature_flags:
            self._add_finding(Finding(
                severity=Severity.INFO, category="client_discovery",
                title=f"Feature flags in client code ({len(surface.feature_flags)})",
                description=("Feature-flag names shipped to the client; "
                             "disabled features may still be reachable "
                             "server-side."),
                evidence=", ".join(surface.feature_flags[:20]),
                url=base, confidence="INFO",
                metadata={"feature_flags": list(surface.feature_flags)},
            ))
        for key in surface.hardcoded_keys:
            # Google browser API keys (Maps/Firebase/reCAPTCHA) are
            # public by design: INFO, verify restrictions, unless
            # unrestricted use is separately proven.
            is_google_browser_key = key.get("kind") == "google-api-key"
            self._add_finding(Finding(
                severity=(Severity.INFO if is_google_browser_key
                          else Severity.MEDIUM),
                category="client_discovery",
                title=f"Hardcoded key in client code: {key['name']}",
                description=("Secret-shaped value embedded in client code "
                             "(value redacted; fingerprint recorded). "
                             "Verify scope/permissions before treating "
                             "as exploitable."),
                evidence=(f"{key['kind']} fingerprint={key['fingerprint']} "
                          f"length={key['length']} source={key['source']}"),
                url=base, confidence="POSSIBLE",
                metadata={"hardcoded_key": dict(key),
                          "cwe": "CWE-798",
                          **({"browser_context": True,
                              "public_by_design": "likely",
                              "restriction_check_required": True}
                             if is_google_browser_key else {})},
            ))
        if surface.source_map_refs:
            self._add_finding(Finding(
                severity=Severity.LOW, category="client_discovery",
                title="Source maps referenced by client bundles",
                description=("Bundles reference source maps; if served, "
                             "original source (routes, comments, keys) "
                             "is recoverable."),
                evidence=", ".join(surface.source_map_refs[:10]),
                url=base, confidence="POSSIBLE",
                metadata={"source_map_refs": list(surface.source_map_refs),
                          "cwe": "CWE-540"},
            ))
        self._log(
            f"Client discovery: {len(surface.routes)} routes, "
            f"{len(surface.api_calls)} API calls, "
            f"{len(surface.graphql_operations)} GraphQL ops, "
            f"{len(surface.feature_flags)} flags, "
            f"{len(surface.hardcoded_keys)} hardcoded keys")
        return self._build_result(start, client_surface=surface.to_dict())
