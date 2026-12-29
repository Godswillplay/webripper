"""
Anomaly channel for WebRipper Recon.

Captures non-vulnerability operational anomalies observed during probing:
  - HTTP 5xx server error responses
  - Stack-trace-like response bodies (Python, Java, Node.js, .NET, PHP, Ruby, Go)

Anomalies are stored and reported separately from security findings and are
NEVER counted as vulnerabilities, severity totals, or risk score inputs.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .models import Anomaly


# Compiled (signature_label, regex) patterns for stack-trace detection.
_STACK_TRACE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "python_traceback",
        re.compile(r"Traceback \(most recent call last\):", re.MULTILINE),
    ),
    (
        "java_stack_trace",
        re.compile(
            r"(?:\b(?:java|javax|jakarta|org\.springframework)\.[A-Za-z0-9_.$]*(?:Exception|Error)\b[^\n]*\n\s*at\s+[A-Za-z0-9_.$]+\()"
            r"|(?:\bat\s+[a-zA-Z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\))",
            re.MULTILINE,
        ),
    ),
    (
        "nodejs_stack_trace",
        re.compile(
            r"(?:\b(?:TypeError|ReferenceError|SyntaxError|RangeError|URIError|Error):[^\n]*\n(?:\s+at\s+[^\n]+\n?){1,})",
            re.MULTILINE,
        ),
    ),
    (
        "dotnet_stack_trace",
        re.compile(
            r"(?:Server Error in '/' Application\.)"
            r"|(?:\bSystem\.[A-Za-z0-9_.]*Exception:[^\n]*)"
            r"|(?:\bat\s+[A-Za-z0-9_.<>`]+\([^)]*\)\s+in\s+[^\n]+:line\s+\d+)",
            re.MULTILINE,
        ),
    ),
    (
        "php_stack_trace",
        re.compile(
            r"(?:\b(?:Fatal error|Parse error|Uncaught Error|Uncaught Exception)\b[^\n]*\bon line \d+)"
            r"|(?:Stack trace:\s*\r?\n\s*#0\s+)",
            re.MULTILINE,
        ),
    ),
    (
        "ruby_stack_trace",
        re.compile(r"[^\s:]+\.rb:\d+:in\s+[`'][^'`]+[`']", re.MULTILINE),
    ),
    (
        "go_stack_trace",
        re.compile(r"(?:\bgoroutine \d+ \[[^\]]+\]:)|(?:\bpanic:\s+[^\n]+\n\s*goroutine\b)", re.MULTILINE),
    ),
    (
        "generic_exception_frame",
        re.compile(r"(?:^\s*at\s+[^\n(]+\([^\n)]+:\d+:\d+\)\s*$)", re.MULTILINE),
    ),
)


def detect_stack_trace(body: str, max_snippet: int = 300) -> Optional[Tuple[str, str]]:
    """Return ``(signature, snippet)`` if *body* looks like a stack trace, else ``None``."""
    if not body or not isinstance(body, str):
        return None
    sample = body[:65536]
    for label, pattern in _STACK_TRACE_PATTERNS:
        m = pattern.search(sample)
        if m:
            start = max(0, m.start() - 20)
            end = min(len(sample), m.end() + 180)
            snippet = sample[start:end].strip()
            if len(snippet) > max_snippet:
                snippet = snippet[:max_snippet]
            return label, snippet
    return None


def classify_response_anomaly(
    status: int,
    body: str = "",
    url: str = "",
    scanner: str = "",
    metadata: Optional[Dict[str, Any]] = None,
) -> List[Anomaly]:
    """Classify an HTTP probe response into zero or more operational anomalies.

    - ``500 <= status <= 599`` -> ``Anomaly(kind="http_5xx", ...)``
    - Stack-trace-like body -> ``Anomaly(kind="stack_trace", ...)``
    """
    anomalies: List[Anomaly] = []
    try:
        status_int = int(status) if status is not None else 0
    except (TypeError, ValueError):
        status_int = 0

    body_str = body if isinstance(body, str) else (
        body.decode("utf-8", errors="ignore") if isinstance(body, (bytes, bytearray)) else ""
    )
    meta = dict(metadata) if isinstance(metadata, dict) else {}
    ts = datetime.now(timezone.utc).isoformat()

    if 500 <= status_int <= 599:
        snippet = body_str[:300].strip()
        anomalies.append(Anomaly(
            kind="http_5xx",
            url=str(url or ""),
            status_code=status_int,
            scanner=str(scanner or ""),
            snippet=snippet,
            signature=f"HTTP {status_int}",
            timestamp=ts,
            metadata=dict(meta),
        ))

    trace = detect_stack_trace(body_str)
    if trace is not None:
        sig, snippet = trace
        anomalies.append(Anomaly(
            kind="stack_trace",
            url=str(url or ""),
            status_code=status_int,
            scanner=str(scanner or ""),
            snippet=snippet,
            signature=sig,
            timestamp=ts,
            metadata=dict(meta),
        ))

    return anomalies


def deduplicate_anomalies(anomalies: Iterable[Anomaly]) -> List[Anomaly]:
    """Deduplicate anomalies by ``(kind, url, status_code, signature)`` preserving order."""
    seen = set()
    result: List[Anomaly] = []
    for a in anomalies:
        if not isinstance(a, Anomaly):
            continue
        key = (a.kind, a.url, int(a.status_code or 0), a.signature)
        if key in seen:
            continue
        seen.add(key)
        result.append(a)
    return result


def build_anomaly_summary(anomalies: Iterable[Anomaly]) -> Dict[str, Any]:
    """Summarize operational anomalies separately from security findings."""
    unique = deduplicate_anomalies(anomalies)
    by_kind: Dict[str, int] = {"http_5xx": 0, "stack_trace": 0}
    by_status: Dict[str, int] = {}
    by_scanner: Dict[str, int] = {}
    urls: List[str] = []
    seen_urls = set()

    for a in unique:
        by_kind[a.kind] = by_kind.get(a.kind, 0) + 1
        if a.status_code:
            sk = str(a.status_code)
            by_status[sk] = by_status.get(sk, 0) + 1
        if a.scanner:
            by_scanner[a.scanner] = by_scanner.get(a.scanner, 0) + 1
        if a.url and a.url not in seen_urls:
            seen_urls.add(a.url)
            urls.append(a.url)

    return {
        "total": len(unique),
        "counted_as_vulnerabilities": False,
        "counts_by_kind": by_kind,
        "counts_by_status": by_status,
        "counts_by_scanner": by_scanner,
        "affected_urls": urls,
        "items": [a.to_dict() for a in unique],
    }
