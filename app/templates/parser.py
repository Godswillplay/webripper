"""
Parser for the HTTP subset of common YAML security-check templates.

Supports single and multiple requests (`http:` or `requests:`), matchers
(`status`, `word`, `regex`, `size`, `header`) with `and`/`or` conditions and
`negative` inversion, extractors (`regex`, `header`), and optional
`negative-control` verification requests.

Unsupported sections (`code`, `headless`, `network`, `workflows`, etc.) and
unsupported matcher/extractor/request features are skipped with recorded
reasons and are never executed.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import (
    Template,
    TemplateExtractor,
    TemplateInfo,
    TemplateMatcher,
    TemplateNegativeControl,
    TemplateRequest,
    TemplateSkipRecord,
    TemplateVersionCheck,
    TemplateVersionSource,
)
from .version import parse_affected_spec, parse_version
from .yaml_loader import YamlParseError, load_yaml

UNSUPPORTED_SECTIONS: Tuple[str, ...] = (
    "code",
    "headless",
    "network",
    "workflows",
    "dns",
    "file",
    "ssl",
    "websocket",
    "whois",
    "javascript",
    "tcp",
)

_SUPPORTED_MATCHER_TYPES = frozenset({"status", "word", "regex", "size", "header"})
_SUPPORTED_EXTRACTOR_TYPES = frozenset({"regex", "header"})
_UNSUPPORTED_REQUEST_KEYS = frozenset({
    "raw",
    "payloads",
    "attack",
    "unsafe",
    "race",
    "race_count",
})
_VALID_PARTS = frozenset({"body", "header", "all"})
_VALID_CONDITIONS = frozenset({"and", "or"})
_VALID_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)


def _as_str_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value != "" else []
    if isinstance(value, list):
        out: List[str] = []
        for item in value:
            if item is not None:
                s = str(item)
                if s != "":
                    out.append(s)
        return out
    return [str(value)]


def _as_tags(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [t.strip().lower() for t in value.split(",") if t.strip()]
    if isinstance(value, list):
        out: List[str] = []
        for item in value:
            if item is None:
                continue
            for part in str(item).split(","):
                t = part.strip().lower()
                if t:
                    out.append(t)
        return out
    return []


def _as_int_list(value: Any) -> List[int]:
    if value is None:
        return []
    raw_items = value if isinstance(value, list) else [value]
    out: List[int] = []
    for item in raw_items:
        if isinstance(item, bool):
            continue
        try:
            out.append(int(item))
        except (TypeError, ValueError):
            continue
    return out


def _normalize_part(raw: Any, default: str = "body") -> str:
    val = str(raw or default).strip().lower()
    if val in ("headers", "header", "response_headers"):
        return "header"
    if val in ("all", "response"):
        return "all"
    if val in _VALID_PARTS:
        return val
    return default


def _normalize_condition(raw: Any, default: str = "or") -> str:
    val = str(raw or default).strip().lower()
    return val if val in _VALID_CONDITIONS else default


def _parse_info(raw_info: Any, template_id: str) -> TemplateInfo:
    if not isinstance(raw_info, dict):
        cve_ids = sorted({m.upper() for m in _CVE_RE.findall(template_id)})
        return TemplateInfo(name=template_id, severity="info", cve_ids=cve_ids)

    name = str(raw_info.get("name") or template_id).strip()
    sev = str(raw_info.get("severity") or "info").strip().lower()
    if sev not in _VALID_SEVERITIES:
        sev = "info"
    tags = _as_tags(raw_info.get("tags"))
    description = str(raw_info.get("description") or "").strip()
    author = str(raw_info.get("author") or "").strip()
    reference = _as_str_list(raw_info.get("reference"))
    remediation = str(raw_info.get("remediation") or "").strip()

    classification = raw_info.get("classification") if isinstance(raw_info.get("classification"), dict) else {}
    cve_set = set()
    cwe_set = set()

    for source_val in (template_id, " ".join(tags), str(classification.get("cve-id") or ""), str(classification.get("cve_id") or "")):
        for m in _CVE_RE.findall(source_val):
            cve_set.add(m.upper())
    raw_cves = classification.get("cve-id") or classification.get("cve_id")
    for item in _as_str_list(raw_cves):
        for part in item.split(","):
            p = part.strip().upper()
            if _CVE_RE.fullmatch(p):
                cve_set.add(p)

    raw_cwes = classification.get("cwe-id") or classification.get("cwe_id")
    for item in _as_str_list(raw_cwes):
        for m in _CWE_RE.findall(item):
            cwe_set.add(m.upper())

    return TemplateInfo(
        name=name,
        severity=sev,
        tags=tags,
        description=description,
        author=author,
        reference=reference,
        remediation=remediation,
        cve_ids=sorted(cve_set),
        cwe_ids=sorted(cwe_set),
    )


def _parse_negative_control(raw_nc: Any) -> Optional[TemplateNegativeControl]:
    if not isinstance(raw_nc, dict):
        return None
    paths = _as_str_list(raw_nc.get("path") or raw_nc.get("paths"))
    path = paths[0] if paths else ""
    if not path:
        return None
    method = str(raw_nc.get("method") or "").strip().upper()
    headers_raw = raw_nc.get("headers")
    headers: Dict[str, str] = {}
    if isinstance(headers_raw, dict):
        for k, v in headers_raw.items():
            if k is not None and v is not None:
                headers[str(k)] = str(v)
    body = None
    if "body" in raw_nc and raw_nc.get("body") is not None:
        body = str(raw_nc.get("body"))
    return TemplateNegativeControl(method=method, path=path, headers=headers, body=body)


_VALID_VERSION_SOURCE_TYPES = frozenset({"header", "body", "meta", "json"})


def _parse_version_check(
    raw_vc: Any,
) -> Tuple[Optional[TemplateVersionCheck], List[str]]:
    """Parse a `version:` block; invalid blocks are dropped with reasons
    (the template still runs fingerprint-only, never silently)."""
    reasons: List[str] = []
    if raw_vc is None:
        return None, reasons
    if not isinstance(raw_vc, dict):
        return None, ["invalid version block (expected mapping) skipped"]

    product = str(raw_vc.get("product") or "").strip()
    affected = str(raw_vc.get("affected") or "").strip()
    fixed_in = str(
        raw_vc.get("fixed-in", raw_vc.get("fixed_in", "")) or "").strip()
    mode = str(raw_vc.get("mode") or "range").strip().lower()
    reason = str(raw_vc.get("reason") or "").strip()
    inconclusive = str(raw_vc.get("inconclusive") or "").strip()
    if mode not in ("range", "disclosure", "unobservable"):
        reasons.append(f"version block skipped: unknown mode {mode!r}")
        return None, reasons
    if mode == "range" and not affected and not fixed_in:
        reasons.append(
            "version block declares neither 'affected' nor 'fixed-in' skipped")
        return None, reasons
    if mode == "unobservable" and not reason:
        # An undocumented cap is indistinguishable from a forgotten
        # range; require the author to say why no range is reliable.
        reasons.append(
            "unobservable version block without a 'reason' skipped")
        return None, reasons
    if mode != "range" and (affected or fixed_in or inconclusive):
        reasons.append(
            f"{mode} version block must not declare "
            "'affected'/'fixed-in'/'inconclusive' skipped")
        return None, reasons
    for label, spec in (("affected", affected),
                        ("inconclusive", inconclusive)):
        if spec:
            try:
                parse_affected_spec(spec)
            except ValueError as exc:
                reasons.append(f"version block skipped: {label}: {exc}")
                return None, reasons
    if fixed_in and parse_version(fixed_in) is None:
        reasons.append(
            f"version block skipped: unparseable fixed-in {fixed_in!r}")
        return None, reasons

    raw_sources = raw_vc.get("extract", raw_vc.get("sources"))
    if isinstance(raw_sources, dict):
        raw_sources = [raw_sources]
    sources: List[TemplateVersionSource] = []
    if isinstance(raw_sources, list):
        for raw_src in raw_sources:
            if not isinstance(raw_src, dict):
                reasons.append("invalid version extract entry skipped")
                continue
            stype = str(raw_src.get("type") or "body").strip().lower()
            if stype not in _VALID_VERSION_SOURCE_TYPES:
                reasons.append(
                    f"unsupported version extract type '{stype}' skipped")
                continue
            header = str(raw_src.get("header") or "").strip()
            name = str(raw_src.get("name") or "").strip()
            path = str(raw_src.get("path") or "").strip()
            regex = str(raw_src.get("regex") or "").strip()
            try:
                group = int(raw_src.get("group", 1) or 1)
            except (TypeError, ValueError):
                group = 1
            if stype == "header" and not header:
                reasons.append("header version extract missing 'header' skipped")
                continue
            if stype == "meta" and not name:
                reasons.append("meta version extract missing 'name' skipped")
                continue
            if stype == "json" and not path:
                reasons.append("json version extract missing 'path' skipped")
                continue
            if stype == "body" and not regex:
                reasons.append("body version extract missing 'regex' skipped")
                continue
            if regex:
                from .version import is_catastrophic_regex
                if is_catastrophic_regex(regex):
                    reasons.append(
                        "version extract regex refused (catastrophic shape)")
                    continue
                try:
                    re.compile(regex)
                except re.error as exc:
                    reasons.append(f"version extract regex invalid: {exc}")
                    continue
            sources.append(TemplateVersionSource(
                type=stype, header=header, name=name, path=path,
                regex=regex, group=max(0, group)))
    if not sources and mode != "unobservable":
        reasons.append(
            "version block has no usable extract sources skipped")
        return None, reasons
    return TemplateVersionCheck(
        product=product, affected=affected, fixed_in=fixed_in,
        sources=sources, mode=mode, reason=reason,
        inconclusive=inconclusive), reasons


def _parse_matcher(raw_m: Any) -> Tuple[Optional[TemplateMatcher], Optional[str]]:
    if not isinstance(raw_m, dict):
        return None, "invalid matcher entry (expected mapping)"

    mtype = str(raw_m.get("type") or "").strip().lower()
    if mtype == "words":
        mtype = "word"
    if mtype == "headers":
        mtype = "header"
    if mtype not in _SUPPORTED_MATCHER_TYPES:
        return None, f"unsupported matcher type '{mtype or 'missing'}' skipped"

    default_part = "header" if mtype == "header" else "body"
    part = _normalize_part(raw_m.get("part"), default=default_part)
    if mtype == "header":
        part = "header"

    condition = _normalize_condition(raw_m.get("condition"), default="or")
    negative = bool(raw_m.get("negative", False))
    case_insensitive = bool(raw_m.get("case-insensitive", raw_m.get("case_insensitive", False)))
    status = _as_int_list(raw_m.get("status"))
    words = _as_str_list(raw_m.get("words") or raw_m.get("word"))
    regex = _as_str_list(raw_m.get("regex"))
    size = _as_int_list(raw_m.get("size"))
    header = str(raw_m.get("header") or "").strip()
    if mtype == "header" and not words and not regex and not header:
        hdr_list = _as_str_list(raw_m.get("headers"))
        if hdr_list:
            words = hdr_list
    if mtype == "header" and header and not words and not regex:
        words = [header]

    name = str(raw_m.get("name") or "").strip()

    # Validate matcher has criteria
    if mtype == "status" and not status:
        return None, "status matcher missing status codes"
    if mtype == "word" and not words:
        return None, "word matcher missing words"
    if mtype == "regex" and not regex:
        return None, "regex matcher missing patterns"
    if mtype == "size" and not size:
        return None, "size matcher missing size values"
    if mtype == "header" and not words and not regex and not header:
        return None, "header matcher missing header/words/regex criteria"

    return TemplateMatcher(
        type=mtype,
        part=part,
        condition=condition,
        negative=negative,
        case_insensitive=case_insensitive,
        status=status,
        words=words,
        regex=regex,
        size=size,
        header=header,
        name=name,
    ), None


def _parse_extractor(raw_e: Any) -> Tuple[Optional[TemplateExtractor], Optional[str]]:
    if not isinstance(raw_e, dict):
        return None, "invalid extractor entry (expected mapping)"

    etype = str(raw_e.get("type") or "").strip().lower()
    if etype == "headers":
        etype = "header"
    if etype not in _SUPPORTED_EXTRACTOR_TYPES:
        return None, f"unsupported extractor type '{etype or 'missing'}' skipped"

    default_part = "header" if etype == "header" else "body"
    part = _normalize_part(raw_e.get("part"), default=default_part)
    if etype == "header":
        part = "header"

    regex = _as_str_list(raw_e.get("regex"))
    header = str(raw_e.get("header") or "").strip()
    headers = _as_str_list(raw_e.get("headers"))
    name = str(raw_e.get("name") or "").strip()
    internal = bool(raw_e.get("internal", False))

    raw_group = raw_e.get("group", 0)
    try:
        group = int(raw_group) if raw_group is not None else 0
    except (TypeError, ValueError):
        group = 0

    if etype == "regex" and not regex:
        return None, "regex extractor missing patterns"
    if etype == "header" and not header and not headers and not regex:
        return None, "header extractor missing header/headers/regex"

    return TemplateExtractor(
        type=etype,
        name=name,
        part=part,
        regex=regex,
        group=max(0, group),
        header=header,
        headers=headers,
        internal=internal,
    ), None


def _parse_request(
    raw_req: Any,
    fallback_nc: Optional[TemplateNegativeControl] = None,
    fallback_version: Optional[TemplateVersionCheck] = None,
) -> Tuple[Optional[TemplateRequest], List[str]]:
    reasons: List[str] = []
    if not isinstance(raw_req, dict):
        return None, ["invalid HTTP request block (expected mapping)"]

    for uk in sorted(_UNSUPPORTED_REQUEST_KEYS):
        if uk in raw_req and raw_req.get(uk):
            reasons.append(f"unsupported request feature '{uk}' skipped (never executed)")

    if any(k in raw_req and raw_req.get(k) for k in ("raw", "unsafe")):
        return None, reasons

    method = str(raw_req.get("method") or "GET").strip().upper()
    paths = _as_str_list(raw_req.get("path") or raw_req.get("paths"))
    if not paths:
        reasons.append("HTTP request block missing 'path'")
        return None, reasons

    headers: Dict[str, str] = {}
    raw_headers = raw_req.get("headers")
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            if k is not None and v is not None:
                headers[str(k)] = str(v)

    body = str(raw_req.get("body") or "")
    matchers_condition = _normalize_condition(
        raw_req.get("matchers-condition", raw_req.get("matchers_condition")),
        default="or",
    )

    matchers: List[TemplateMatcher] = []
    raw_matchers = raw_req.get("matchers")
    if isinstance(raw_matchers, list):
        for rm in raw_matchers:
            m, err = _parse_matcher(rm)
            if m is not None:
                matchers.append(m)
            elif err:
                reasons.append(err)

    extractors: List[TemplateExtractor] = []
    raw_extractors = raw_req.get("extractors")
    if isinstance(raw_extractors, list):
        for re_item in raw_extractors:
            ex, err = _parse_extractor(re_item)
            if ex is not None:
                extractors.append(ex)
            elif err:
                reasons.append(err)

    nc_raw = raw_req.get("negative-control", raw_req.get("negative_control"))
    negative_control = _parse_negative_control(nc_raw) if nc_raw is not None else fallback_nc
    vc_raw = raw_req.get("version", raw_req.get("version-check",
                                                 raw_req.get("version_check")))
    if vc_raw is not None:
        version_check, vc_reasons = _parse_version_check(vc_raw)
        reasons.extend(vc_reasons)
    else:
        version_check = fallback_version
    follow_redirects = bool(raw_req.get("redirects", raw_req.get("follow_redirects", False)))
    stop_at_first_match = bool(
        raw_req.get("stop-at-first-match", raw_req.get("stop_at_first_match", False))
    )

    return TemplateRequest(
        method=method,
        paths=paths,
        headers=headers,
        body=body,
        matchers=matchers,
        matchers_condition=matchers_condition,
        extractors=extractors,
        negative_control=negative_control,
        version_check=version_check,
        follow_redirects=follow_redirects,
        stop_at_first_match=stop_at_first_match,
        skip_reasons=list(reasons),
    ), reasons


def parse_template_text(text: str, source_path: str = "<memory>") -> Template:
    """Parse a YAML template string into a Template model.

    Never raises for unsupported template sections (code, headless, network,
    workflows, etc.) — instead records them in ``unsupported_features`` and
    ``skip_reasons``. Raises ``YamlParseError`` on malformed YAML or non-mapping
    documents.
    """
    data = load_yaml(text)
    if not isinstance(data, dict):
        raise YamlParseError(f"{source_path}: template root must be a YAML mapping")

    fallback_id = Path(source_path).stem if source_path and source_path != "<memory>" else "unnamed-template"
    template_id = str(data.get("id") or fallback_id).strip()
    info = _parse_info(data.get("info"), template_id)

    unsupported_features: List[str] = []
    skip_reasons: List[str] = []
    for sec in UNSUPPORTED_SECTIONS:
        if sec in data and data.get(sec) not in (None, [], {}, ""):
            unsupported_features.append(sec)
            skip_reasons.append(f"unsupported feature '{sec}' skipped (never executed)")

    # Safe static variables only (plain scalar values)
    variables: Dict[str, str] = {}
    raw_vars = data.get("variables")
    if isinstance(raw_vars, dict):
        for k, v in raw_vars.items():
            if k is not None and isinstance(v, (str, int, float, bool)):
                variables[str(k)] = str(v)

    top_nc = _parse_negative_control(data.get("negative-control", data.get("negative_control")))
    top_version, top_version_reasons = _parse_version_check(
        data.get("version", data.get("version-check",
                                     data.get("version_check"))))
    skip_reasons.extend(top_version_reasons)

    # Collect HTTP request blocks from `http:` and/or legacy `requests:`
    raw_http_entries: List[Any] = []
    for key in ("http", "requests"):
        block = data.get(key)
        if block is None:
            continue
        if isinstance(block, dict):
            raw_http_entries.append(block)
        elif isinstance(block, list):
            raw_http_entries.extend(block)
        else:
            skip_reasons.append(f"invalid '{key}' section (expected mapping or list)")

    requests: List[TemplateRequest] = []
    for entry in raw_http_entries:
        req, req_reasons = _parse_request(
            entry, fallback_nc=top_nc, fallback_version=top_version)
        skip_reasons.extend(req_reasons)
        if req is not None:
            requests.append(req)

    skipped = False
    if not requests:
        skipped = True
        if not unsupported_features and not skip_reasons:
            skip_reasons.append("template contains no supported HTTP requests")

    return Template(
        id=template_id,
        info=info,
        requests=requests,
        variables=variables,
        source_path=source_path,
        unsupported_features=unsupported_features,
        skipped=skipped,
        skip_reasons=skip_reasons,
    )


def load_template_file(path: str) -> Template:
    """Read and parse a single YAML template file."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    return parse_template_text(content, source_path=path)


# Parsed-template cache: the corpus was re-parsed from YAML on every
# TemplateScanner instantiation. Keyed by directory + per-file
# (mtime_ns, size) fingerprint, so edits invalidate; callers get deep
# copies so runner/selection mutation can never poison the cache.
_TEMPLATE_CACHE: Dict[str, Tuple[Tuple, List[Template],
                                 List[TemplateSkipRecord]]] = {}


def _template_dir_fingerprint(files: List[str]) -> Tuple:
    parts = []
    for fp in files:
        try:
            st = os.stat(fp)
            parts.append((fp, st.st_mtime_ns, st.st_size))
        except OSError:
            parts.append((fp, 0, -1))
    return tuple(parts)


def load_templates_from_dir(directory: str) -> Tuple[List[Template], List[TemplateSkipRecord]]:
    """Recursively load all `.yaml`/`.yml` templates from *directory*.

    Returns ``(runnable_templates, skip_records)``.
    Templates that are purely unsupported (or fail to parse) appear only in
    ``skip_records``. Hybrid templates with both HTTP requests and skipped
    unsupported features appear in both ``runnable_templates`` and
    ``skip_records`` (with ``fully_skipped=False``).
    """
    runnable: List[Template] = []
    skip_records: List[TemplateSkipRecord] = []

    if not directory or not os.path.isdir(directory):
        return runnable, skip_records

    files: List[str] = []
    for root, dirs, filenames in os.walk(directory):
        dirs.sort()
        for fn in sorted(filenames):
            if fn.lower().endswith((".yaml", ".yml")):
                files.append(os.path.join(root, fn))

    import copy as _copy
    cache_key = os.path.abspath(directory)
    fingerprint = _template_dir_fingerprint(files)
    cached = _TEMPLATE_CACHE.get(cache_key)
    if cached is not None and cached[0] == fingerprint:
        return _copy.deepcopy(cached[1]), _copy.deepcopy(cached[2])

    for fp in files:
        try:
            tmpl = load_template_file(fp)
        except Exception as exc:
            skip_records.append(TemplateSkipRecord(
                template_id=Path(fp).stem,
                source_path=fp,
                reasons=[f"failed to parse template: {exc}"],
                unsupported_features=[],
                fully_skipped=True,
            ))
            continue

        if tmpl.skipped:
            skip_records.append(TemplateSkipRecord(
                template_id=tmpl.id,
                source_path=fp,
                reasons=list(tmpl.skip_reasons),
                unsupported_features=list(tmpl.unsupported_features),
                fully_skipped=True,
            ))
            continue

        if tmpl.unsupported_features or tmpl.skip_reasons:
            skip_records.append(TemplateSkipRecord(
                template_id=tmpl.id,
                source_path=fp,
                reasons=list(tmpl.skip_reasons),
                unsupported_features=list(tmpl.unsupported_features),
                fully_skipped=False,
            ))
        runnable.append(tmpl)

    if len(_TEMPLATE_CACHE) < 16:
        _TEMPLATE_CACHE[cache_key] = (
            fingerprint, _copy.deepcopy(runnable),
            _copy.deepcopy(skip_records))
    return runnable, skip_records
