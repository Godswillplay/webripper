"""Browser-less JS form execution model.

Lab/SPA pages often have no plain ``<form action>`` submission: an
inline ``onsubmit``/``onclick`` handler reads inputs by id, builds a
request body in code (mutated object, ``FormData(form)``,
``URLSearchParams`` appends, ``JSON.stringify``) and fires
fetch/XHR/jQuery with a CSRF header read from a cookie. Static
extraction that only sees literal call sites misses the parameter
names (they live in the form fields / object mutations) and the
CSRF header name (without which Django-style POST labs 403).

This module joins the three sides -- HTML form/input inventory,
variable construction in inline+external scripts, and request call
sites -- into replayable request shapes:
``{url, method, params, content_type, csrf_header, param_values,
page_url}``. Bounded, static analysis only; never executes JS.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

_CSRF_HEADER_RE = re.compile(
    r"['\"](X-CSRFToken|X-CSRF-Token|X-XSRF-TOKEN|X-XSRFToken|"
    r"X-Requested-With-CSRF|CSRF-Token)['\"]", re.IGNORECASE)
_CSRF_VALUE_HINT = re.compile(
    r"csrf|xsrf|getCookie|get_cookie|cookieValue", re.IGNORECASE)
_STRING_LITERAL = re.compile(r"^(['\"`])((?:(?!\1).)*)\1$", re.DOTALL)


def _helpers():
    from . import endpoints as ep
    return ep


def _literal(expr: str) -> Optional[str]:
    m = _STRING_LITERAL.match((expr or "").strip())
    if m and "${" not in m.group(2):
        return m.group(2)
    return None


def _parse_forms(html_content: str) -> List[Dict[str, Any]]:
    """Form inventory incl. id-only inputs (JS reads them by id)."""
    forms: List[Dict[str, Any]] = []
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html_content or "", "html.parser")
    except Exception:
        return forms
    for form_tag in soup.find_all("form"):
        fields = []
        for inp in form_tag.find_all(["input", "textarea", "select"]):
            name = str(inp.get("name") or "").strip()
            fid = str(inp.get("id") or "").strip()
            itype = str(inp.get("type") or "text").lower() \
                if inp.name == "input" else inp.name
            if itype in ("submit", "button", "reset", "image", "file"):
                continue
            fields.append({
                "name": name, "id": fid, "type": itype,
                "value": str(inp.get("value") or ""),
            })
        forms.append({
            "id": str(form_tag.get("id") or "").strip(),
            "name": str(form_tag.get("name") or "").strip(),
            "action": str(form_tag.get("action") or "").strip(),
            "method": str(form_tag.get("method") or "GET").upper(),
            "fields": fields,
        })
    return forms


def _inline_scripts(html_content: str) -> List[str]:
    scripts: List[str] = []
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html_content or "", "html.parser")
        for tag in soup.find_all("script"):
            if tag.get("src"):
                continue
            body = tag.get_text() or ""
            if body.strip():
                scripts.append(body)
        for tag in soup.find_all(True):
            for attr, val in (tag.attrs or {}).items():
                if attr.lower().startswith("on") and isinstance(val, str) \
                        and val.strip():
                    scripts.append(val)
    except Exception:
        for m in re.finditer(r"<script\b[^>]*>(.*?)</script>",
                             html_content or "", re.IGNORECASE | re.DOTALL):
            if m.group(1).strip():
                scripts.append(m.group(1))
    return scripts


def _object_var_map(corpus: str) -> Dict[str, Dict[str, str]]:
    """Variable -> {key: value_expr} from literals and mutations."""
    ep = _helpers()
    var_map: Dict[str, Dict[str, str]] = {}
    for m in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\{",
            corpus):
        block, _ = ep._js_balanced(corpus, m.end() - 1)
        entries = dict(ep._js_object_entries(block))
        if entries or block.strip() == "":
            var_map.setdefault(m.group(1), {}).update(entries)
    for m in re.finditer(
            r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*"
            r"([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]+)", corpus):
        name, key, val = m.group(1), m.group(2), m.group(3).strip()
        if key in ("innerHTML", "textContent", "value", "style",
                   "className", "href", "src", "disabled", "display"):
            continue
        var_map.setdefault(name, {})[key] = val
    for m in re.finditer(
            r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\[\s*['\"]([A-Za-z_][\w\-.]*)"
            r"['\"]\s*\]\s*=\s*([^;\n]+)", corpus):
        var_map.setdefault(m.group(1), {})[m.group(2)] = m.group(3).strip()
    # fd.append('k', v) / params.set('k', v)
    for m in re.finditer(
            r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:append|set)\s*\(\s*"
            r"['\"]([A-Za-z_][A-Za-z0-9_\-.]*)['\"]\s*,\s*([^)]+)\)",
            corpus):
        var_map.setdefault(m.group(1), {})[m.group(2)] = m.group(3).strip()
    return var_map


def _formdata_vars(corpus: str, forms: List[Dict[str, Any]],
                   ) -> Dict[str, Optional[Dict[str, Any]]]:
    """FormData/URLSearchParams variable -> bound form (or None)."""
    out: Dict[str, Optional[Dict[str, Any]]] = {}
    by_id = {f["id"]: f for f in forms if f["id"]}
    for m in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+"
            r"(?:FormData|URLSearchParams)\s*\(([^)]*)\)", corpus):
        arg = m.group(2).strip()
        form = None
        id_m = re.search(r"getElementById\(\s*['\"]([^'\"]+)['\"]", arg) \
            or re.search(r"querySelector\(\s*['\"]#([^'\"]+)['\"]", arg)
        if id_m and id_m.group(1) in by_id:
            form = by_id[id_m.group(1)]
        elif arg in ("e.target", "event.target", "this", "form",
                     "formEl", "formElement", "el"):
            # Nearest preceding getElementById('<form-id>') binding.
            prefix = corpus[max(0, m.start() - 600):m.start()]
            candidates = [
                mm.group(1) for mm in re.finditer(
                    r"getElementById\(\s*['\"]([^'\"]+)['\"]", prefix)
                if mm.group(1) in by_id]
            if candidates:
                form = by_id[candidates[-1]]
            elif len(forms) == 1:
                form = forms[0]
        out[m.group(1)] = form
    return out


def _resolve_body(expr: str, var_map: Dict[str, Dict[str, str]],
                  fd_vars: Dict[str, Optional[Dict[str, Any]]],
                  forms: List[Dict[str, Any]],
                  corpus: str, call_pos: int,
                  ) -> Tuple[List[str], str, Dict[str, str]]:
    """(params, content_type, literal param values) for a body expr."""
    ep = _helpers()
    expr = (expr or "").strip()
    if not expr:
        return [], "", {}
    # JSON.stringify(x)
    m = re.match(r"JSON\s*\.\s*stringify\s*\(", expr)
    if m:
        inner, _ = ep._js_balanced(expr, expr.index("(", m.start()))
        params, _ct, values = _resolve_body(
            inner.strip(), var_map, fd_vars, forms, corpus, call_pos)
        return params, "json", values
    # new FormData(...) / new URLSearchParams(...) inline
    m = re.match(r"new\s+(FormData|URLSearchParams)\s*\(", expr)
    if m:
        inner, _ = ep._js_balanced(expr, expr.index("(", m.start()))
        inner = inner.strip()
        if inner.startswith("{"):
            block, _ = ep._js_balanced(inner, 0)
            entries = dict(ep._js_object_entries(block))
            values = {k: v for k, v in
                      ((k, _literal(val)) for k, val in entries.items())
                      if v is not None}
            return ep._js_param_keys(block), "form", values
        form = _form_for_expr(inner, forms, corpus, call_pos)
        if form:
            return _form_params(form), "form", _form_values(form)
        return [], "form", {}
    # Object literal
    if expr.startswith("{"):
        block, _ = ep._js_balanced(expr, 0)
        entries = dict(ep._js_object_entries(block))
        values = {k: v for k, v in
                  ((k, _literal(val)) for k, val in entries.items())
                  if v is not None}
        return ep._js_param_keys(block), "json", values
    # Bare variable
    if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", expr):
        params: List[str] = []
        values: Dict[str, str] = {}
        form = fd_vars.get(expr)
        if form:
            params.extend(_form_params(form))
            values.update(_form_values(form))
        for key, val_expr in (var_map.get(expr) or {}).items():
            if key not in params:
                params.append(key)
            lit = _literal(val_expr)
            if lit is not None:
                values[key] = lit
        ctype = "form" if expr in fd_vars else ("json" if params else "")
        return params, ctype, values
    return [], "", {}


def _form_params(form: Dict[str, Any]) -> List[str]:
    return [f["name"] for f in form["fields"] if f.get("name")]


def _form_values(form: Dict[str, Any]) -> Dict[str, str]:
    return {f["name"]: f["value"] for f in form["fields"]
            if f.get("name") and f.get("value")}


def _form_for_expr(expr: str, forms: List[Dict[str, Any]], corpus: str,
                   call_pos: int) -> Optional[Dict[str, Any]]:
    by_id = {f["id"]: f for f in forms if f["id"]}
    id_m = re.search(r"getElementById\(\s*['\"]([^'\"]+)['\"]", expr or "") \
        or re.search(r"querySelector\(\s*['\"]#([^'\"]+)['\"]", expr or "")
    if id_m and id_m.group(1) in by_id:
        return by_id[id_m.group(1)]
    if (expr or "").strip() in ("e.target", "event.target", "this",
                                "form", "formEl", "formElement", "el"):
        prefix = corpus[max(0, call_pos - 600):call_pos]
        candidates = [
            mm.group(1) for mm in re.finditer(
                r"getElementById\(\s*['\"]([^'\"]+)['\"]", prefix)
            if mm.group(1) in by_id]
        if candidates:
            return by_id[candidates[-1]]
        if len(forms) == 1:
            return forms[0]
    return None


def _csrf_header_from_options(entries: Dict[str, str]) -> str:
    headers_expr = entries.get("headers", "")
    if not headers_expr:
        return ""
    # {'X-CSRFToken': getCookie('csrftoken')} or a csrf-named variable.
    for key, val in _helpers()._js_object_entries(
            headers_expr.strip().strip("{}")):
        if "csrf" in key.lower() or "xsrf" in key.lower():
            return key
        if _CSRF_VALUE_HINT.search(val) and key.lower().startswith("x-"):
            return key
    m = _CSRF_HEADER_RE.search(headers_expr)
    return m.group(1) if m else ""


_JS_FORMS_CACHE = None


def js_forms_cache_stats() -> Dict[str, int]:
    return _js_forms_cache().stats()


def _js_forms_cache():
    global _JS_FORMS_CACHE
    if _JS_FORMS_CACHE is None:
        from ..perf_cache import ContentCache
        _JS_FORMS_CACHE = ContentCache(max_entries=32)
    return _JS_FORMS_CACHE


def extract_js_form_requests(
        html_content: str,
        script_texts: Optional[List[str]] = None,
        page_url: str = "",
) -> List[Dict[str, Any]]:
    """Replayable JS-driven form requests from a page + its scripts.

    Memoized by (html, script texts) content hash: the endpoints
    scanner calls this per HTML page with the same full script corpus
    each time, so SPA-fallback duplicate pages were re-analyzing
    every bundle per page. ``page_url`` is only stamped on results.
    """
    cache = _js_forms_cache()
    key = cache.key_for(html_content or "", *(script_texts or []))
    cached = cache.get(key)
    if cached is not None:
        for entry in cached:
            entry["page_url"] = page_url
        return cached
    results = _extract_js_form_requests_uncached(
        html_content, script_texts, page_url)
    cache.put(key, results)
    return results


def _extract_js_form_requests_uncached(
        html_content: str,
        script_texts: Optional[List[str]] = None,
        page_url: str = "",
) -> List[Dict[str, Any]]:
    ep = _helpers()
    forms = _parse_forms(html_content)
    corpus_parts = list(script_texts or []) + _inline_scripts(html_content)
    corpus = "\n;\n".join(p for p in corpus_parts if p)
    if not corpus.strip():
        return []
    var_map = _object_var_map(corpus)
    fd_vars = _formdata_vars(corpus, forms)

    results: List[Dict[str, Any]] = []
    seen: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def _emit(url: str, method: str, params: List[str], ctype: str,
              csrf_header: str, values: Dict[str, str]) -> None:
        if not url or url.startswith("{"):
            return
        # Query placeholders (?q={term}) become named params.
        if "?" in url and "{" in url:
            base, _, query = url.partition("?")
            for qname in parse_qs(query, keep_blank_values=True):
                if qname and qname not in params:
                    params.append(qname)
            url = base
        key = (url, method)
        if key in seen:
            entry = seen[key]
            for p in params:
                if p not in entry["params"]:
                    entry["params"].append(p)
            entry["param_values"].update(values)
            entry["csrf_header"] = entry["csrf_header"] or csrf_header
            if ctype and entry["content_type"] in ("", "query"):
                entry["content_type"] = ctype
            return
        entry = {
            "url": url, "method": method, "params": list(params)[:25],
            "content_type": ctype or ("query" if method == "GET" else "form"),
            "csrf_header": csrf_header,
            "param_values": dict(values),
            "page_url": page_url,
        }
        seen[key] = entry
        results.append(entry)

    # fetch / axios / jQuery call sites with variable-body resolution.
    for m in list(ep._JS_CALL_START.finditer(corpus))[:400]:
        callee = re.sub(r"\s+", "", m.group("callee")).lower()
        args_text, _end = ep._js_balanced(corpus, m.end() - 1)
        args = ep._js_split_top(args_text)
        if not args:
            continue
        verb_m = re.search(r"\.(get|post|put|patch|delete|head|options)$",
                           callee)
        method = verb_m.group(1).upper() if verb_m else "GET"
        params: List[str] = []
        values: Dict[str, str] = {}
        ctype = ""
        csrf_header = ""

        if callee.endswith(".ajax"):
            if not args[0].startswith("{"):
                continue
            block, _ = ep._js_balanced(args[0], 0)
            entries = dict(ep._js_object_entries(block))
            url = ep._js_url_from_expr(entries.get("url", ""))
            mm = re.search(r"['\"](GET|POST|PUT|PATCH|DELETE)['\"]",
                           entries.get("method") or entries.get("type") or "",
                           re.IGNORECASE)
            if mm:
                method = mm.group(1).upper()
            if "data" in entries:
                params, ctype, values = _resolve_body(
                    entries["data"], var_map, fd_vars, forms, corpus,
                    m.start())
                if ctype == "json":
                    ctype = "form"
            if "json" in entries.get("contentType", "").lower():
                ctype = "json"
            csrf_header = _csrf_header_from_options(entries)
            _emit(url, method, params, ctype, csrf_header, values)
            continue

        url = ep._js_url_from_expr(args[0])
        if not url:
            continue
        second = args[1] if len(args) > 1 else ""
        if second.startswith("{"):
            block, _ = ep._js_balanced(second, 0)
            entries = dict(ep._js_object_entries(block))
            mm = re.search(r"['\"](GET|POST|PUT|PATCH|DELETE)['\"]",
                           entries.get("method", ""), re.IGNORECASE)
            if mm:
                method = mm.group(1).upper()
            csrf_header = _csrf_header_from_options(entries)
            body_expr = entries.get("body") or entries.get("data") or ""
            if body_expr:
                params, ctype, values = _resolve_body(
                    body_expr, var_map, fd_vars, forms, corpus, m.start())
            elif method != "GET" and callee not in ("fetch", "axios"):
                # axios.post(url, {..}) handled below via entries keys.
                params = ep._js_param_keys(block)
                ctype = "json"
                values = {k: v for k, v in
                          ((k, _literal(val))
                           for k, val in entries.items()) if v is not None}
            if "application/json" in entries.get("headers", "").lower() \
                    and params:
                ctype = "json"
        elif second:
            params, ctype, values = _resolve_body(
                second, var_map, fd_vars, forms, corpus, m.start())
            if callee.startswith(("$", "jquery")) and ctype == "json":
                ctype = "form"
        _emit(url, method, params, ctype, csrf_header, values)

    # XHR open + setRequestHeader + send(body)
    for m in list(ep._JS_XHR_OPEN.finditer(corpus))[:100]:
        args_text, end = ep._js_balanced(corpus, m.end() - 1)
        args = ep._js_split_top(args_text)
        if len(args) < 2:
            continue
        mm = re.search(r"['\"](GET|POST|PUT|PATCH|DELETE)['\"]",
                       args[0], re.IGNORECASE)
        if not mm:
            continue
        method = mm.group(1).upper()
        url = ep._js_url_from_expr(args[1])
        window = corpus[end:end + 1600]
        csrf_header = ""
        hdr_m = _CSRF_HEADER_RE.search(window)
        if hdr_m and "setRequestHeader" in window[:hdr_m.start() + 40]:
            csrf_header = hdr_m.group(1)
        params, ctype, values = [], "", {}
        send_m = re.search(r"\.\s*send\s*\(", window)
        if send_m:
            s_args, _ = ep._js_balanced(window, send_m.end() - 1)
            if s_args.strip():
                params, ctype, values = _resolve_body(
                    s_args.strip(), var_map, fd_vars, forms, corpus,
                    m.start())
        _emit(url, method, params, ctype, csrf_header, values)

    return results[:200]
