"""Authenticated SPA catalog/menu discovery scanner.

Runs after auth bootstrap + client discovery. The unauthenticated
crawl of a context-path SPA (``/WebGoat``, ``/app``) only reaches the
login page; the real surface is enumerated by a catalog/menu service
that the authenticated shell's JS calls, and each catalog item's
content page carries the action/assignment forms. This scanner:

1. Fetches the shell with whatever session is available (operator
   cookie/token or the disposable identity auth_flow bootstrapped),
   follows its script tags, and extracts API calls from that JS
   (Backbone url/urlRoot, jQuery, fetch, service constants).
2. Tries catalog candidates from that JS / prior discovery first,
   then generic catalog endpoint patterns under the context path.
3. Walks catalog JSON (categories -> items) into entries, fetches
   each item's content page authenticated, and emits the entry, its
   forms (exact action/method/fields), links and inline API calls as
   ``endpoints`` findings so vulns/access/bola consume them.

GET-only, same-origin, bounded. Cold (no session) it still probes the
patterns once; a login redirect / HTML shell yields zero entries,
reported honestly in metadata.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from typing import Any, Dict, List, Set
from urllib.parse import parse_qs, urlparse

import aiohttp

from ..catalog_discovery import (
    CATALOG_PATTERNS, context_base_url, extract_catalog_entries,
    is_catalog_candidate, is_destructive, parse_html_surface,
    resolve_relative,
)
from ..client_discovery import analyze_client_code
from ..ledger import aiohttp_trace_configs
from ..localhost_resolver import lab_connector
from ..models import Finding, ScanResult, Severity
from .base import BaseScanner, read_body_capped

_MAX_BODY = 1_048_576
_MAX_JS = 30
_MAX_CATALOG_TRIES = 40
_MAX_CONTENT = 90
_LIB_HINTS = ("jquery", "bootstrap", "underscore", "backbone.min",
              "require.min", "polyglot", "theme-", "mode-", "libs/",
              "plugins/", "wysihtml5", "slider", "nanoscroller")


class SpaCatalogScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "spa_catalog"

    @property
    def description(self) -> str:
        return ("Authenticated SPA catalog/menu enumeration: shell JS, "
                "catalog entries, content-page forms")

    # -- helpers ------------------------------------------------------
    def _auth_headers(self) -> Dict[str, str]:
        headers = self._build_headers()
        s = self._settings
        if not any(k.lower() == "cookie" for k in headers):
            cookie = (getattr(s, "identity_a_cookie", "") or "").strip()
            if cookie.lower().startswith("cookie:"):
                cookie = cookie.split(":", 1)[1].strip()
            if cookie:
                headers["Cookie"] = cookie
        if not any(k.lower() == "authorization" for k in headers):
            token = (getattr(s, "identity_a_token", "") or "").strip()
            if token and not token.lower().startswith("cookie:"):
                headers["Authorization"] = \
                    token if token.lower().startswith("bearer ") \
                    else f"Bearer {token}"
        return headers

    def _same_origin(self, url: str, target: str) -> bool:
        return urlparse(url).netloc.lower() == urlparse(target).netloc.lower()

    async def _get(self, session, url: str):
        try:
            async with session.get(
                    url, proxy=self._get_proxy(),
                    allow_redirects=True) as resp:
                raw = await read_body_capped(resp, _MAX_BODY)
                return (int(resp.status), str(resp.url),
                        (resp.headers.get("Content-Type") or "").lower(),
                        raw.decode("utf-8", errors="replace"))
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            return 0, url, "", ""

    def _emit(self, url: str, title: str, method: str = "GET",
              params=None, forms=None, extra=None, description=""):
        meta: Dict[str, Any] = {
            "method": method, "full_url": url,
            "source_files": ["spa_catalog"],
            "params": list(params or []),
            "param_sources": {p: "captured" for p in (params or [])},
            "discovery_priority": 10,
        }
        if forms:
            meta["forms"] = forms
        if method == "POST":
            meta["content_type"] = "form"
        if extra:
            meta.update(extra)
        self._add_finding(Finding(
            severity=Severity.INFO, category="endpoints", title=title,
            description=description or "Discovered via authenticated "
                                       "SPA catalog enumeration",
            evidence=f"{method} {url}", url=url, confidence="INFO",
            metadata=meta))

    # -- entry ----------------------------------------------------------
    def scan(self) -> ScanResult:
        start = time.time()
        try:
            meta = self._run_coro_sync(self._run())
        except Exception as exc:
            self._log(f"SPA catalog discovery error: {exc}")
            meta = {"catalog_entries": 0, "content_pages": 0,
                    "forms_discovered": 0, "error": str(exc)}
        self._log(
            f"SPA catalog: {meta.get('catalog_entries', 0)} entries, "
            f"{meta.get('content_pages', 0)} content pages, "
            f"{meta.get('forms_discovered', 0)} forms "
            f"(authenticated={meta.get('authenticated', False)})")
        return self._build_result(start, **meta)

    async def _run(self) -> Dict[str, Any]:
        s = self._settings
        target = self._get_target_url() or ""
        base = context_base_url(target)
        headers = self._auth_headers()
        authenticated = any(k.lower() in ("cookie", "authorization")
                            for k in headers)
        timeout = aiohttp.ClientTimeout(
            total=min(float(getattr(s, "timeout", 15) or 15), 15.0))
        meta: Dict[str, Any] = {
            "catalog_entries": 0, "content_pages": 0,
            "content_retries": 0,
            "forms_discovered": 0, "catalogs_found": 0,
            "catalog_urls_tried": 0, "js_files_analyzed": 0,
            "authenticated": authenticated, "context_base": base,
        }
        if not target:
            return meta
        async with aiohttp.ClientSession(trust_env=True, 
                cookie_jar=aiohttp.CookieJar(unsafe=True),
                trace_configs=aiohttp_trace_configs(), timeout=timeout,
                connector=lab_connector(), headers=headers) as session:
            candidates = await self._candidates(session, target, base, meta)
            entries = await self._fetch_catalogs(
                session, candidates, base, meta)
            await self._fetch_content(session, entries, target, meta)
        return meta

    async def _candidates(self, session, target, base, meta) -> List[str]:
        ordered: List[str] = []
        seen: Set[str] = set()

        def add(url: str) -> None:
            url = (url or "").split("#")[0]
            if url and url not in seen and self._same_origin(url, target) \
                    and not is_destructive(url):
                seen.add(url)
                ordered.append(url)

        # 1. Prior discovery findings that look like catalog services.
        if self._recon is not None:
            for sr in getattr(self._recon, "scan_results", []) or []:
                for f in getattr(sr, "findings", []) or []:
                    if getattr(f, "category", "") not in ("endpoints", "paths"):
                        continue
                    cand = getattr(f, "url", "") or ""
                    if cand and is_catalog_candidate(cand):
                        add(resolve_relative(base, cand)
                            if not cand.startswith("http") else cand)
        # 2. Authenticated shell + its JS.
        js_urls: List[str] = []
        for shell_url in dict.fromkeys([target, base]):
            status, final, ctype, body = await self._get(session, shell_url)
            if status != 200 or "html" not in ctype and "<script" not in body:
                continue
            surface = parse_html_surface(body, final)
            for src in surface["scripts"]:
                if self._same_origin(src, target) and src not in js_urls:
                    js_urls.append(src)
            for inline in surface["inline_scripts"]:
                self._harvest_js(inline, base, add, meta)
            if js_urls:
                break
        # App JS first, vendored libs last (bounded).
        js_urls.sort(key=lambda u: any(h in u.lower() for h in _LIB_HINTS))
        # Also JS the unauthenticated crawl already downloaded.
        for f in getattr(self._report, "files", None) or []:
            local = getattr(f, "local_path", "") or ""
            if local.lower().endswith(".js") and os.path.isfile(local):
                try:
                    with open(local, encoding="utf-8", errors="ignore") as fh:
                        self._harvest_js(fh.read(1_000_000), base, add, meta)
                except OSError:
                    pass
        # Parallel fetch, harvest in original order (deterministic
        # candidate ordering, ~8x less wall time on slow shells).
        sem = asyncio.Semaphore(8)

        async def _fetch_js(js_url):
            async with sem:
                return await self._get(session, js_url)

        for status, _final, _ctype, body in await asyncio.gather(
                *(_fetch_js(u) for u in js_urls[:_MAX_JS])):
            if status == 200 and body:
                self._harvest_js(body, base, add, meta)
        # 3. Generic catalog patterns under the context, then root.
        root = f"{urlparse(target).scheme}://{urlparse(target).netloc}/"
        for pattern in CATALOG_PATTERNS:
            add(resolve_relative(base, pattern))
        if base != root:
            for pattern in CATALOG_PATTERNS[:6]:
                add(resolve_relative(root, pattern))
        return ordered[:_MAX_CATALOG_TRIES + len(CATALOG_PATTERNS)]

    def _harvest_js(self, text: str, base: str, add, meta) -> None:
        if not text:
            return
        meta["js_files_analyzed"] += 1
        surface = analyze_client_code(text, source="spa_catalog")
        for call in surface.api_calls:
            url = resolve_relative(base, call["url"])
            if is_catalog_candidate(url):
                add(url)
            elif call["method"] == "GET" and not is_destructive(url):
                # Authenticated-shell API surface is discovery gold even
                # when it is not the catalog itself.
                self._emit(url, urlparse(url).path or url,
                           method=call["method"],
                           params=call.get("params"),
                           extra={"client_api_call": True,
                                  "authenticated_shell": True})

    async def _fetch_catalogs(self, session, candidates, base, meta):
        entries: List[Dict[str, Any]] = []
        seen_keys: Set[Any] = set()
        # Batch-parallel candidate probing; results processed in
        # candidate order so catalog choice stays deterministic.
        sem = asyncio.Semaphore(8)

        async def _fetch(url):
            async with sem:
                return url, await self._get(session, url)

        fetched: Dict[str, Any] = {}
        for i in range(0, len(candidates), 8):
            if meta["catalogs_found"] >= 3:
                break
            batch = candidates[i:i + 8]
            for url, result in await asyncio.gather(
                    *(_fetch(u) for u in batch)):
                fetched[url] = result
            for url in batch:
                if meta["catalogs_found"] >= 3:
                    break
                meta["catalog_urls_tried"] += 1
                status, final, ctype, body = fetched[url]
                if status != 200 or not body:
                    continue
                if "/login" in urlparse(final).path.lower():
                    continue  # bounced to login: not a catalog (cold)
                text = body.lstrip()
                if text.startswith(")]}'"):
                    text = text[4:].lstrip()
                if not text.startswith(("{", "[")):
                    continue
                try:
                    data = json.loads(text)
                except ValueError:
                    continue
                found = extract_catalog_entries(data, base)
                # A real catalog lists several linked items; a random JSON
                # document with one link-ish field is not enumeration.
                linked = [e for e in found if e["content_url"] or e["name"]]
                if len(linked) < 2:
                    continue
                meta["catalogs_found"] += 1
                self._emit(url, urlparse(url).path or url,
                           extra={"catalog_service": True,
                                  "catalog_entry_count": len(linked)})
                for entry in linked:
                    key = (entry["content_url"] or entry["url"], entry["name"])
                    if key not in seen_keys:
                        seen_keys.add(key)
                        entries.append(entry)
        meta["catalog_entries"] = len(entries)
        return entries

    async def _fetch_content(self, session, entries, target, meta):
        sem = asyncio.Semaphore(5)

        async def one(entry):
            urls = [u for u in (entry.get("content_url"),
                                entry.get("content_url_alt")) if u]
            if not urls and entry.get("url"):
                urls = [entry["url"]]
            for url in urls:
                if not self._same_origin(url, target) or is_destructive(url):
                    continue
                async with sem:
                    status, final, ctype, body = await self._get(session, url)
                if status != 200 or not body.strip() \
                        or "/login" in urlparse(final).path.lower():
                    continue
                return url, final, body
            return None

        results = list(await asyncio.gather(
            *[one(e) for e in entries[:_MAX_CONTENT]]))
        # Wave42: a single transient failure (5xx/timeout under
        # parallel load on one app server) used to drop a content
        # page's forms entirely -- Wave41 lost the whole XXE lesson
        # this way while its catalog entry survived. Retry failed
        # pages sequentially (no contention) when at least one page
        # succeeded; all-failed means a login wall, not transience.
        if any(results) and not all(results):
            for _round in range(2):
                failed = [i for i, r in enumerate(results) if r is None]
                if not failed:
                    break
                for i in failed:
                    meta["content_retries"] += 1
                    results[i] = await one(entries[i])
        for entry, result in zip(entries[:_MAX_CONTENT], results):
            if result is None:
                # Still record the catalog entry itself as surface.
                if entry.get("url"):
                    self._emit(entry["url"],
                               entry["name"] or entry["url"],
                               extra={"catalog_entry": True,
                                      "catalog_name": entry["name"],
                                      "catalog_category": entry["category"],
                                      "catalog_link": entry["link"]})
                continue
            url, final, body = result
            meta["content_pages"] += 1
            surface = parse_html_surface(body, final)
            forms = surface["forms"]
            meta["forms_discovered"] += len(forms)
            self._emit(url, entry["name"] or url, forms=forms or None,
                       extra={"catalog_entry": True,
                              "catalog_name": entry["name"],
                              "catalog_category": entry["category"],
                              "catalog_link": entry["link"]})
            for form in forms:
                action = form["action"]
                if not self._same_origin(action, target) or \
                        is_destructive(action):
                    continue
                params = [fld["name"] for fld in form["fields"]
                          if fld["type"] not in ("submit", "button",
                                                 "reset", "image", "file")]
                self._emit(action, urlparse(action).path or action,
                           method=form["method"], params=params,
                           forms=[form],
                           extra={"catalog_form": True,
                                  "catalog_name": entry["name"],
                                  "page_url": final})
            for link in surface["links"]:
                if not self._same_origin(link, target) or \
                        is_destructive(link):
                    continue
                query = parse_qs(urlparse(link).query)
                if query:
                    self._emit(link.split("?")[0],
                               urlparse(link).path or link,
                               params=sorted(query),
                               extra={"catalog_link": True,
                                      "page_url": final})
            for inline in surface["inline_scripts"]:
                js = analyze_client_code(inline, source="catalog_content")
                for call in js.api_calls:
                    api_url = resolve_relative(final, call["url"])
                    if self._same_origin(api_url, target) and \
                            not is_destructive(api_url):
                        self._emit(api_url.split("?")[0],
                                   urlparse(api_url).path or api_url,
                                   method=call["method"],
                                   params=call.get("params"),
                                   extra={"client_api_call": True,
                                          "catalog_name": entry["name"],
                                          "page_url": final})
