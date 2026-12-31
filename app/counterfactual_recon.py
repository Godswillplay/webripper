"""Live recon auto-discovery for the counterfactual lane (Waves 13+16).

Wave 16 delete-op auto: recon no longer early-stops at read
sufficiency.  Delete-shaped operations (DELETE method, action
suffix/prefix, body-id forms/links) are admitted for *modelling*
from shell HTML, JS and catalog content -- never fetched -- and the
walk continues through the remaining phases (OpenAPI spec first when
only the delete op is missing) inside the same recon cap until a
delete operation is discovered for a usable resource or the phases
are exhausted.  If none is discovered, the write lane twin-calibrates
an inferred REST candidate instead of abstaining outright.

Waves 9-12 modelled the universe from whatever recon had already
captured (OpenAPI document, endpoint findings, captured session,
SPA-catalog findings).  On a cold target that surface is often empty
or login-page-only, so the lane abstained -- and the Wave 12 real
proof still relied on recon seeded in catalog shape.  This module
closes that gap: when the captured surface cannot build a universe,
the counterfactual lane walks the *live* surface itself, inside the
same rails and hard budget as the experiment:

1. shell (redirect-following, same-origin) -> auth forms/links,
   script tags; shell JS -> API calls + catalog-service candidates
   (client_discovery extraction, field names only);
2. catalog service (JS-derived candidates first, generic patterns
   only when a shell exists) -- anonymously first, then with a
   manufactured disposable identity when the catalog is gated;
3. catalog content pages, prioritised by generic access/profile
   hints and *early-stopped* the moment the modelled universe is
   sufficient -- never the full content matrix;
4. well-known OpenAPI locations when the shell/catalog route
   modelled nothing (spec-only APIs).

Every request goes through the caller's gated runner (allowlist,
approval, kill switch and the one hard budget are checked before
this module runs and before every send).  Recon is capped at half
the budget (max 48) so the experiment always keeps its reserve,
and priced against the full-matrix alternative (every spec path,
shell JS file, catalog pattern and content page).  Discovered
operations carry provenance sources (``live-shell`` / ``live-js`` /
``live-catalog`` / ``live-content`` / ``openapi-fetched``); a profile
item route inferred from an own-profile sibling is labelled
``inferred-sibling`` and remains a hypothesis until the
twin-calibrated oracle calibrates it -- wrong inference abstains,
it never fabricates a finding.  No captured values, credentials or
session material enter the model or the recon statistics.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_MAX_JS = 6
_MAX_CONTENT = 28
_MAX_CATALOG_TRIES = 8
_LIB_HINTS = ("jquery", "bootstrap", "underscore", "backbone.min",
              "require.min", "polyglot", "theme-", "mode-", "libs/",
              "plugins/", "wysihtml5", "slider", "nanoscroller")
_DESTRUCTIVE_RE = re.compile(
    r"/(?:logout|signout|delete|destroy|remove|admin|debug|reset|"
    r"shutdown|restart)(?:[/_\-.]|$)", re.I)
_AUTH_LINK_RE = re.compile(
    r"/(?:register|registration|signup|sign-up|login|signin|"
    r"sign-in)(?:\.\w+)?/?$", re.I)
_CONTENT_HINT_RE = re.compile(
    r"access|profile|account|user|authori[sz]|permission|private|"
    r"idor|bola|ownership|session", re.I)
_PROFILE_PARENT = {"profile", "account", "user", "users", "member",
                   "members", "me"}
_CATALOG_EVIDENCE_RE = re.compile(
    r"(?:\.lesson$|lessonmenu|lesson-menu|/catalog|/menu(?:\.|$))",
    re.I)


def recon_cap(budget: int) -> int:
    """Hard recon request cap: half the budget, max 48, so the
    experiment (manufacture + decisive tree + controls) always
    keeps a reserve at least as large as recon spent."""
    budget = max(0, int(budget or 0))
    if budget < 12:
        return budget // 2
    return min(48, max(10, budget // 2))


def price_live_recon(budget: int,
                     catalog_entries: Optional[int] = None,
                     js_files: Optional[int] = None) -> Dict[str, Any]:
    """Price early-stopped live recon vs the full discovery matrix.

    Full matrix = every well-known spec path (10) + shell/auth pages
    and every shell JS file + every generic catalog pattern (16) +
    every catalog content page.  Expected = shell/auth (3) + JS
    harvest (<=6, typically 2) + catalog (1-2) + content pages until
    the universe is sufficient (typically <=8).  Worst is the hard
    cap; recon can never exceed it or starve the experiment.
    """
    cap = recon_cap(budget)
    content_total = catalog_entries if catalog_entries is not None \
        else 90
    js_total = js_files if js_files is not None else 30
    full_matrix = 10 + 3 + js_total + 16 + content_total
    expected = min(cap, 3 + 2 + 2 + 8)
    return {
        "expected_requests": expected,
        "worst_case_requests": cap,
        "full_matrix_requests": full_matrix,
        "savings_vs_full_matrix": full_matrix - expected,
        "content_cap": _MAX_CONTENT,
        "js_cap": _MAX_JS,
        "reason": "JS-derived catalog candidate first, content walk "
                  "prioritised by access/profile hints and stopped "
                  "as soon as the universe is sufficient AND a delete "
                  "operation is discovered (spec first when only "
                  "delete is missing); the "
                  "matrix fetches every spec path, JS file, catalog "
                  "pattern and content page",
    }


def infer_profile_item_operations(operations: Sequence[Any],
                                  make_op: Callable) -> List[Any]:
    """Infer ``own-profile/{userId}`` item candidates (labelled).

    Lesson content commonly exposes only the own-profile read; the
    item route is the counterfactual hypothesis.  Inference requires
    catalog/content evidence plus an own-profile GET nested under an
    assignment prefix (form POSTs), and no already-modelled item
    template under that path.  The oracle calibrates or abstains.
    """
    ops = list(operations)
    if not any(_CATALOG_EVIDENCE_RE.search(op.path) for op in ops):
        return []
    prefixes = set()
    for op in ops:
        segments = [s for s in op.path.split("/") if s]
        if op.method == "POST" and len(segments) >= 2 and \
                getattr(op, "content_type", "json") in ("form", ""):
            prefixes.add(segments[0])
    if not prefixes:
        return []
    existing = {op.path for op in ops}
    out: List[Any] = []
    for op in ops:
        if op.method != "GET" or op.path_params:
            continue
        segments = [s for s in op.path.split("/") if s]
        if len(segments) < 2 or segments[0] not in prefixes:
            continue
        if segments[-1].lower() not in _PROFILE_PARENT:
            continue
        template = op.path + "/{userId}"
        if template in existing or any(
                p.startswith(op.path + "/{") for p in existing):
            continue
        out.append(make_op(method="GET", path=template,
                           sources=["inferred-sibling"]))
        existing.add(template)
    return out


@dataclass
class ReconResult:
    operations: List[Any] = field(default_factory=list)
    owner_headers: Dict[str, str] = field(default_factory=dict)
    owner_session_body: str = ""
    identity_manufactured: bool = False
    sufficient: bool = False
    stats: Dict[str, Any] = field(default_factory=dict)


class _LiveRecon:
    """One bounded live-surface walk through the gated runner."""

    def __init__(self, runner: Any, base_url: str,
                 seed_ops: Sequence[Any],
                 build_model: Callable, is_sufficient: Callable,
                 manufacture_owner: Callable,
                 owner_headers: Dict[str, str],
                 budget: int,
                 is_delete_sufficient: Optional[Callable] = None) -> None:
        from .counterfactual_auto import Field, Operation
        self._Field = Field
        self._Operation = Operation
        self.runner = runner
        self.base_url = (base_url or "").rstrip("/")
        parts = urllib.parse.urlsplit(self.base_url)
        self.origin = f"{parts.scheme}://{parts.netloc}"
        self.base_path = parts.path or ""
        self.ops: List[Any] = list(seed_ops)
        self._seen = {(op.method, op.path) for op in self.ops}
        self.build_model = build_model
        self.is_sufficient = is_sufficient
        self.is_delete_sufficient = is_delete_sufficient
        self.manufacture_owner = manufacture_owner
        self.owner_headers = dict(owner_headers or {})
        self.owner_session_body = ""
        self.identity_manufactured = False
        self.cap = recon_cap(budget)
        self.start_sent = runner.sent
        self.by_phase: Dict[str, int] = {}
        self.catalog_entries = 0
        self.content_fetched = 0
        self.js_fetched = 0
        self.spec_tried = 0
        self.catalog_candidates: List[str] = []
        self.shell_seen = False
        self.reason = ""

    # -- plumbing -----------------------------------------------------
    @property
    def spent(self) -> int:
        return self.runner.sent - self.start_sent

    @property
    def exhausted(self) -> bool:
        return self.spent >= self.cap or self.runner.remaining <= 0

    def model(self):
        return self.build_model(self.ops)

    def sufficient(self) -> bool:
        return self.is_sufficient(self.model())

    def delete_sufficient(self) -> bool:
        if self.is_delete_sufficient is None:
            return True
        return bool(self.is_delete_sufficient(self.model()))

    def complete(self) -> bool:
        """Read universe sufficient AND delete op discovered."""
        return self.sufficient() and self.delete_sufficient()

    def _send(self, phase: str, method: str, url: str,
              headers: Optional[Dict[str, str]] = None):
        if self.exhausted:
            return 0, "", {}
        self.by_phase[phase] = self.by_phase.get(phase, 0) + 1
        try:
            status, body, resp_headers, _ = self.runner.send(
                f"recon-{phase}", "recon", method, url, headers or {})
        except Exception:
            return 0, "", {}
        return status, body, resp_headers

    def _get_follow(self, phase: str, url: str,
                    headers: Optional[Dict[str, str]] = None):
        """GET following same-origin redirects (each hop counts).

        Servlet containers rewrite redirect Locations with a
        ``;jsessionid=`` matrix parameter and loop forever when it
        is replayed without the session cookie; strip matrix
        parameters and carry Set-Cookie across hops."""
        headers = dict(headers or {})
        for _ in range(4):
            status, body, resp_headers = self._send(
                phase, "GET", url, headers or None)
            cookie = resp_headers.get("set-cookie", "").split(";")[0]
            if "=" in cookie:
                headers["Cookie"] = cookie.strip()
            if status in (301, 302, 303, 307, 308):
                location = resp_headers.get("location", "")
                nxt = urllib.parse.urljoin(url, location)
                if not location or \
                        urllib.parse.urlsplit(nxt).netloc.lower() != \
                        urllib.parse.urlsplit(self.origin).netloc.lower():
                    return status, body, url
                parts = urllib.parse.urlsplit(nxt)
                clean_path = re.sub(r";[^/]*", "", parts.path)
                url = urllib.parse.urlunsplit(
                    (parts.scheme, parts.netloc, clean_path,
                     parts.query, ""))
                continue
            return status, body, url
        return 0, "", url

    def _rel_path(self, url: str) -> str:
        """Absolute/same-origin URL -> model path (context stripped)."""
        from .counterfactual_auto import _norm_path, _strip_context
        parts = urllib.parse.urlsplit(url)
        if parts.netloc and parts.netloc.lower() != \
                urllib.parse.urlsplit(self.origin).netloc.lower():
            return ""
        clean = re.sub(r";[^/]*", "", parts.path or "/")
        return _strip_context(_norm_path(clean), self.base_path)

    def _add_op(self, method: str, path: str, fields=(),
                source: str = "live-shell",
                content_type: str = "json") -> bool:
        if not path or path == "/":
            # The shell itself is not an operation; auth/catalog/
            # content paths under it are.
            return False
        from .counterfactual_delete import (is_delete_shaped,
                                            template_delete_path)
        path = template_delete_path(path)
        if _DESTRUCTIVE_RE.search(path) and not is_delete_shaped(
                method, path, fields):
            # Modelling a delete-shaped operation is not fetching
            # it: admission here only records the shape.  Logout /
            # admin / reset / shutdown shapes stay excluded, and
            # recon never requests a destructive URL.
            return False
        if re.search(r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|map)$",
                     path, re.I):
            return False
        key = (method.upper(), path)
        if key in self._seen:
            # Merge field names into the known operation.
            for op in self.ops:
                if (op.method, op.path) == key:
                    names = {f.name for f in op.body_fields}
                    for name in fields:
                        if name not in names:
                            op.body_fields.append(self._Field(name=name))
                    if source not in op.sources:
                        op.sources.append(source)
                    break
            return False
        self._seen.add(key)
        self.ops.append(self._Operation(
            method=method.upper(), path=path,
            body_fields=[self._Field(name=n) for n in fields],
            sources=[source], content_type=content_type))
        return True

    def _harvest_html(self, html: str, page_url: str,
                      source: str) -> Tuple[List[str], List[str]]:
        """Forms/links/scripts/inline-JS from one page -> operations.

        Returns (script urls, auth/catalog link urls)."""
        from .catalog_discovery import parse_html_surface
        surface = parse_html_surface(html, page_url)
        for form in surface["forms"]:
            path = self._rel_path(form["action"])
            fields = [f["name"] for f in form["fields"]
                      if f["type"] not in ("submit", "button", "reset",
                                           "image", "file")]
            self._add_op(form["method"], path, fields, source=source,
                         content_type="form")
        for inline in surface["inline_scripts"]:
            self._harvest_js(inline, page_url, source)
        links = []
        for link in surface["links"]:
            path = self._rel_path(link)
            if path and (_AUTH_LINK_RE.search(path)
                         or _CATALOG_EVIDENCE_RE.search(path)):
                links.append(link)
            elif path:
                # Delete-shaped link (e.g. /notes/123/delete): model
                # the operation, never fetch the link.
                from .counterfactual_delete import is_delete_shaped
                if is_delete_shaped("GET", path):
                    self._add_op("GET", path, source=source)
        scripts = [s for s in surface["scripts"]
                   if self._rel_path(s)]
        return scripts, links

    def _harvest_js(self, text: str, page_url: str,
                    source: str = "live-js") -> None:
        from .catalog_discovery import (
            context_base_url, is_catalog_candidate, resolve_relative)
        from .client_discovery import analyze_client_code
        surface = analyze_client_code(text, source="counterfactual_recon")
        base = context_base_url(self.base_url + "/")
        for call in surface.api_calls:
            url = resolve_relative(base, call["url"])
            path = self._rel_path(url)
            if not path:
                continue
            if is_catalog_candidate(url) and \
                    url not in self.catalog_candidates:
                self.catalog_candidates.append(url)
            content_type = "form" if re.search(
                r"\.(?:mvc|php|asp|aspx|jsp)$", path, re.I) else "json"
            self._add_op(call["method"], path,
                         call.get("params") or (), source=source,
                         content_type=content_type)

    def _fetch_js(self, script_urls: Sequence[str]) -> None:
        ordered = sorted(
            dict.fromkeys(script_urls),
            key=lambda u: any(h in u.lower() for h in _LIB_HINTS))
        for url in ordered[:_MAX_JS]:
            if self.exhausted or self.complete():
                return
            status, body, _ = self._send("js", "GET", url,
                                         self.owner_headers or None)
            if status == 200 and body:
                self.js_fetched += 1
                self._harvest_js(body, url)

    def _ensure_owner(self) -> bool:
        if self.owner_headers:
            return True
        if self.exhausted:
            return False
        headers, body = self.manufacture_owner(self.model())
        if headers:
            self.owner_headers = headers
            self.owner_session_body = body or ""
            self.identity_manufactured = True
            return True
        return False

    # -- phases ---------------------------------------------------------
    def _shell_phase(self) -> None:
        status, body, final = self._get_follow(
            "shell", self.base_url + "/")
        scripts: List[str] = []
        links: List[str] = []
        if status == 200 and "<" in body:
            self.shell_seen = True
            scripts, links = self._harvest_html(body, final,
                                                "live-shell")
        # Auth pages linked from the shell carry the register form.
        for link in links[:3]:
            if self.exhausted or self.complete():
                break
            path = self._rel_path(link)
            if not _AUTH_LINK_RE.search(path or ""):
                continue
            status, body, final = self._get_follow("shell", link)
            if status == 200 and "<" in body:
                more_scripts, _ = self._harvest_html(
                    body, final, "live-shell")
                scripts.extend(more_scripts)
        self._fetch_js(scripts)

    def _catalog_entries(self, headers, limit=None) -> List[Dict[str, Any]]:
        from .catalog_discovery import (
            CATALOG_PATTERNS, context_base_url, extract_catalog_entries,
            resolve_relative)
        base = context_base_url(self.base_url + "/")
        candidates = list(self.catalog_candidates)
        if self.shell_seen:
            for pattern in CATALOG_PATTERNS:
                url = resolve_relative(base, pattern)
                if url not in candidates:
                    candidates.append(url)
        for url in candidates[:limit or _MAX_CATALOG_TRIES]:
            if self.exhausted:
                break
            status, body, resp_headers = self._send(
                "catalog", "GET", url, headers)
            if status != 200 or not body:
                continue
            if "/login" in resp_headers.get("location", "").lower():
                continue
            text = body.lstrip()
            if text.startswith(")]}'"):
                text = text[4:].lstrip()
            if not text.startswith(("{", "[")):
                continue
            try:
                data = json.loads(text)
            except ValueError:
                continue
            entries = extract_catalog_entries(data, base)
            linked = [e for e in entries
                      if e["content_url"] or e["name"]]
            if len(linked) < 2:
                continue
            self._add_op("GET", self._rel_path(url),
                         source="live-catalog")
            self.catalog_entries = len(linked)
            return linked
        return []

    def _content_phase(self, entries: List[Dict[str, Any]]) -> None:
        def rank(entry: Dict[str, Any]) -> int:
            hay = f"{entry.get('name', '')} {entry.get('link', '')} " \
                  f"{entry.get('category', '')}"
            return 0 if _CONTENT_HINT_RE.search(hay) else 1
        ordered = sorted(entries, key=rank)  # stable: catalog order
        for entry in ordered:
            if self.exhausted or self.content_fetched >= _MAX_CONTENT:
                return
            if self.complete():
                return
            urls = [u for u in (entry.get("content_url"),
                                entry.get("content_url_alt")) if u]
            if not urls and entry.get("url"):
                urls = [entry["url"]]
            for url in urls:
                if not self._rel_path(url) or \
                        _DESTRUCTIVE_RE.search(url):
                    continue
                status, body, resp_headers = self._send(
                    "content", "GET", url, self.owner_headers or None)
                if status != 200 or not body or \
                        "/login" in resp_headers.get(
                            "location", "").lower():
                    continue
                final = url
                self.content_fetched += 1
                self._add_op("GET", self._rel_path(url),
                             source="live-content")
                self._harvest_html(body, final, "live-content")
                break

    def _spec_phase(self) -> None:
        if getattr(self, "_spec_done", False):
            return
        self._spec_done = True
        from .counterfactual_auto import _SPEC_PATHS, model_from_openapi
        for spec_path in _SPEC_PATHS:
            if self.exhausted or self.complete():
                return
            self.spec_tried += 1
            status, body, _ = self._send(
                "openapi", "GET", self.base_url + spec_path)
            if status != 200 or not body:
                continue
            fetched = model_from_openapi(body, self.base_url,
                                         source="openapi-fetched")
            if not fetched.operations:
                continue
            for op in fetched.operations:
                self._add_op(op.method, op.path,
                             [f.name for f in op.body_fields],
                             source="openapi-fetched",
                             content_type=op.content_type)
                # Preserve schema types/enums/security on the merge.
                for mine in self.ops:
                    if (mine.method, mine.path) == op.key:
                        mine.security = mine.security or op.security
                        by_name = {f.name: f for f in mine.body_fields}
                        for fld in op.body_fields:
                            if fld.name in by_name:
                                by_name[fld.name].type = fld.type
                                by_name[fld.name].required = \
                                    fld.required
                                by_name[fld.name].enum = fld.enum
                                by_name[fld.name].format = fld.format
                        break
            if self.complete() or self.sufficient():
                # A fetched spec that models a sufficient universe is
                # the delete evidence too: if it declares no delete
                # operation, walking the remaining spec locations
                # (aliases of the same document) only burns budget.
                return

    def run(self) -> ReconResult:
        seed_count = len(self.ops)
        if not self.complete():
            self._shell_phase()
        if self.sufficient() and not self.delete_sufficient() \
                and not self.catalog_candidates:
            # Only the delete operation is missing and no catalog
            # candidate is known: the OpenAPI spec is the cheapest
            # place it can hide.  With a known catalog candidate the
            # catalog/content walk goes first (delete forms live in
            # content), spec afterwards if still missing.  Generic
            # catalog-pattern guessing is not repeated for delete
            # alone -- the inferred REST candidate is cheaper.
            self._spec_phase()
        if not self.complete() and (self.catalog_candidates
                                    or (self.shell_seen
                                        and not self.sufficient())):
            anon_limit = len(self.catalog_candidates) or 4
            entries = self._catalog_entries(self.owner_headers or None,
                                            limit=anon_limit)
            if not entries and self._ensure_owner():
                # Catalog gated behind auth: retry with the
                # manufactured disposable identity, and harvest the
                # authenticated shell JS if no candidate was known.
                if not self.catalog_candidates:
                    status, body, final = self._get_follow(
                        "shell", self.base_url + "/",
                        self.owner_headers)
                    if status == 200 and "<" in body:
                        scripts, _ = self._harvest_html(
                            body, final, "live-shell")
                        self._fetch_js(scripts)
                entries = self._catalog_entries(self.owner_headers)
            if entries:
                self._content_phase(entries)
        if not self.complete():
            self._spec_phase()
        sufficient = self.sufficient()
        delete_discovered = bool(sufficient
                                 and self.delete_sufficient())
        self.reason = (
            "live surface modelled a sufficient universe with a "
            "discovered delete operation"
            if delete_discovered else
            "live surface modelled a sufficient universe; no delete "
            "operation discovered (inferred REST candidate will be "
            "twin-calibrated on sacrificial objects)"
            if sufficient else
            "live recon exhausted its cap/phases without modelling "
            "a sufficient universe; oracle abstains (not clean)")
        stats = {
            "live": True,
            "sufficient": sufficient,
            "delete_discovered": delete_discovered,
            "requests": self.spent,
            "by_phase": dict(self.by_phase),
            "operations_discovered": max(0, len(self.ops) - seed_count),
            "catalog_entries": self.catalog_entries,
            "content_fetched": self.content_fetched,
            "js_fetched": self.js_fetched,
            "spec_paths_tried": self.spec_tried,
            "identity_manufactured": self.identity_manufactured,
            "pricing": price_live_recon(
                self.cap * 2,
                catalog_entries=self.catalog_entries or None,
                js_files=self.js_fetched or None),
            "reason": self.reason,
        }
        # Pricing worst-case is the cap actually enforced.
        stats["pricing"]["worst_case_requests"] = self.cap
        return ReconResult(
            operations=self.ops, owner_headers=self.owner_headers,
            owner_session_body=self.owner_session_body,
            identity_manufactured=self.identity_manufactured,
            sufficient=sufficient, stats=stats)


def discover_live_surface(runner: Any, base_url: str,
                          seed_ops: Sequence[Any],
                          build_model: Callable,
                          is_sufficient: Callable,
                          manufacture_owner: Callable,
                          owner_headers: Optional[Dict[str, str]] = None,
                          budget: int = 0,
                          is_delete_sufficient: Optional[Callable] = None,
                          ) -> ReconResult:
    """Walk the live surface until the universe model is sufficient
    and a delete operation is discovered, or the recon cap is spent.
    Caller owns rails/budget gating."""
    return _LiveRecon(runner, base_url, seed_ops, build_model,
                      is_sufficient, manufacture_owner,
                      owner_headers or {}, budget,
                      is_delete_sufficient=is_delete_sufficient).run()
