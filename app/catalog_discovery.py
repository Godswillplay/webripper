"""Authenticated SPA catalog/menu discovery helpers (pure, generic).

Many authenticated SPAs (training platforms, admin consoles, LMS/course
apps) expose their whole surface through one catalog document: a nested
JSON menu of categories -> items, where each item links to a content
page (often a hash route like ``#lesson/Foo.lesson/0``) and each content
page carries the real assignment/action forms. An unauthenticated crawl
only sees the login page, and JS route extraction alone never enumerates
the items, so the authenticated surface stays undiscovered.

This module holds the target-agnostic pieces: context-path resolution,
catalog JSON walking, hash-route -> content-URL derivation, and HTML
form/script extraction. No target-specific item lists live here; the
only baked-in knowledge is generic catalog endpoint *patterns* used as
a fallback when JS extraction finds nothing.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

# Fallback catalog endpoint patterns, relative to the app context path
# (and, secondarily, the origin root). JS-extracted candidates are
# always tried first; these only fill the gap when the shell's JS is
# opaque. Bounded and GET-only.
CATALOG_PATTERNS = (
    "service/lessonmenu.mvc",
    "service/menu.mvc",
    "service/catalog.mvc",
    "service/navigation.mvc",
    "api/menu",
    "api/catalog",
    "api/lessons",
    "api/courses",
    "api/modules",
    "api/navigation",
    "api/v1/menu",
    "api/v1/catalog",
    "menu.json",
    "catalog.json",
    "lessons.json",
    "courses.json",
)

_CATALOG_HINT_RE = re.compile(
    r"(?:menu|catalog|lesson|course|module|navigation|sidebar|overview)",
    re.IGNORECASE)
_CONTENT_EXTS = (".lesson", ".html", ".htm", ".jsp", ".php", ".aspx",
                 ".mvc", ".action", ".do", ".xhtml")
_NAME_KEYS = ("name", "title", "label", "text", "displayName", "heading")
_LINK_KEYS = ("link", "href", "url", "path", "route", "uri", "target")
_DESTRUCTIVE_RE = re.compile(
    r"(?:^|/)(?:logout|signout|sign-out|log-out|delete|destroy|remove|"
    r"terminate|shutdown|restart)(?:[/_\-.]|$)", re.IGNORECASE)


def is_catalog_candidate(url: str) -> bool:
    return bool(_CATALOG_HINT_RE.search(urlparse(url or "").path or ""))


def is_destructive(url: str) -> bool:
    return bool(_DESTRUCTIVE_RE.search(urlparse(url or "").path or ""))


def context_base_url(target: str) -> str:
    """Directory URL that relative SPA references resolve against.

    ``http://h/WebGoat`` is an app context, not a file: relative
    references in its JS (``service/menu.mvc``) resolve under
    ``/WebGoat/``, while ``urljoin(target, rel)`` would drop the
    context segment. A last segment with a file extension, or a
    well-known page name (login/register/index/...), is a page inside
    the context, so its parent is the base.
    """
    parsed = urlparse(target or "")
    if not parsed.scheme or not parsed.netloc:
        return target or ""
    path = parsed.path or "/"
    if path.endswith("/"):
        base_path = path
    else:
        last = path.rsplit("/", 1)[-1]
        page_names = {"login", "register", "registration", "signup",
                      "signin", "index", "home", "main", "dashboard",
                      "logout"}
        if "." in last or last.lower() in page_names:
            base_path = path[: len(path) - len(last)]
        else:
            base_path = path + "/"
    return f"{parsed.scheme}://{parsed.netloc}{base_path}"


def resolve_relative(base: str, ref: str) -> str:
    """Resolve ``ref`` against an app context base (see above)."""
    ref = (ref or "").strip()
    if not ref:
        return ""
    if ref.startswith(("http://", "https://")):
        return ref
    if ref.startswith("#"):
        return context_base_url(base) + ref
    if ref.startswith("/"):
        parsed = urlparse(base)
        return f"{parsed.scheme}://{parsed.netloc}{ref}"
    return urljoin(context_base_url(base), ref)


def content_url_from_link(link: str, base: str) -> str:
    """Fetchable content URL for a catalog link, or "" if none.

    Hash routes that embed a content document
    (``#lesson/Foo.lesson/0``, ``#/pages/intro.html``) map to that
    document under the context path; the trailing page/stage segment
    is client-side pagination. Plain hash routes (``#/admin/users``)
    have no server document and return "". Ordinary relative or
    absolute links resolve normally.
    """
    link = (link or "").strip()
    if not link or link.startswith(("javascript:", "mailto:", "data:")):
        return ""
    if link.startswith("#"):
        fragment = link.lstrip("#").lstrip("!")
        segments = [s for s in fragment.split("/") if s]
        for idx, seg in enumerate(segments):
            if seg.lower().endswith(_CONTENT_EXTS):
                # "#lesson/Foo.lesson/0": the leading segment is the
                # client route namespace; the document is Foo.lesson
                # under the context. "#/pages/intro.html" keeps its
                # directory. The scanner also tries the full-path
                # variant (content_url_alt) when this one 404s.
                if idx == 1 and segments[0].lower() in (
                        "lesson", "page", "view", "route", "module",
                        "course", "item", "content"):
                    return urljoin(context_base_url(base), seg)
                return urljoin(context_base_url(base),
                               "/".join(segments[: idx + 1]))
        return ""
    return resolve_relative(base, link)


def extract_catalog_entries(data: Any, base: str,
                            cap: int = 500) -> List[Dict[str, Any]]:
    """Walk nested catalog JSON into flat entries.

    Any dict carrying a link-ish string is an entry; any nested
    list/dict is walked, with the nearest named ancestor recorded as
    the category. This covers category->children->children menus,
    ``{items: [...]}`` envelopes, and flat course/lesson lists alike.
    """
    entries: List[Dict[str, Any]] = []
    seen = set()

    def walk(node: Any, category: str, depth: int) -> None:
        if len(entries) >= cap or depth > 8:
            return
        if isinstance(node, list):
            for item in node:
                walk(item, category, depth + 1)
            return
        if not isinstance(node, dict):
            return
        name = ""
        for key in _NAME_KEYS:
            val = node.get(key)
            if isinstance(val, str) and val.strip():
                name = val.strip()[:200]
                break
        link = ""
        for key in _LINK_KEYS:
            val = node.get(key)
            if isinstance(val, str) and val.strip() and \
                    not val.strip().startswith(("javascript:", "mailto:")):
                link = val.strip()
                break
        has_children = any(isinstance(v, (list, dict))
                           for v in node.values())
        if link and (name or content_url_from_link(link, base)):
            content_url = content_url_from_link(link, base)
            key = (content_url or link, name)
            # A category node that also links somewhere is still an
            # entry, but pure containers (children, no content) are not.
            if key not in seen and (content_url or not has_children):
                seen.add(key)
                alt = ""
                if link.startswith("#") and content_url:
                    fragment = link.lstrip("#").lstrip("!")
                    segs = [s for s in fragment.split("/") if s]
                    for idx, seg in enumerate(segs):
                        if seg.lower().endswith(_CONTENT_EXTS):
                            alt = urljoin(context_base_url(base),
                                          "/".join(segs[: idx + 1]))
                            break
                    if alt == content_url:
                        alt = ""
                entries.append({
                    "name": name,
                    "link": link,
                    "url": content_url or resolve_relative(base, link),
                    "content_url": content_url,
                    "content_url_alt": alt,
                    "category": category,
                    "depth": depth,
                })
        child_category = name if (name and has_children) else category
        for val in node.values():
            if isinstance(val, (list, dict)):
                walk(val, child_category, depth + 1)

    walk(data, "", 0)
    return entries


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: List[Dict[str, Any]] = []
        self.links: List[str] = []
        self.scripts: List[str] = []
        self.inline_scripts: List[str] = []
        self._form: Optional[Dict[str, Any]] = None
        self._script_buf: Optional[List[str]] = None

    def handle_starttag(self, tag, attrs):
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._form = {
                "action": attr.get("action", ""),
                "method": (attr.get("method") or "GET").upper(),
                "fields": [],
            }
        elif tag in ("input", "textarea", "select") and self._form is not None:
            if attr.get("name"):
                self._form["fields"].append({
                    "name": attr["name"],
                    "type": (attr.get("type") or "text").lower(),
                    "value": attr.get("value", ""),
                })
        elif tag == "a" and attr.get("href"):
            self.links.append(attr["href"])
        elif tag == "script":
            if attr.get("src"):
                self.scripts.append(attr["src"])
            else:
                self._script_buf = []

    def handle_data(self, data):
        if self._script_buf is not None:
            self._script_buf.append(data)

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None
        elif tag == "script" and self._script_buf is not None:
            text = "".join(self._script_buf).strip()
            if text:
                self.inline_scripts.append(text)
            self._script_buf = None


def parse_html_surface(html: str, page_url: str) -> Dict[str, Any]:
    """Forms (absolute action), links, script srcs, inline scripts."""
    parser = _FormParser()
    try:
        parser.feed(html or "")
    except Exception:
        pass
    if parser._form is not None:
        parser.forms.append(parser._form)
    forms = []
    for form in parser.forms:
        action = form["action"].strip()
        forms.append({
            "action": resolve_relative(page_url, action) if action
                      else page_url.split("#")[0],
            "method": form["method"] if form["method"] in ("GET", "POST")
                      else "POST",
            "fields": form["fields"],
        })
    return {
        "forms": forms,
        "links": [resolve_relative(page_url, href)
                  for href in parser.links if href.strip()],
        "scripts": [resolve_relative(page_url, src)
                    for src in parser.scripts if src.strip()],
        "inline_scripts": parser.inline_scripts,
    }
