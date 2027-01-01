"""Scope-path containment for base-path targets.

When the operator points a scan at a directory-like URL with a
non-root path (``http://host/altoromutual/``, ``/dvwa/``,
``/WebGoat/``), that path is the declared application mount: the
authorization covers that subtree, not the whole origin.  Probing
synthesized paths at the origin root (``/manager/html``,
``/examples/...``, ``/.env``) then leaves scope -- on a shared host
that is somebody else's application, and in a bug-bounty program it
voids safe harbor.  It also pollutes results with default-webapp
noise from sibling mounts.

Containment rule (deliberately narrow so entry-point seeds keep
working):

* A target URL whose path is a single directory segment
  (``/altoromutual/``, ``/dvwa/``, ``/WebGoat/``) declares a scope
  prefix -- that is the shape of a webapp mount/context path.
* A deeper directory path (``/lab/sql/``) is a seed page inside an
  application whose surface legitimately spans sibling paths
  (``/static/...``, ``/lab/echo``), not a mount, and declares no
  prefix.  Likewise a target without a trailing slash (``/login``,
  ``/xss``) is an entry point.
* Containment is active only when *every* target URL declares a
  prefix; a root or entry-point target means origin scope.
* ``--include-external`` or ``--no-scope-path`` disables it.

Callers use this in two ways:

* Synthesized probes (scenario recipes, well-known paths, common
  endpoint guesses) are *rebased* under the prefix -- the same check
  still runs, against the in-scope mount.
* Discovered URLs (crawl links, JS-extracted absolute paths,
  endpoint findings) outside every prefix are out of scope and are
  neither probed nor reported as target surface.

Origin-level policy files are the one exception: ``/robots.txt``
governs the prefix subtree, so fetching it stays allowed (callers
handle that explicitly).
"""

from __future__ import annotations

from typing import Iterable, List, Optional
from urllib.parse import unquote, urlparse


def scope_prefix_for_url(url: str) -> str:
    """Return the declared scope prefix for one target URL, or ''.

    Only a single-segment directory path declares a mount.
    ``http://host/app/`` -> ``/app``; ``http://host/lab/sql/``,
    ``http://host/app``, ``http://host/`` and ``http://host`` ->
    ``''``.
    """
    try:
        path = urlparse(url or "").path or ""
    except ValueError:
        return ""
    if len(path) > 1 and path.endswith("/"):
        segment = path.strip("/")
        if segment and "/" not in segment:
            return "/" + segment
    return ""


def scope_prefixes_for_urls(urls: Iterable[str]) -> List[str]:
    """Prefixes for a target set; [] unless every target declares one."""
    cleaned = [u.strip() for u in urls if u and u.strip()]
    if not cleaned:
        return []
    prefixes: List[str] = []
    for url in cleaned:
        prefix = scope_prefix_for_url(url)
        if not prefix:
            return []
        if prefix not in prefixes:
            prefixes.append(prefix)
    return prefixes


def scope_prefixes(settings) -> List[str]:
    """Active scope prefixes for a settings object ([] = origin scope)."""
    if settings is None:
        return []
    if not getattr(settings, "scope_path_containment", True):
        return []
    if getattr(settings, "include_external", False):
        return []
    urls = []
    primary = (getattr(settings, "url", "") or "").strip()
    if primary:
        urls.append(primary)
    for extra in getattr(settings, "multi_targets", []) or []:
        extra = (extra or "").strip()
        if extra and extra not in urls:
            urls.append(extra)
    return scope_prefixes_for_urls(urls)


def primary_prefix(settings) -> str:
    """Prefix declared by the primary target URL, if containment is on."""
    prefixes = scope_prefixes(settings)
    if not prefixes:
        return ""
    own = scope_prefix_for_url(getattr(settings, "url", "") or "")
    return own if own in prefixes else prefixes[0]


def path_in_scope(path: str, prefixes: Iterable[str]) -> bool:
    """Segment-boundary prefix test: /app2 is not inside /app."""
    prefixes = list(prefixes)
    if not prefixes:
        return True
    candidate = unquote(path or "/")
    if not candidate.startswith("/"):
        candidate = "/" + candidate
    for prefix in prefixes:
        if candidate == prefix or candidate.startswith(prefix + "/"):
            return True
    return False


def url_path_in_scope(url: str, prefixes: Iterable[str]) -> bool:
    """Path-dimension scope test for an absolute or root-relative URL.

    Origin/host checks stay with the caller.  Non-HTTP schemes and
    fragment-only references are not path-scoped here.
    """
    prefixes = list(prefixes)
    if not prefixes:
        return True
    raw = (url or "").strip()
    if not raw or raw.startswith("#"):
        return True
    try:
        parsed = urlparse(raw)
    except ValueError:
        return False
    if parsed.scheme and parsed.scheme.lower() not in ("http", "https", "ws", "wss"):
        return True
    return path_in_scope(parsed.path or "/", prefixes)


def rebase_probe_url(origin: str, probe_path: str, prefix: str) -> str:
    """Join a synthesized probe path under the scope prefix.

    ``rebase_probe_url('http://h', '/manager/html', '/app')`` ->
    ``http://h/app/manager/html``.  A probe already under the prefix
    (or no prefix) is joined at the origin unchanged.  Query strings
    in the probe path are preserved.
    """
    origin = (origin or "").rstrip("/")
    probe = probe_path or "/"
    if not probe.startswith("/"):
        probe = "/" + probe
    if prefix and not path_in_scope(probe.split("?", 1)[0], [prefix]):
        probe = prefix + probe
    return origin + probe


def contained_probe_url(settings, origin: str, probe_path: str) -> str:
    """Rebase a synthesized probe under the primary prefix, if any."""
    return rebase_probe_url(origin, probe_path, primary_prefix(settings))
