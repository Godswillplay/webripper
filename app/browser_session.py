"""
Browser session import: turn an exported browser session into auth contexts.

Accepts the shapes people actually export from their own browser:

- Cookie-Editor / EditThisCookie JSON: a list of cookie objects
  (``name``, ``value``, ``domain``, ``path``, ``secure``, ``httpOnly``,
  ``expirationDate``/``expires``, ``sameSite``).
- A mapping with a ``cookies`` list, optionally with ``localStorage`` /
  ``sessionStorage`` maps and a ``url``/``origin``.
- Playwright-style storage state: ``{"cookies": [...], "origins": [...]}``.
- A bare ``{"name": "value", ...}`` cookie map, or a raw Cookie header string.

Imported cookies are grouped by domain into named :class:`AuthContext`
objects. Values live only in memory and in the context's own header
building; every summary/serialization path redacts them (AuthContext
already redacts by default, and this module never writes the raw export
anywhere). Expired cookies are dropped and reported by name only.
"""

from __future__ import annotations

import json
import math
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .auth_context import AuthContext, AuthContextManager

_TOKEN_STORAGE_KEYS = ("access_token", "auth_token", "id_token", "jwt", "token")


@dataclass
class ImportedSession:
    """Result of a browser-session import (values stay in contexts only)."""

    contexts: Dict[str, AuthContext] = field(default_factory=dict)
    cookie_names: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    expired_names: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    storage_keys: List[str] = field(default_factory=list)
    origin: str = ""

    def to_summary(self) -> Dict[str, Any]:
        """Redacted summary safe for reports/logs (no cookie values)."""
        return {
            "contexts": {name: ctx.to_dict(redact_secrets=True)
                         for name, ctx in self.contexts.items()},
            "cookie_names": list(self.cookie_names),
            "domains": list(self.domains),
            "expired_cookie_names": list(self.expired_names),
            "skipped": list(self.skipped),
            "storage_keys": list(self.storage_keys),
            "origin": self.origin,
        }


def _slug_domain(domain: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (domain or "").lower().lstrip(".")).strip("-")
    return slug or "browser"


def _cookie_expiry(raw: Dict[str, Any]) -> Optional[float]:
    for key in ("expirationDate", "expires", "expiry", "expire"):
        val = raw.get(key)
        if isinstance(val, bool):
            continue
        if isinstance(val, (int, float)) and math.isfinite(val) and val > 0:
            # Milliseconds since epoch show up in some exports.
            return val / 1000.0 if val > 10_000_000_000 else float(val)
    return None


def _iter_cookie_dicts(data: Any) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Normalize supported export shapes to (cookie dicts, extras)."""
    extras: Dict[str, Any] = {}
    if isinstance(data, str):
        text = data.strip()
        if text.startswith(("[", "{")):
            return _iter_cookie_dicts(json.loads(text))
        # Raw Cookie header string.
        cookies = []
        for part in text.split(";"):
            if "=" in part:
                name, value = part.split("=", 1)
                cookies.append({"name": name.strip(), "value": value.strip()})
        return cookies, extras
    if isinstance(data, list):
        return [c for c in data if isinstance(c, dict)], extras
    if isinstance(data, dict):
        extras["origin"] = str(data.get("url") or data.get("origin") or "")
        for key in ("localStorage", "sessionStorage"):
            if isinstance(data.get(key), dict):
                extras.setdefault("storage", {}).update(data[key])
        cookies = data.get("cookies")
        origins = data.get("origins")
        if isinstance(origins, list):
            for origin in origins:
                if not isinstance(origin, dict):
                    continue
                if not extras["origin"]:
                    extras["origin"] = str(origin.get("origin") or "")
                local_storage = origin.get("localStorage")
                if isinstance(local_storage, list):
                    for item in local_storage:
                        if isinstance(item, dict) and item.get("name"):
                            extras.setdefault("storage", {})[str(item["name"])] = item.get("value", "")
        if isinstance(cookies, list):
            return [c for c in cookies if isinstance(c, dict)], extras
        if isinstance(origins, list):
            return [], extras
        # Bare name -> value map.
        if data and all(isinstance(v, (str, int, float)) for v in data.values()):
            return [{"name": k, "value": str(v)} for k, v in data.items()], extras
    raise ValueError("Unrecognized browser session export shape")


def import_browser_session(
    data: Any,
    *,
    name_prefix: str = "browser",
    probe_url: str = "",
    probe_marker: str = "",
    probe_negative_marker: str = "",
    now: Optional[float] = None,
) -> ImportedSession:
    """Import an exported browser session into per-domain auth contexts.

    ``probe_url``/markers are wired onto every created context so the
    existing session-validity probe runs before/during scans; when no
    probe URL is given but the export carries an origin, the origin root
    becomes the probe URL.
    """
    cookie_dicts, extras = _iter_cookie_dicts(data)
    now = time.time() if now is None else now
    result = ImportedSession(origin=str(extras.get("origin") or ""))

    by_domain: Dict[str, List[Tuple[str, str]]] = {}
    for raw in cookie_dicts:
        name = str(raw.get("name") or "").replace("\r", "").replace("\n", "").strip()
        value = raw.get("value")
        if not name or value is None:
            result.skipped.append(f"cookie without name/value: {name or '<unnamed>'}")
            continue
        clean_value = str(value).replace("\r", "").replace("\n", "")
        expiry = _cookie_expiry(raw)
        if expiry is not None and expiry <= now:
            result.expired_names.append(name)
            continue
        domain = str(raw.get("domain") or "").strip().lower().lstrip(".")
        by_domain.setdefault(domain, []).append((name, clean_value))
        result.cookie_names.append(name)

    storage = extras.get("storage") or {}
    result.storage_keys = sorted(str(k) for k in storage.keys())
    bearer = ""
    for key in _TOKEN_STORAGE_KEYS:
        for stored_key, stored_val in storage.items():
            if str(stored_key).lower() == key and isinstance(stored_val, str) and stored_val.strip():
                bearer = stored_val.strip()
                break
        if bearer:
            break

    effective_probe = probe_url.strip()
    if not effective_probe and result.origin:
        parsed = urlparse(result.origin)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            effective_probe = f"{parsed.scheme}://{parsed.netloc}/"

    if not by_domain and not bearer:
        raise ValueError("Browser session export contained no usable cookies or tokens")

    for domain, pairs in sorted(by_domain.items()):
        # Last value wins per cookie name, order preserved.
        deduped: Dict[str, str] = {}
        for name, value in pairs:
            deduped[name] = value
        cookie_header = "; ".join(f"{n}={v}" for n, v in deduped.items())
        ctx_name = f"{name_prefix}-{_slug_domain(domain)}" if domain else name_prefix
        headers: Dict[str, str] = {}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        result.contexts[ctx_name] = AuthContext(
            name=ctx_name,
            auth_type="cookie",
            cookies=cookie_header,
            headers=headers,
            probe_url=effective_probe,
            probe_marker=probe_marker,
            probe_negative_marker=probe_negative_marker,
        )
        if domain:
            result.domains.append(domain)

    if not result.contexts and bearer:
        result.contexts[name_prefix] = AuthContext(
            name=name_prefix,
            auth_type="bearer",
            token=bearer,
            probe_url=effective_probe,
            probe_marker=probe_marker,
            probe_negative_marker=probe_negative_marker,
        )

    return result


def load_browser_session_file(path: str, **kwargs: Any) -> ImportedSession:
    """Load and import a browser session export from a local file.

    The file is read only; it is never copied into reports or stores.
    """
    if not path or not os.path.isfile(path):
        raise FileNotFoundError(f"Browser session file not found: {path}")
    with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
        raw = fh.read()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = raw  # raw Cookie header text
    return import_browser_session(data, **kwargs)


def register_imported_session(
    manager: AuthContextManager,
    imported: ImportedSession,
    *,
    activate: bool = True,
) -> Optional[str]:
    """Register imported contexts into a manager; returns active name."""
    first: Optional[str] = None
    for name, ctx in imported.contexts.items():
        manager.register(ctx, key=name)
        if first is None:
            first = name
    if activate and first:
        manager.set_active(first)
    return first
