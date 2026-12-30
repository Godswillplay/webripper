"""Pin ``localhost`` / ``*.localhost`` to loopback when connecting.

Lab-manager start flows (e.g. a theory page launching a per-user lab
behind a Host-routing reverse proxy) return URLs like
``http://<lab>.<user>.localhost/``. Browsers resolve ``*.localhost``
to loopback per RFC 6761, but system DNS may wildcard-resolve it to a
non-loopback address -- which would send the operator's session
headers off-box and never reach the lab. Pinning localhost names to
127.0.0.1 at connect time (Host header / SNI keep the original name,
so Host routing still works) matches browser semantics and keeps lab
traffic on-box. All other names delegate to aiohttp's default
resolver unchanged.
"""

from __future__ import annotations

import socket
from typing import List

from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.resolver import DefaultResolver


def is_localhost_name(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    return h == "localhost" or h.endswith(".localhost")


class LocalhostPinningResolver(AbstractResolver):
    """Default resolver, except localhost names always -> 127.0.0.1."""

    def __init__(self) -> None:
        # Lazy: DefaultResolver binds to the running loop, and
        # connectors are often built outside async context.
        self._default = None

    async def resolve(self, host: str, port: int = 0,
                      family: socket.AddressFamily = socket.AF_INET,
                      ) -> List[ResolveResult]:
        if is_localhost_name(host):
            return [{
                "hostname": host,
                "host": "127.0.0.1",
                "port": port,
                "family": socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            }]
        if self._default is None:
            self._default = DefaultResolver()
        return await self._default.resolve(host, port, family)

    async def close(self) -> None:
        if self._default is not None:
            await self._default.close()
            self._default = None


def pin_localhost_url(url: str):
    """For urllib callers: rewrite a localhost-name URL to 127.0.0.1.

    Returns ``(url, host_header)``; host_header is None when no
    rewrite happened. The original netloc rides in Host so
    Host-routing proxies still dispatch to the right lab.
    """
    from urllib.parse import urlparse, urlunparse
    parsed = urlparse(url or "")
    if parsed.scheme.lower() not in ("http", "https"):
        return url, None
    if not is_localhost_name(parsed.hostname or ""):
        return url, None
    if (parsed.hostname or "").lower() == "localhost":
        return url, None  # already resolves to loopback everywhere
    netloc = "127.0.0.1"
    if parsed.port:
        netloc = f"127.0.0.1:{parsed.port}"
    return urlunparse(parsed._replace(netloc=netloc)), parsed.netloc


def lab_connector():
    """TCPConnector with localhost pinning (for lab-origin traffic)."""
    import aiohttp
    return aiohttp.TCPConnector(
        ssl=False, resolver=LocalhostPinningResolver())
