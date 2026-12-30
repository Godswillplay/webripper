"""Cleaning for URLs extracted from page/JSON/JS text.

Extracted hrefs are not always URLs: a JSON body embedding
``<a href="https://example.com/x">`` in a string field HTML-parses to
the href ``\\"https://example.com/x\\"``, which naive urljoin turns
into the garbage same-origin path ``/api/Products/"https:/example.com/x"``
-- fetched, 500s, and (via AutoThrottle backoff) paces the whole crawl.
Recover the real URL when the escaping is unambiguous; reject the rest
instead of fetching extraction garbage.
"""
from __future__ import annotations

import re
from typing import Optional

_BAD_CHARS = re.compile(r'[\s"<>`\\\x00-\x1f\x7f]')
_SCHEME_IN_PATH = re.compile(r"(?:^|/)[a-z][a-z0-9+.-]*:/", re.IGNORECASE)
_ABSOLUTE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)


def clean_extracted_url(raw: str) -> Optional[str]:
    """Return a fetchable extracted URL, or None for extraction garbage."""
    if not raw:
        return None
    url = str(raw).strip()
    # JSON string escaping inside embedded HTML/JS: \" \' \/
    url = url.replace('\\"', '"').replace("\\'", "'").replace("\\/", "/")
    # Wrapping quotes left over from the embedding context.
    url = url.strip(" \t\r\n\"'")
    if not url:
        return None
    if _BAD_CHARS.search(url):
        return None
    # A scheme buried in the path (/api/Products/https:/host/x) is an
    # extraction artifact, not a route. Query strings may legitimately
    # carry URLs (?url=https://...), so only inspect pre-query part.
    pre_query = url.split("?", 1)[0].split("#", 1)[0]
    if not _ABSOLUTE.match(pre_query) and _SCHEME_IN_PATH.search(pre_query):
        return None
    return url
