"""RSS / Atom feed fetcher."""

from __future__ import annotations

import logging
import ssl
import urllib.request
from datetime import datetime, timezone

import certifi
import feedparser

from sec_tripwire.config import Config, SourceConfig
from sec_tripwire.models import RawItem

log = logging.getLogger(__name__)

# feedparser uses urllib internally, which on macOS Python (python.org install)
# doesn't find the system CA bundle. We pass certifi's bundle explicitly.
_SSL_CONTEXT = ssl.create_default_context(cafile=certifi.where())
_HTTPS_HANDLER = urllib.request.HTTPSHandler(context=_SSL_CONTEXT)


def fetch(src: SourceConfig, config: Config) -> list[RawItem]:
    parsed = feedparser.parse(src.url, handlers=[_HTTPS_HANDLER])

    if parsed.bozo and not parsed.entries:
        log.warning("RSS %s parse error: %s", src.id, parsed.bozo_exception)
        return []

    items: list[RawItem] = []
    for entry in parsed.entries:
        published_at = _parse_date(entry)
        body = _extract_body(entry)
        items.append(
            RawItem(
                source_id=src.id,
                source_tier=src.tier,
                source_url=getattr(entry, "link", src.url),
                title=getattr(entry, "title", "(no title)"),
                body=body,
                published_at=published_at,
                source_item_id=getattr(entry, "id", "") or getattr(entry, "link", ""),
            )
        )
    return items


def _parse_date(entry) -> datetime | None:
    for attr in ("published_parsed", "updated_parsed"):
        t = getattr(entry, attr, None)
        if t:
            try:
                return datetime(*t[:6], tzinfo=timezone.utc)
            except (TypeError, ValueError):
                continue
    return None


def _extract_body(entry) -> str:
    """Pull the best textual body we can. Different feeds use different fields."""
    if hasattr(entry, "content") and entry.content:
        return entry.content[0].get("value", "")
    if hasattr(entry, "summary"):
        return entry.summary
    if hasattr(entry, "description"):
        return entry.description
    return ""
