"""Web search sources — Tavily and DuckDuckGo.

The `url` field in SourceConfig carries the search query string for these
source types (not an actual URL). Results are returned as RawItem headlines;
the body is whatever snippet the search API provides, which is enough for
the triager to classify severity.

Source types:
    search_tavily  — Tavily API (requires TAVILY_API_KEY)
    search_ddgs    — DuckDuckGo via duckduckgo-search (no key required)
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from sec_tripwire.config import Config, SourceConfig
from sec_tripwire.models import RawItem

try:
    from tavily import TavilyClient
    _TAVILY_AVAILABLE = True
except ImportError:
    TavilyClient = None  # type: ignore[assignment,misc]
    _TAVILY_AVAILABLE = False

try:
    from ddgs import DDGS
    _DDGS_AVAILABLE = True
except ImportError:
    DDGS = None  # type: ignore[assignment,misc]
    _DDGS_AVAILABLE = False

log = logging.getLogger(__name__)

_MAX_RESULTS = 20
_TIME_LIMIT_DAYS = 1  # only fetch items from the last 24 hours


def fetch(src: SourceConfig, config: Config) -> list[RawItem]:
    query = src.url  # url field holds the search query for search source types
    if src.type == "search_tavily":
        return _fetch_tavily(src, query, config)
    if src.type == "search_ddgs":
        return _fetch_ddgs(src, query)
    log.warning("web_search: unknown type %s", src.type)
    return []


# ── Tavily ────────────────────────────────────────────────────────────────────

def _fetch_tavily(src: SourceConfig, query: str, config: Config) -> list[RawItem]:
    if not _TAVILY_AVAILABLE:
        log.error("tavily-python not installed; run: pip install tavily-python")
        return []
    if not config.tavily_api_key:
        log.warning("search_tavily source %s skipped: TAVILY_API_KEY not set", src.id)
        return []

    try:
        client = TavilyClient(api_key=config.tavily_api_key)
        response = client.search(
            query=query,
            max_results=_MAX_RESULTS,
            days=_TIME_LIMIT_DAYS,
            include_answer=False,
        )
    except Exception as e:
        log.exception("Tavily search failed for source %s: %s", src.id, e)
        return []

    now = datetime.now(timezone.utc)
    items: list[RawItem] = []
    for r in response.get("results", []):
        url = r.get("url", "")
        title = r.get("title", "(no title)")
        body = r.get("content", "") or title
        items.append(
            RawItem(
                source_id=src.id,
                source_tier=src.tier,
                source_url=url,
                title=title,
                body=body,
                published_at=now,
                source_item_id=url,
            )
        )
    return items


# ── DuckDuckGo ────────────────────────────────────────────────────────────────

def _fetch_ddgs(src: SourceConfig, query: str) -> list[RawItem]:
    if not _DDGS_AVAILABLE:
        log.error("duckduckgo-search not installed; run: pip install duckduckgo-search")
        return []

    try:
        with DDGS() as ddgs:
            raw = list(ddgs.text(query, max_results=_MAX_RESULTS, timelimit="d"))
    except Exception as e:
        log.exception("DDGS search failed for source %s: %s", src.id, e)
        return []

    now = datetime.now(timezone.utc)
    items: list[RawItem] = []
    for r in raw:
        url = r.get("href", "")
        title = r.get("title", "(no title)")
        body = r.get("body", "") or title
        items.append(
            RawItem(
                source_id=src.id,
                source_tier=src.tier,
                source_url=url,
                title=title,
                body=body,
                published_at=now,
                source_item_id=url,
            )
        )
    return items
