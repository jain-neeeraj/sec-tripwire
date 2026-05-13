"""Source dispatcher.

Tries each source independently — one failed source must not break the run.
Each source type module exposes a `fetch(cfg) -> list[RawItem]` function.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sec_tripwire.config import Config, SourceConfig
from sec_tripwire.models import RawItem
from sec_tripwire.sources import rss, github_advisories, json_feed, web_search

log = logging.getLogger(__name__)

_FETCHERS = {
    "rss": rss.fetch,
    "github_advisories": github_advisories.fetch,
    "json": json_feed.fetch,
    "search_tavily": web_search.fetch,
    "search_ddgs": web_search.fetch,
}


def fetch_all_sources(config: Config) -> list[RawItem]:
    """Pull from every configured source. Filter by age. Return raw items.

    Failures in one source are logged but never raised — we always return
    whatever we managed to collect.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(
        hours=config.settings.max_item_age_hours
    )

    all_items: list[RawItem] = []
    for src in config.sources:
        try:
            fetcher = _FETCHERS.get(src.type)
            if not fetcher:
                log.warning("No fetcher for source type %s (%s)", src.type, src.id)
                continue

            items = fetcher(src, config)
            # Age filter — drop items older than cutoff. If published_at is
            # None, we keep it (better to over-trigger than miss).
            fresh = [
                i for i in items
                if i.published_at is None or i.published_at >= cutoff
            ]
            log.info(
                "Source %s: fetched %d items, %d fresh",
                src.id, len(items), len(fresh),
            )
            all_items.extend(fresh)
        except Exception as e:
            log.exception("Source %s failed: %s", src.id, e)

    return all_items
