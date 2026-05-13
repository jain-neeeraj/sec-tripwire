"""Tests for web_search source — mocks the search SDKs so no network or API
keys are needed."""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from sec_tripwire.models import RawItem, SourceTier
from sec_tripwire.config import SourceConfig, Config
from sec_tripwire.sources.web_search import fetch


def _src(type_: str) -> SourceConfig:
    return SourceConfig(
        id=f"test_{type_}",
        tier=SourceTier.B,
        type=type_,
        url="CVE security vulnerability exploit",
    )


def _config(tavily_key: str = "tvly-test") -> Config:
    cfg = Config()
    cfg.tavily_api_key = tavily_key
    return cfg


# ── Tavily ────────────────────────────────────────────────────────────────────

def test_tavily_returns_raw_items():
    fake_response = {
        "results": [
            {"title": "Critical RCE in Foo", "url": "https://example.com/1", "content": "Details here."},
            {"title": "CVE-2026-9999 exploited", "url": "https://example.com/2", "content": ""},
        ]
    }
    mock_client = MagicMock()
    mock_client.search.return_value = fake_response

    with patch("sec_tripwire.sources.web_search.TavilyClient", return_value=mock_client):
        items = fetch(_src("search_tavily"), _config())

    assert len(items) == 2
    assert all(isinstance(i, RawItem) for i in items)
    assert items[0].title == "Critical RCE in Foo"
    assert items[0].source_id == "test_search_tavily"
    assert items[0].source_tier == SourceTier.B
    # Falls back to title when content is empty.
    assert items[1].body == "CVE-2026-9999 exploited"


def test_tavily_skipped_when_no_key():
    items = fetch(_src("search_tavily"), _config(tavily_key=""))
    assert items == []


def test_tavily_api_error_returns_empty():
    mock_client = MagicMock()
    mock_client.search.side_effect = RuntimeError("rate limited")

    with patch("sec_tripwire.sources.web_search.TavilyClient", return_value=mock_client):
        items = fetch(_src("search_tavily"), _config())

    assert items == []


# ── DuckDuckGo ────────────────────────────────────────────────────────────────

def test_ddgs_returns_raw_items():
    fake_results = [
        {"title": "Zero-day in Bar", "href": "https://example.com/a", "body": "Researchers found..."},
        {"title": "Supply chain attack", "href": "https://example.com/b", "body": "npm package hijacked"},
    ]
    mock_ddgs = MagicMock()
    mock_ddgs.__enter__ = lambda s: s
    mock_ddgs.__exit__ = MagicMock(return_value=False)
    mock_ddgs.text.return_value = iter(fake_results)

    with patch("sec_tripwire.sources.web_search.DDGS", return_value=mock_ddgs):
        items = fetch(_src("search_ddgs"), _config())

    assert len(items) == 2
    assert items[0].title == "Zero-day in Bar"
    assert items[0].source_url == "https://example.com/a"
    assert items[1].body == "npm package hijacked"


def test_ddgs_error_returns_empty():
    mock_ddgs = MagicMock()
    mock_ddgs.__enter__ = lambda s: s
    mock_ddgs.__exit__ = MagicMock(return_value=False)
    mock_ddgs.text.side_effect = Exception("blocked")

    with patch("sec_tripwire.sources.web_search.DDGS", return_value=mock_ddgs):
        items = fetch(_src("search_ddgs"), _config())

    assert items == []


def test_source_item_id_is_url_for_dedup():
    """source_item_id must equal the result URL so the deduper can fingerprint it."""
    fake_response = {
        "results": [{"title": "T", "url": "https://example.com/x", "content": "c"}]
    }
    mock_client = MagicMock()
    mock_client.search.return_value = fake_response

    with patch("sec_tripwire.sources.web_search.TavilyClient", return_value=mock_client):
        items = fetch(_src("search_tavily"), _config())

    assert items[0].source_item_id == "https://example.com/x"
