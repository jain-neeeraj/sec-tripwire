"""Tests for the pre-filter gates."""

import json
import tempfile
from pathlib import Path

import pytest

from sec_tripwire.config import Config
from sec_tripwire.models import RawItem, SourceTier
from sec_tripwire.prefilter import (
    passes_keyword_filter,
    passes_inventory_filter,
    should_triage,
    _inventory_terms,
)


def _item(title="", body="", tier=SourceTier.B) -> RawItem:
    return RawItem(
        source_id="test",
        source_tier=tier,
        source_url="https://example.com",
        title=title,
        body=body,
    )


def _config_with_inventory(inv: dict) -> Config:
    # Write inventory to a temp file; clear lru_cache so it reloads.
    _inventory_terms.cache_clear()
    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    )
    json.dump(inv, tmp)
    tmp.flush()
    cfg = Config()
    cfg.inventory_path = Path(tmp.name)
    return cfg


# ── Keyword filter ─────────────────────────────────────────────────────────────

def test_cve_in_title_passes():
    assert passes_keyword_filter(_item(title="CVE-2026-1234 exploited in the wild"))


def test_security_keyword_in_body_passes():
    assert passes_keyword_filter(_item(title="Update", body="A critical vulnerability was found"))


def test_pure_noise_fails():
    assert not passes_keyword_filter(_item(title="We are hiring senior engineers", body="Join our team today"))


def test_noise_phrase_with_security_keyword_passes():
    # If both noise and security keyword present, security wins.
    assert passes_keyword_filter(_item(title="Webinar on RCE vulnerabilities"))


def test_no_keywords_fails():
    assert not passes_keyword_filter(_item(title="New feature release", body="We launched dark mode"))


# ── Inventory filter ───────────────────────────────────────────────────────────

def test_inventory_matches_package_name():
    cfg = _config_with_inventory({"packages": [{"ecosystem": "npm", "name": "express"}]})
    assert passes_inventory_filter(_item(body="A flaw in express allows RCE"), cfg)


def test_inventory_matches_vendor():
    cfg = _config_with_inventory({"vendors": [{"name": "Cloudflare"}]})
    assert passes_inventory_filter(_item(title="Cloudflare breach confirmed"), cfg)


def test_inventory_no_match_returns_false():
    cfg = _config_with_inventory({"packages": [{"ecosystem": "npm", "name": "express"}]})
    assert not passes_inventory_filter(_item(title="Apache Log4j RCE"), cfg)


def test_inventory_missing_file_fails_open():
    _inventory_terms.cache_clear()
    cfg = Config()
    cfg.inventory_path = Path("/nonexistent/inventory.json")
    # Fail open — unknown inventory means we let it through
    assert passes_inventory_filter(_item(title="Some security event"), cfg)


# ── Combined gate ──────────────────────────────────────────────────────────────

def test_tier_a_skips_inventory_filter():
    # Tier A source: only keyword filter applies, inventory irrelevant
    cfg = _config_with_inventory({"packages": [{"ecosystem": "npm", "name": "express"}]})
    item = _item(title="Apache RCE zero-day", tier=SourceTier.A)
    # "RCE" is a security keyword; Tier A skips inventory check
    assert should_triage(item, cfg)


def test_tier_c_needs_both_filters():
    cfg = _config_with_inventory({"packages": [{"ecosystem": "npm", "name": "express"}]})
    # Security keyword present but no inventory match → False for Tier C
    item = _item(title="Apache Log4j critical vulnerability", tier=SourceTier.C)
    assert not should_triage(item, cfg)


def test_tier_b_with_both_filters_passes():
    cfg = _config_with_inventory({"packages": [{"ecosystem": "npm", "name": "express"}]})
    item = _item(title="Critical vulnerability in express npm package", tier=SourceTier.B)
    assert should_triage(item, cfg)


def test_no_security_keyword_always_fails():
    cfg = _config_with_inventory({"vendors": [{"name": "Cloudflare"}]})
    # Even Tier A drops items with no security keywords
    item = _item(title="Cloudflare launches new product", tier=SourceTier.A)
    assert not should_triage(item, cfg)
