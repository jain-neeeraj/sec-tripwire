"""Tests for the tech stack profile system."""

import pytest

from sec_tripwire.stacks import (
    resolve_stack,
    stack_keywords,
    build_sources_from_stacks,
    PROFILES,
)
from sec_tripwire.models import SourceTier


# ── Profile resolution ─────────────────────────────────────────────────────────

def test_resolve_canonical_name():
    assert resolve_stack("nodejs") is not None
    assert resolve_stack("nodejs").ghsa_ecosystem == "npm"


def test_resolve_alias():
    assert resolve_stack("npm") is resolve_stack("nodejs")
    assert resolve_stack("pip") is resolve_stack("python")
    assert resolve_stack("maven") is resolve_stack("java")


def test_resolve_case_insensitive():
    assert resolve_stack("NodeJS") is resolve_stack("nodejs")
    assert resolve_stack("PYTHON") is resolve_stack("python")


def test_resolve_unknown_returns_none():
    assert resolve_stack("cobol") is None


def test_all_profiles_have_keywords():
    for name, profile in PROFILES.items():
        assert profile.keywords, f"{name} has no keywords"


def test_all_profiles_have_ddgs_queries():
    for name, profile in PROFILES.items():
        assert profile.ddgs_queries, f"{name} has no ddgs_queries"


# ── Keyword extraction ─────────────────────────────────────────────────────────

def test_stack_keywords_single():
    kw = stack_keywords(["nodejs"])
    assert "npm" in kw
    assert "express" in kw


def test_stack_keywords_multiple():
    kw = stack_keywords(["nodejs", "python"])
    assert "npm" in kw
    assert "django" in kw


def test_stack_keywords_alias():
    assert stack_keywords(["pip"]) == stack_keywords(["python"])


def test_stack_keywords_unknown_ignored():
    kw = stack_keywords(["nodejs", "cobol"])
    assert "npm" in kw   # nodejs keywords still present


# ── Source generation ──────────────────────────────────────────────────────────

def test_build_includes_universal_sources():
    sources = build_sources_from_stacks(["nodejs"], [])
    ids = {s.id for s in sources}
    assert "cisa_kev" in ids
    assert "cisa_alerts" in ids
    assert "ossf_malicious_packages" in ids
    assert "bleeping_computer" in ids


def test_build_includes_ghsa_for_stack():
    sources = build_sources_from_stacks(["nodejs"], [])
    ids = {s.id for s in sources}
    assert "ghsa_npm" in ids
    ghsa = next(s for s in sources if s.id == "ghsa_npm")
    assert ghsa.tier == SourceTier.A
    assert "npm" in ghsa.url


def test_build_includes_ddgs_for_stack():
    sources = build_sources_from_stacks(["python"], [])
    ids = {s.id for s in sources}
    assert any(sid.startswith("ddgs_python") for sid in ids)


def test_build_dedupes_ghsa_across_stacks():
    # npm alias and nodejs both map to the same ghsa_npm — should appear once
    sources = build_sources_from_stacks(["nodejs", "npm"], [])
    ghsa_ids = [s.id for s in sources if s.id == "ghsa_npm"]
    assert len(ghsa_ids) == 1


def test_explicit_sources_not_overridden():
    from sec_tripwire.config import SourceConfig
    custom = SourceConfig(
        id="cisa_kev", tier=SourceTier.B, type="rss", url="https://custom.example.com"
    )
    sources = build_sources_from_stacks(["nodejs"], [custom])
    kev = next(s for s in sources if s.id == "cisa_kev")
    # Explicit source wins — our custom one should be kept
    assert kev.url == "https://custom.example.com"


def test_build_multiple_stacks():
    sources = build_sources_from_stacks(["nodejs", "python"], [])
    ids = {s.id for s in sources}
    assert "ghsa_npm" in ids
    assert "ghsa_pip" in ids
