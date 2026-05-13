"""Pre-filters that run before any LLM call to reduce API usage.

Two gates, applied in order:
  1. Keyword filter  — is this even a security event?
  2. Inventory filter — does it mention anything we own?

Tier A sources skip the inventory filter — they're already curated
security feeds (CISA KEV, GHSA, etc.) so everything fresh is relevant.
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path

from sec_tripwire.config import Config
from sec_tripwire.models import RawItem, SourceTier

log = logging.getLogger(__name__)

_SECURITY_KEYWORDS = {
    "cve", "exploit", "exploited", "vulnerability", "vulnerabilities",
    "rce", "backdoor", "supply chain", "malware", "zero-day", "zero day",
    "patch", "advisory", "breach", "ransomware", "phishing", "credential",
    "authentication bypass", "privilege escalation", "injection", "xss",
    "sqli", "poc", "proof of concept", "critical", "remote code",
    "arbitrary code", "unauthenticated", "denial of service", "dos",
    "man-in-the-middle", "mitm", "data leak", "data exposure",
}

_NOISE_PHRASES = {
    "job opening", "we are hiring", "now hiring", "join our team",
    "webinar", "conference recap", "product launch", "case study",
    "press release", "partnership announcement", "new feature",
}


def passes_keyword_filter(item: RawItem) -> bool:
    """Return True if the item looks like a security event."""
    text = (item.title + " " + item.body).lower()

    # Drop obvious noise first.
    for phrase in _NOISE_PHRASES:
        if phrase in text:
            if not any(kw in text for kw in _SECURITY_KEYWORDS):
                return False

    return any(kw in text for kw in _SECURITY_KEYWORDS)


def passes_inventory_filter(item: RawItem, config: Config) -> bool:
    """Return True if the item mentions something from our inventory or stack.

    Falls back to stack keywords when no inventory.json is configured.
    Fails open if neither source of terms is available.
    """
    terms = _inventory_terms(config.inventory_path)

    if not terms and config.tech_stacks:
        from sec_tripwire.stacks import stack_keywords
        terms = stack_keywords(config.tech_stacks)

    if not terms:
        return True

    text = (item.title + " " + item.body).lower()
    return any(term in text for term in terms)


def should_triage(item: RawItem, config: Config) -> bool:
    """Combined gate: True means send this item to the LLM."""
    if not passes_keyword_filter(item):
        return False
    # Tier A sources are curated security feeds — skip inventory check.
    if item.source_tier == SourceTier.A:
        return True
    return passes_inventory_filter(item, config)


@lru_cache(maxsize=1)
def _inventory_terms(inventory_path: Path) -> frozenset[str]:
    """Build a set of lowercased terms from the inventory file.

    Cached so we only read and parse the file once per process.
    """
    if not inventory_path.exists():
        log.warning("Inventory file %s not found — inventory pre-filter disabled", inventory_path)
        return frozenset()

    try:
        with open(inventory_path) as f:
            inv = json.load(f)
    except Exception as e:
        log.warning("Failed to load inventory for pre-filter: %s", e)
        return frozenset()

    terms: set[str] = set()

    for pkg in inv.get("packages", []):
        name = pkg.get("name", "")
        ecosystem = pkg.get("ecosystem", "")
        if name:
            terms.add(name.lower())
            # also add the short name for scoped packages like @tanstack/react-router
            if "/" in name:
                terms.add(name.split("/")[-1].lower())
        if ecosystem:
            terms.add(ecosystem.lower())

    for vendor in inv.get("vendors", []):
        name = vendor.get("name", "")
        if name:
            terms.add(name.lower())

    for infra in inv.get("infrastructure", []):
        name = infra.get("name", "")
        if name:
            terms.add(name.lower())

    for ep in inv.get("endpoints", []):
        name = ep.get("name", "")
        if name:
            terms.add(name.lower())

    return frozenset(terms)
