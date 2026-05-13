"""Core data models for sec-tripwire.

Plain dataclasses, no ORM. The state.py module handles persistence.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import Optional


class SourceTier(str, Enum):
    """Source credibility tier.

    A — alone can trigger any severity (vendor advisories, CISA, Project Zero,
        established research teams)
    B — needs corroboration to trigger P0 (mainstream security press)
    C — supplementary only, cannot trigger above P2 alone (social media,
        aggregators)
    """

    A = "A"
    B = "B"
    C = "C"


class Severity(str, Enum):
    """Decision tiers. See README for full definitions."""

    P0 = "P0"  # page on-call immediately
    P1 = "P1"  # business-hours alert, same day
    P2 = "P2"  # weekly digest
    DROP = "DROP"  # not actionable / not classifiable


@dataclass
class RawItem:
    """A raw item pulled from a source feed, before any processing."""

    source_id: str  # e.g. "cisa_kev", "socket_blog"
    source_tier: SourceTier
    source_url: str
    title: str
    body: str
    published_at: Optional[datetime] = None
    # A stable identifier within the source. For RSS, this is the GUID.
    # For GitHub, the advisory ID. Used for dedup.
    source_item_id: str = ""

    def fingerprint(self) -> str:
        """Stable hash for dedup. Source + item id is canonical when
        available; falls back to URL."""
        if self.source_item_id:
            return f"{self.source_id}::{self.source_item_id}"
        return f"{self.source_id}::{self.source_url}"


@dataclass
class Evidence:
    """A single piece of evidence supporting a trigger.

    The source_quote field is the anti-hallucination mechanism — the LLM has
    to point at the exact phrase that fired the trigger, capped at 15 words
    (which keeps us inside fair-use quotation norms too).
    """

    trigger: str
    source_quote: str
    source_id: str


@dataclass
class TriageDecision:
    """The LLM's structured decision about a raw item.

    This is what the triager produces. Note: severity here is the LLM's
    raw output. The final severity (after source-tier gating) is computed
    by the router.
    """

    severity: Severity
    triggers_matched: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    affected_products: list[str] = field(default_factory=list)
    affected_vendors: list[str] = field(default_factory=list)
    affected_ecosystems: list[str] = field(default_factory=list)
    affected_packages: list[str] = field(default_factory=list)  # eg "npm:foo"
    cves: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    fix_available: Optional[bool] = None  # None means "unknown"
    confidence: str = "medium"  # "high" | "medium" | "low"
    summary_for_human: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class InventoryMatch:
    """Something we own that matches the extracted affected_* fields."""

    asset_type: str  # "package" | "vendor" | "infrastructure" | "endpoint"
    asset_id: str
    matched_on: str  # the affected_* field that triggered this match
    owner_team: Optional[str] = None  # for routing


@dataclass
class Incident:
    """A clustered set of items about the same underlying security event.

    Multiple sources will report the same thing; this is the deduped entity
    we actually alert on. Lives in the state DB.
    """

    incident_id: str  # generated, e.g. "INC-2026-05-13-a1b2c3"
    first_seen: datetime
    last_updated: datetime
    final_severity: Severity
    decisions: list[TriageDecision] = field(default_factory=list)
    inventory_matches: list[InventoryMatch] = field(default_factory=list)
    raw_item_fingerprints: list[str] = field(default_factory=list)
    alerted: bool = False  # have we paged/posted yet?
    resolved: bool = False
