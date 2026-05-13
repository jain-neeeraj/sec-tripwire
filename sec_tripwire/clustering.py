"""Cluster raw decisions into incidents.

Two decisions belong to the same incident if they share any strong key:
  - A CVE in common
  - A specific affected package
  - A vendor + product combination

We use a simple fingerprint approach. This is the level above
fingerprint-based item dedup — items can be different (different sources,
different angles) but represent the same incident.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import datetime, timezone

from sec_tripwire.models import (
    Incident,
    InventoryMatch,
    RawItem,
    Severity,
    TriageDecision,
)
from sec_tripwire.state import State

log = logging.getLogger(__name__)


def cluster_keys(decision: TriageDecision) -> list[str]:
    """Possible cluster keys for this decision.

    Returned in priority order. The first one that matches an existing
    incident wins.
    """
    keys: list[str] = []

    # CVEs are the strongest signal.
    for cve in decision.cves:
        keys.append(f"cve:{cve.upper()}")

    # Specific packages are next strongest.
    for pkg in decision.affected_packages:
        keys.append(f"pkg:{pkg.lower()}")

    # Vendor + first product (rough — better than nothing).
    if decision.affected_vendors and decision.affected_products:
        v = decision.affected_vendors[0].lower()
        p = decision.affected_products[0].lower()
        keys.append(f"vp:{v}::{p}")

    return keys


def cluster_or_create(
    item: RawItem,
    decision: TriageDecision,
    matches: list[InventoryMatch],
    state: State,
) -> tuple[Incident, str, bool]:
    """Find an existing incident or create a new one.

    Returns (incident, cluster_key_used, was_created).
    """
    keys = cluster_keys(decision)

    for k in keys:
        existing = state.find_incident_by_cluster(k)
        if existing:
            existing.decisions.append(decision)
            existing.raw_item_fingerprints.append(item.fingerprint())
            existing.inventory_matches = _merge_matches(
                existing.inventory_matches, matches
            )
            existing.last_updated = datetime.now(timezone.utc)
            existing.final_severity = _escalate(
                existing.final_severity, decision.severity
            )
            return existing, k, False

    # No match → new incident.
    cluster_key = keys[0] if keys else _fallback_key(item, decision)
    incident_id = _generate_incident_id()
    now = datetime.now(timezone.utc)

    incident = Incident(
        incident_id=incident_id,
        first_seen=now,
        last_updated=now,
        final_severity=decision.severity,
        decisions=[decision],
        inventory_matches=matches,
        raw_item_fingerprints=[item.fingerprint()],
    )
    return incident, cluster_key, True


def _merge_matches(
    a: list[InventoryMatch], b: list[InventoryMatch]
) -> list[InventoryMatch]:
    seen = {(m.asset_type, m.asset_id) for m in a}
    out = list(a)
    for m in b:
        if (m.asset_type, m.asset_id) not in seen:
            out.append(m)
            seen.add((m.asset_type, m.asset_id))
    return out


_SEVERITY_ORDER = {
    Severity.DROP: 0,
    Severity.P2: 1,
    Severity.P1: 2,
    Severity.P0: 3,
}


def _escalate(current: Severity, new: Severity) -> Severity:
    """Severity only escalates within an incident; never downgrades."""
    if _SEVERITY_ORDER[new] > _SEVERITY_ORDER[current]:
        return new
    return current


def _generate_incident_id() -> str:
    now = datetime.now(timezone.utc)
    suffix = secrets.token_hex(3)
    return f"INC-{now.strftime('%Y%m%d')}-{suffix}"


def _fallback_key(item: RawItem, decision: TriageDecision) -> str:
    """Last-resort cluster key when we have no CVE/package/vendor."""
    seed = (item.title + decision.summary_for_human)[:200].lower()
    h = hashlib.sha256(seed.encode()).hexdigest()[:12]
    return f"fallback:{h}"


# ---------- Corroboration logic ----------

def apply_corroboration_gate(
    incident: Incident,
    corroboration_window_hours: int,
) -> tuple[Severity, list[str]]:
    """Apply the source-tier credibility gate to the incident.

    A P0 from a single Tier B source is downgraded to P1 unless we have
    another source corroborating within the window. We approximate the
    corroboration check by counting distinct source_ids in the incident's
    decisions.

    Returns (effective_severity, additional_flags).
    """
    extra_flags: list[str] = []

    # If we have multiple distinct sources, corroboration is satisfied.
    sources_in_incident = {
        e.source_id
        for d in incident.decisions
        for e in d.evidence
    }
    # Also any source that contributed a decision counts.
    for d in incident.decisions:
        for e in d.evidence:
            sources_in_incident.add(e.source_id)

    if len(sources_in_incident) >= 2:
        return incident.final_severity, []

    # Single-source case. Check whether that source is Tier A by looking at
    # any decision's flags — the triager added SOURCE_TIER_C_ONLY for C
    # and NEEDS_CORROBORATION for B. If it added NEEDS_CORROBORATION and
    # we're still single-source, downgrade.
    all_flags = {f for d in incident.decisions for f in d.flags}

    if (
        incident.final_severity == Severity.P0
        and "NEEDS_CORROBORATION" in all_flags
    ):
        extra_flags.append("DOWNGRADED_B_SINGLE_SOURCE")
        return Severity.P1, extra_flags

    if "SOURCE_TIER_C_ONLY" in all_flags and incident.final_severity != Severity.P2:
        extra_flags.append("DOWNGRADED_C_SINGLE_SOURCE")
        return Severity.P2, extra_flags

    return incident.final_severity, extra_flags
