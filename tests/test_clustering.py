"""Tests for clustering and corroboration."""

import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sec_tripwire.clustering import (
    apply_corroboration_gate,
    cluster_keys,
    cluster_or_create,
)
from sec_tripwire.models import (
    Evidence,
    Incident,
    RawItem,
    Severity,
    SourceTier,
    TriageDecision,
)
from sec_tripwire.state import State


def _state() -> State:
    f = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    f.close()
    return State(Path(f.name))


def _item(source_id: str = "src_a", tier: SourceTier = SourceTier.A) -> RawItem:
    return RawItem(
        source_id=source_id,
        source_tier=tier,
        source_url="http://example.com/x",
        title="test",
        body="body",
        source_item_id=f"x-{source_id}",
    )


def test_cluster_keys_priority():
    d = TriageDecision(
        severity=Severity.P0,
        cves=["CVE-2026-1"],
        affected_packages=["npm:foo"],
        affected_vendors=["Acme"],
        affected_products=["WidgetServer"],
    )
    keys = cluster_keys(d)
    # CVE key should come first.
    assert keys[0] == "cve:CVE-2026-1"
    assert "pkg:npm:foo" in keys


def test_cluster_joins_same_cve():
    state = _state()
    d1 = TriageDecision(severity=Severity.P1, cves=["CVE-2026-99"])
    inc, key, created = cluster_or_create(_item("src_a"), d1, [], state)
    assert created
    state.save_incident(inc, key)

    d2 = TriageDecision(severity=Severity.P0, cves=["CVE-2026-99"])
    inc2, key2, created2 = cluster_or_create(_item("src_b"), d2, [], state)
    assert not created2
    assert inc2.incident_id == inc.incident_id
    # Escalation should have happened.
    assert inc2.final_severity == Severity.P0


def test_severity_never_downgrades_via_cluster():
    state = _state()
    d1 = TriageDecision(severity=Severity.P0, cves=["CVE-2026-50"])
    inc, key, _ = cluster_or_create(_item("a"), d1, [], state)
    state.save_incident(inc, key)

    d2 = TriageDecision(severity=Severity.P2, cves=["CVE-2026-50"])
    inc2, _, _ = cluster_or_create(_item("b"), d2, [], state)
    # Final severity stays at P0.
    assert inc2.final_severity == Severity.P0


def test_corroboration_downgrades_single_tier_b():
    """A P0 claim from a single Tier B source should downgrade to P1."""
    inc = Incident(
        incident_id="INC-test",
        first_seen=datetime.now(timezone.utc),
        last_updated=datetime.now(timezone.utc),
        final_severity=Severity.P0,
        decisions=[
            TriageDecision(
                severity=Severity.P0,
                triggers_matched=["ACTIVE_EXPLOITATION"],
                evidence=[Evidence("ACTIVE_EXPLOITATION", "in the wild", "the_hacker_news")],
                flags=["NEEDS_CORROBORATION"],
            )
        ],
    )
    eff, extra = apply_corroboration_gate(inc, 6)
    assert eff == Severity.P1
    assert "DOWNGRADED_B_SINGLE_SOURCE" in extra


def test_corroboration_keeps_p0_with_two_sources():
    inc = Incident(
        incident_id="INC-test",
        first_seen=datetime.now(timezone.utc),
        last_updated=datetime.now(timezone.utc),
        final_severity=Severity.P0,
        decisions=[
            TriageDecision(
                severity=Severity.P0,
                triggers_matched=["ACTIVE_EXPLOITATION"],
                evidence=[Evidence("ACTIVE_EXPLOITATION", "exploited in wild", "the_hacker_news")],
                flags=["NEEDS_CORROBORATION"],
            ),
            TriageDecision(
                severity=Severity.P0,
                triggers_matched=["ACTIVE_EXPLOITATION"],
                evidence=[Evidence("ACTIVE_EXPLOITATION", "we are seeing it", "bleeping_computer")],
                flags=["NEEDS_CORROBORATION"],
            ),
        ],
    )
    eff, extra = apply_corroboration_gate(inc, 6)
    assert eff == Severity.P0


def test_tier_c_only_downgrades_to_p2():
    inc = Incident(
        incident_id="INC-test",
        first_seen=datetime.now(timezone.utc),
        last_updated=datetime.now(timezone.utc),
        final_severity=Severity.P1,
        decisions=[
            TriageDecision(
                severity=Severity.P1,
                triggers_matched=["VENDOR_CRITICAL_ADVISORY"],
                evidence=[Evidence("VENDOR_CRITICAL_ADVISORY", "critical issue", "hn_security")],
                flags=["SOURCE_TIER_C_ONLY"],
            )
        ],
    )
    eff, extra = apply_corroboration_gate(inc, 6)
    assert eff == Severity.P2
    assert "DOWNGRADED_C_SINGLE_SOURCE" in extra
