"""Tests for the triager — specifically the parsing and the
quote-length safety net. The LLM call itself is not tested here
(that's a backtest concern with real data)."""

import json

from sec_tripwire.models import Severity
from sec_tripwire.triager import _parse_decision, _quote_within_limit


def test_parse_clean_p0():
    raw = json.dumps({
        "severity": "P0",
        "triggers_matched": ["ACTIVE_EXPLOITATION"],
        "evidence": [
            {
                "trigger": "ACTIVE_EXPLOITATION",
                "source_quote": "observed active exploitation in customer environments",
                "source_id": "vendor_advisory_1",
            }
        ],
        "affected_products": ["WidgetServer"],
        "affected_vendors": ["WidgetCorp"],
        "affected_ecosystems": [],
        "affected_packages": [],
        "cves": ["CVE-2026-12345"],
        "flags": [],
        "fix_available": True,
        "confidence": "high",
        "summary_for_human": "WidgetCorp confirms active exploitation of CVE-2026-12345.",
    })
    d = _parse_decision(raw, "vendor_advisory_1")
    assert d.severity == Severity.P0
    assert "ACTIVE_EXPLOITATION" in d.triggers_matched
    assert d.cves == ["CVE-2026-12345"]
    assert d.fix_available is True


def test_parse_with_code_fence():
    """The prompt says no fences, but defensive parsing handles them anyway."""
    raw = (
        "```json\n"
        + json.dumps({
            "severity": "P2",
            "triggers_matched": [],
            "evidence": [],
            "affected_products": [],
            "affected_vendors": [],
            "affected_ecosystems": [],
            "affected_packages": [],
            "cves": [],
            "flags": [],
            "fix_available": None,
            "confidence": "low",
            "summary_for_human": "informational",
        })
        + "\n```"
    )
    d = _parse_decision(raw, "x")
    assert d.severity == Severity.P2


def test_parse_garbage_returns_drop():
    d = _parse_decision("not even close to json", "x")
    assert d.severity == Severity.DROP
    assert "PARSE_FAILURE" in d.flags


def test_long_quotes_filtered():
    long_quote = " ".join(["word"] * 30)
    raw = json.dumps({
        "severity": "P0",
        "triggers_matched": ["ACTIVE_EXPLOITATION"],
        "evidence": [
            {"trigger": "ACTIVE_EXPLOITATION", "source_quote": long_quote, "source_id": "x"},
            {"trigger": "ACTIVE_EXPLOITATION", "source_quote": "short valid quote here", "source_id": "x"},
        ],
        "affected_products": [],
        "affected_vendors": [],
        "affected_ecosystems": [],
        "affected_packages": [],
        "cves": [],
        "flags": [],
        "fix_available": None,
        "confidence": "high",
        "summary_for_human": "",
    })
    d = _parse_decision(raw, "x")
    # The 30-word quote should be filtered out by our safety net.
    assert len(d.evidence) == 1
    assert d.evidence[0].source_quote == "short valid quote here"


def test_quote_length_check():
    assert _quote_within_limit("five words exactly here yes")
    assert _quote_within_limit(" ".join(["w"] * 15))
    assert not _quote_within_limit(" ".join(["w"] * 16))
