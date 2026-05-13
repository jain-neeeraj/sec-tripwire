"""Triager: classifies a RawItem into a TriageDecision using Claude.

This module is the heart of the agent. The prompt is what determines
whether the agent is useful. Tune it against a backtest, not in
production.
"""

from __future__ import annotations

import json
import logging
from typing import Optional

from sec_tripwire.backends import get_backend
from sec_tripwire.config import Config
from sec_tripwire.models import (
    Evidence,
    RawItem,
    Severity,
    TriageDecision,
)

log = logging.getLogger(__name__)


SYSTEM_PROMPT = """You are a security triage classifier. Your job is to assign a severity tier to a security event based ONLY on what the source material explicitly states.

You will receive:
- A source text (blog post, advisory, tweet, news article, etc.)
- The source tier (A, B, or C)
- Source metadata

You output a structured JSON decision. You do not write prose commentary outside the JSON.

═══════════════════════════════════════════════════════════════
CORE RULE: EXTRACT, DON'T INFER
═══════════════════════════════════════════════════════════════

You classify based on what the source EXPLICITLY CLAIMS, not on what seems likely or what you know from training data.

- "could allow remote code execution" → potential, not confirmed
- "we have observed exploitation in the wild" → confirmed active exploitation
- "researchers warn of possible attacks" → speculation, not active exploitation
- A working PoC link or exploit code in the source → public exploit exists
- "PoC expected soon" → NOT a public exploit yet

When in doubt, classify DOWN, not up. A missed P0 you can fix with a follow-up alert. A false P0 burns trust and gets the agent muted.

═══════════════════════════════════════════════════════════════
P0 TRIGGERS — page on-call immediately
═══════════════════════════════════════════════════════════════

Assign P0 if AT LEAST ONE of the following is explicitly stated:

1. ACTIVE_EXPLOITATION: A credible party reports observing exploitation in the wild. Phrases that qualify: "exploited in the wild", "active exploitation observed", "in-the-wild attacks", "we are seeing exploitation", inclusion in CISA KEV.

2. PUBLIC_EXPLOIT: A working exploit is publicly available. Phrases that qualify: links to PoC code, Metasploit module published, exploit committed to a public repository, "fully weaponised exploit released".

3. SUPPLY_CHAIN_INSTALL_TIME: A package, image, or artifact that may have been installed contains malicious code that executes at install, import, or build time. The relevant question is whether running the install already caused harm.

4. CREDENTIAL_EXPOSURE_DIRECT: Credentials, customer data, or a vendor we depend on has confirmed credential/data exposure. "May have been affected" does not qualify unless the vendor itself says so.

5. PREAUTH_RCE_INTERNET_FACING: Unauthenticated remote code execution or authentication bypass in software typically run on internet-facing infrastructure, AND a patch or mitigation exists. (If no fix exists yet, still P0, but flag NO_FIX_AVAILABLE.)

═══════════════════════════════════════════════════════════════
P1 TRIGGERS — alert in business hours, same day
═══════════════════════════════════════════════════════════════

Assign P1 if no P0 trigger fires AND at least one of:

1. HIGH_IMPACT_NO_EXPLOIT: Vulnerability with severe impact (RCE, auth bypass, privilege escalation), patch available, but no public exploit and no in-the-wild reports yet.

2. VENDOR_CRITICAL_ADVISORY: A vendor has issued a critical-severity advisory with a patch.

3. TRANSITIVE_SUPPLY_CHAIN: A supply chain event in an ecosystem (npm, PyPI, Maven, etc.) where the affected package could be a transitive dependency.

4. MASS_SCANNING_REPORTED: Sources report that attackers are mass-scanning the internet for a vulnerability class.

═══════════════════════════════════════════════════════════════
P2 — informational, weekly digest
═══════════════════════════════════════════════════════════════

Everything else that is genuinely a security event. Notable research, industry events, lessons-learned writeups, vulnerabilities in adjacent software.

═══════════════════════════════════════════════════════════════
DROP
═══════════════════════════════════════════════════════════════

If the content is not a specific security event — generic security commentary, conference recap, product marketing, opinion piece, vague trend reporting — return severity DROP.

If the source is too vague to classify, return DROP with a flag.

═══════════════════════════════════════════════════════════════
SOURCE CREDIBILITY GATE
═══════════════════════════════════════════════════════════════

Before finalising severity, check the source tier:

- Tier A → trust it.
- Tier B making a P0-triggering claim → DOWNGRADE to P1 and add flag NEEDS_CORROBORATION. (Multiple sources confirming will be combined elsewhere; you only see one at a time.)
- Tier C only → maximum severity P2. Add flag SOURCE_TIER_C_ONLY.

═══════════════════════════════════════════════════════════════
EVIDENCE RULES (CRITICAL)
═══════════════════════════════════════════════════════════════

For every trigger you fire, you MUST quote the exact phrase from the source that justifies it. Each quote MUST be 15 words or fewer. If you cannot find such a quote, do not fire the trigger.

This is the anti-hallucination check. Do not paraphrase. Quote.

═══════════════════════════════════════════════════════════════
OUTPUT FORMAT
═══════════════════════════════════════════════════════════════

Return ONLY this JSON, no preamble, no markdown fences:

{
  "severity": "P0" | "P1" | "P2" | "DROP",
  "triggers_matched": [list of trigger names],
  "evidence": [
    {"trigger": "...", "source_quote": "exact phrase ≤15 words", "source_id": "..."}
  ],
  "affected_products": [list of named products],
  "affected_vendors": [list of named vendors],
  "affected_ecosystems": [list of named ecosystems e.g. "npm","pip"],
  "affected_packages": [list of "ecosystem:name" e.g. "npm:@tanstack/react-router"],
  "cves": [list of CVE IDs found],
  "flags": [optional: "NEEDS_CORROBORATION","NO_FIX_AVAILABLE","SPECULATION_ONLY","SOURCE_TIER_C_ONLY","CVE_MISCLASSIFIED"],
  "fix_available": true | false | null,
  "confidence": "high" | "medium" | "low",
  "summary_for_human": "one sentence, factual, no editorialising"
}

Use null for fix_available when the source does not say either way.
"""


def triage(item: RawItem, config: Config) -> Optional[TriageDecision]:
    """Run the LLM triager on a single raw item.

    Returns None only on hard API/network failure. JSON parse failure
    returns a DROP decision with a flag so the human can review.
    """
    backend = get_backend(config)
    user_content = _build_user_message(item)

    try:
        text = backend.complete(SYSTEM_PROMPT, user_content)
    except Exception as e:
        log.exception("LLM backend error on %s: %s", item.fingerprint(), e)
        return None

    if not text:
        log.warning("Empty response on %s", item.fingerprint())
        return None

    return _parse_decision(text, item.source_id)


def _build_user_message(item: RawItem) -> str:
    # Truncate aggressively — most blog posts have the key info up top, and
    # we want to keep token cost predictable.
    body = item.body or ""
    if len(body) > 8000:
        body = body[:8000] + "\n[... truncated ...]"

    return (
        f"Source ID: {item.source_id}\n"
        f"Source tier: {item.source_tier.value}\n"
        f"Source URL: {item.source_url}\n"
        f"Title: {item.title}\n"
        f"---\n"
        f"{body}\n"
        f"---\n"
        f"Classify per the rubric. Return JSON only."
    )


def _parse_decision(text: str, source_id: str) -> TriageDecision:
    """Parse a JSON string response. Failures degrade to DROP with a flag."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("```", 2)[1]
        if cleaned.startswith("json"):
            cleaned = cleaned[4:]
        cleaned = cleaned.rsplit("```", 1)[0].strip()

    try:
        d = json.loads(cleaned)
    except json.JSONDecodeError as e:
        log.warning("Failed to parse LLM JSON for %s: %s", source_id, e)
        return TriageDecision(
            severity=Severity.DROP,
            flags=["PARSE_FAILURE"],
            confidence="low",
            summary_for_human=f"Triager returned unparseable output: {text[:200]}",
        )

    return _decision_from_dict(d, source_id)


_P0_TRIGGERS = frozenset({
    "ACTIVE_EXPLOITATION", "PUBLIC_EXPLOIT", "SUPPLY_CHAIN_INSTALL_TIME",
    "CREDENTIAL_EXPOSURE_DIRECT", "PREAUTH_RCE_INTERNET_FACING",
})
_P1_TRIGGERS = frozenset({
    "HIGH_IMPACT_NO_EXPLOIT", "VENDOR_CRITICAL_ADVISORY",
    "TRANSITIVE_SUPPLY_CHAIN", "MASS_SCANNING_REPORTED",
})


def _decision_from_dict(d: dict, source_id: str) -> TriageDecision:
    """Build a TriageDecision from an already-parsed dict."""
    try:
        severity = Severity(d.get("severity", "DROP"))
    except ValueError:
        severity = Severity.DROP

    triggers_matched = d.get("triggers_matched", [])

    evidence = [
        Evidence(
            trigger=e.get("trigger", ""),
            source_quote=e.get("source_quote", ""),
            source_id=e.get("source_id", source_id),
        )
        for e in d.get("evidence", [])
    ]

    # Enforce the 15-word quote limit on our side too, as a safety net.
    evidence = [e for e in evidence if _quote_within_limit(e.source_quote)]

    flags = list(d.get("flags", []))

    # Rubric enforcement: the model must never return P2 when it fired a P0
    # or P1 trigger. If it did, escalate and flag it so we can track drift.
    fired = set(triggers_matched)
    if severity == Severity.P2 and fired & _P0_TRIGGERS:
        severity = Severity.P1   # P1 not P0 — corroboration gate handles final call
        flags.append("SEVERITY_ESCALATED_P0_TRIGGER")
        log.warning("Rubric violation: %s trigger(s) fired but model returned P2 — escalated to P1",
                    fired & _P0_TRIGGERS)
    elif severity == Severity.DROP and fired & (_P0_TRIGGERS | _P1_TRIGGERS):
        severity = Severity.P2
        flags.append("SEVERITY_ESCALATED_TRIGGER_VS_DROP")
        log.warning("Rubric violation: trigger(s) fired but model returned DROP — escalated to P2")

    return TriageDecision(
        severity=severity,
        triggers_matched=triggers_matched,
        evidence=evidence,
        affected_products=d.get("affected_products", []),
        affected_vendors=d.get("affected_vendors", []),
        affected_ecosystems=d.get("affected_ecosystems", []),
        affected_packages=d.get("affected_packages", []),
        cves=d.get("cves", []),
        flags=d.get("flags", []),
        fix_available=d.get("fix_available"),
        confidence=d.get("confidence", "medium"),
        summary_for_human=d.get("summary_for_human", ""),
    )


def _quote_within_limit(quote: str, max_words: int = 15) -> bool:
    return len(quote.split()) <= max_words


# ── Batch triaging ─────────────────────────────────────────────────────────────

_BATCH_OUTPUT_INSTRUCTION = """
Apply your classification rubric to EACH item above independently.
Return a JSON array only — no preamble, no markdown fences:
[
  {
    "item_index": 1,
    "severity": "P0"|"P1"|"P2"|"DROP",
    "triggers_matched": [...],
    "evidence": [{"trigger": "...", "source_quote": "exact phrase ≤15 words", "source_id": "..."}],
    "affected_products": [...],
    "affected_vendors": [...],
    "affected_ecosystems": [...],
    "affected_packages": [...],
    "cves": [...],
    "flags": [...],
    "fix_available": true|false|null,
    "confidence": "high"|"medium"|"low",
    "summary_for_human": "one sentence"
  },
  ...one object per item, in order...
]
"""


def triage_batch(
    items: list[RawItem], config: Config
) -> list[tuple[RawItem, TriageDecision]]:
    """Triage a list of items using as few LLM calls as possible.

    Items are split into chunks of config.triager.batch_size and each
    chunk is sent in a single LLM call. Returns (item, decision) pairs;
    items that fail parsing are silently dropped (logged as warnings).
    """
    if not items:
        return []

    backend = get_backend(config)
    results: list[tuple[RawItem, TriageDecision]] = []

    chunk_size = max(1, config.triager.batch_size)
    chunks = [items[i:i + chunk_size] for i in range(0, len(items), chunk_size)]

    for chunk in chunks:
        pairs = _triage_chunk(chunk, backend)
        results.extend(pairs)
        log.info(
            "Batch: sent %d items in 1 call, %d parsed successfully",
            len(chunk), len(pairs),
        )

    return results


def _triage_chunk(
    items: list[RawItem], backend
) -> list[tuple[RawItem, TriageDecision]]:
    """Send one chunk as a single LLM call, parse the array response."""
    user_parts: list[str] = []
    for idx, item in enumerate(items, start=1):
        body = (item.body or "")[:4000]
        user_parts.append(
            f"--- ITEM {idx} ---\n"
            f"Source ID: {item.source_id}\n"
            f"Source tier: {item.source_tier.value}\n"
            f"Source URL: {item.source_url}\n"
            f"Title: {item.title}\n"
            f"Body:\n{body}"
        )

    user_message = "\n\n".join(user_parts) + "\n\n" + _BATCH_OUTPUT_INSTRUCTION

    try:
        text = backend.complete(SYSTEM_PROMPT, user_message)
    except Exception as e:
        log.exception("LLM backend error on batch of %d items: %s", len(items), e)
        return []

    if not text:
        log.warning("Empty response for batch of %d items", len(items))
        return []

    # Strip code fences.
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("```", 2)[1]
        if cleaned.startswith("json"):
            cleaned = cleaned[4:]
        cleaned = cleaned.rsplit("```", 1)[0].strip()

    try:
        arr = json.loads(cleaned)
        if not isinstance(arr, list):
            raise ValueError("Expected JSON array")
    except (json.JSONDecodeError, ValueError) as e:
        log.warning("Failed to parse batch response (%d items): %s — text: %s",
                    len(items), e, text[:300])
        return []

    results: list[tuple[RawItem, TriageDecision]] = []
    for entry in arr:
        idx = entry.get("item_index")
        if not isinstance(idx, int) or not (1 <= idx <= len(items)):
            log.warning("Batch response has invalid item_index %s, skipping", idx)
            continue
        item = items[idx - 1]
        decision = _decision_from_dict(entry, item.source_id)
        results.append((item, decision))

    return results
