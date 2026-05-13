"""Main entry point. Run this as a scheduled job (cron, k8s CronJob).

Pipeline:
    fetch sources → dedup → triage → match inventory → cluster → route

The pipeline is deliberately sequential for the MVP. If you want to scale
this up, the obvious parallelism axes are:
  - parallel source fetches (asyncio or threadpool)
  - parallel triager calls (rate-limited concurrency)
Both are safe because each item is independent until clustering.
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone

from sec_tripwire.clustering import apply_corroboration_gate, cluster_or_create, cluster_keys
from sec_tripwire.config import load_config
from sec_tripwire.inventory import match as inventory_match
from sec_tripwire.models import Severity
from sec_tripwire.prefilter import should_triage
from sec_tripwire.router import dispatch, _SEVERITY_RANK, _post_slack
from sec_tripwire.sources import fetch_all_sources
from sec_tripwire.state import State
from sec_tripwire.triager import triage_batch


def setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )


def run_once(config_path: str, dry_run: bool, verbose: bool,
             stack_override: list[str] | None = None) -> int:
    setup_logging(verbose)
    log = logging.getLogger("sec_tripwire")

    config = load_config(sources_yaml_path=config_path)

    if stack_override:
        from sec_tripwire.stacks import build_sources_from_stacks
        config.tech_stacks = stack_override
        config.sources = build_sources_from_stacks(stack_override, config.sources)

    if not dry_run:
        if config.triager.provider == "anthropic" and not config.anthropic_api_key:
            log.error("ANTHROPIC_API_KEY not set. Set it or switch provider to 'ollama'.")
            return 2
        if config.triager.provider == "ollama" and not config.triager.base_url:
            log.error("triager.base_url not set for ollama provider (e.g. http://localhost:11434).")
            return 2

    state = State(config.state_db_path)

    # ── Phase 1: Fetch ────────────────────────────────────────────────────────
    log.info("Fetching %d sources", len(config.sources))
    items = fetch_all_sources(config)
    log.info("Total fetched: %d items", len(items))

    # ── Phase 2: Dedup + Pre-filter (no AI) ───────────────────────────────────
    new_items = state.filter_unseen(items)
    log.info("After dedup: %d new items", len(new_items))

    candidates = [i for i in new_items if should_triage(i, config)]
    skipped = len(new_items) - len(candidates)
    log.info("After pre-filter: %d candidates for triage, %d skipped", len(candidates), skipped)

    # Mark ALL new items seen now (including skipped noise) so they don't
    # reappear on the next run.
    state.mark_seen_bulk(new_items)

    if dry_run:
        for item in candidates:
            log.info("[dry-run] Would triage: %s :: %s", item.source_id, item.title[:80])
        log.info("Run complete (dry-run). candidates=%d", len(candidates))
        return 0

    # ── Phase 3: Batch triage (one LLM call per batch_size items) ────────────
    triaged_pairs = triage_batch(candidates, config)
    log.info("Triage complete: %d decisions returned", len(triaged_pairs))

    # ── Phase 4: Inventory match + cluster + route ────────────────────────────
    p0_count = p1_count = p2_count = drop_count = 0
    try:
        min_sev = Severity(config.settings.alert_minimum_severity)
    except ValueError:
        log.warning("Invalid alert_minimum_severity '%s', defaulting to P1",
                    config.settings.alert_minimum_severity)
        min_sev = Severity.P1

    for item, decision in triaged_pairs:
        if decision.severity == Severity.DROP:
            drop_count += 1
            log.debug("DROP: %s", item.title[:80])
            continue

        matches = inventory_match(decision, config)

        if not matches and decision.severity != Severity.P0:
            log.info(
                "No inventory match for %s severity=%s — demoting to P2 digest",
                item.title[:60], decision.severity.value,
            )
            decision.severity = Severity.P2
            decision.flags.append("NO_INVENTORY_MATCH")

        incident, cluster_key, was_created = cluster_or_create(
            item, decision, matches, state
        )

        effective_severity, extra_flags = apply_corroboration_gate(
            incident, config.settings.corroboration_window_hours
        )
        if effective_severity != incident.final_severity:
            log.info(
                "Incident %s downgraded %s → %s",
                incident.incident_id,
                incident.final_severity.value,
                effective_severity.value,
            )
            incident.final_severity = effective_severity
            if incident.decisions:
                incident.decisions[-1].flags.extend(extra_flags)

        state.save_incident(incident, cluster_key)

        if incident.final_severity == Severity.P0:
            p0_count += 1
        elif incident.final_severity == Severity.P1:
            p1_count += 1
        elif incident.final_severity == Severity.P2:
            p2_count += 1

        dispatch(incident, config, was_created)
        if _SEVERITY_RANK[incident.final_severity] <= _SEVERITY_RANK[min_sev]:
            state.mark_alerted(incident.incident_id)
            incident.alerted = True
            state.save_incident(incident, cluster_key)

    log.info(
        "Run complete. triaged=%d P0=%d P1=%d P2=%d drop=%d skipped_prefilter=%d",
        len(triaged_pairs), p0_count, p1_count, p2_count, drop_count, skipped,
    )
    return 0


def test_alert(config_path: str, verbose: bool) -> int:
    """Send a synthetic test alert to verify Slack/PagerDuty config."""
    setup_logging(verbose)
    log = logging.getLogger("sec_tripwire")
    config = load_config(sources_yaml_path=config_path)

    from sec_tripwire.router import _post_slack
    from sec_tripwire.models import Incident, TriageDecision, Evidence
    now = datetime.now(timezone.utc)
    dummy_decision = TriageDecision(
        severity=Severity.P1,
        triggers_matched=["HIGH_IMPACT_NO_EXPLOIT"],
        evidence=[Evidence(
            trigger="HIGH_IMPACT_NO_EXPLOIT",
            source_quote="test alert — ignore this message",
            source_id="test",
        )],
        affected_products=["sec-tripwire test"],
        summary_for_human="This is a test alert from sec-tripwire to verify notifications are working.",
        confidence="high",
    )
    dummy_incident = Incident(
        incident_id="INC-TEST-000000",
        first_seen=now,
        last_updated=now,
        final_severity=Severity.P1,
        decisions=[dummy_decision],
    )
    _post_slack(dummy_incident, config, page=False)
    log.info("Test alert sent — check your Slack channel.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="sec-tripwire")
    parser.add_argument(
        "--config", default="config/sources.yaml",
        help="Path to sources.yaml",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Fetch and dedup but don't call the LLM or send alerts",
    )
    parser.add_argument(
        "--test-alert", action="store_true",
        help="Send a synthetic test alert to verify Slack/PagerDuty config, then exit",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument(
        "--stack", nargs="+", metavar="STACK",
        help="Tech stack(s) to monitor, e.g. --stack nodejs python. "
             "Overrides tech_stack in sources.yaml.",
    )
    args = parser.parse_args()

    if args.test_alert:
        return test_alert(args.config, args.verbose)

    return run_once(args.config, args.dry_run, args.verbose, args.stack)


if __name__ == "__main__":
    sys.exit(main())
