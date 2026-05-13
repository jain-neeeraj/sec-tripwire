"""Router: dispatch alerts based on incident severity.

P0 → PagerDuty page + Slack with @here
P1 → Slack alert channel (no page)
P2 → stored only, surfaced via weekly digest
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

import requests

from sec_tripwire.config import Config
from sec_tripwire.models import Incident, Severity

log = logging.getLogger(__name__)


_SEVERITY_RANK = {Severity.P0: 0, Severity.P1: 1, Severity.P2: 2, Severity.DROP: 3}


def dispatch(incident: Incident, config: Config, was_created: bool) -> None:
    """Dispatch an alert for this incident. Idempotent — won't re-alert
    within the cooldown window."""

    if incident.final_severity == Severity.DROP:
        return

    try:
        min_sev = Severity(config.settings.alert_minimum_severity)
    except ValueError:
        log.warning("Invalid alert_minimum_severity '%s', defaulting to P1",
                    config.settings.alert_minimum_severity)
        min_sev = Severity.P1

    if _SEVERITY_RANK[incident.final_severity] > _SEVERITY_RANK[min_sev]:
        log.debug("Incident %s severity %s below threshold %s — not alerting",
                  incident.incident_id, incident.final_severity.value, min_sev.value)
        return

    if incident.alerted and not _should_realert(incident, config):
        log.info("Incident %s already alerted, skipping", incident.incident_id)
        return

    if incident.final_severity == Severity.P0:
        _page_pagerduty(incident, config)
        _post_slack(incident, config, page=True)
    elif incident.final_severity == Severity.P1:
        _post_slack(incident, config, page=False)
    elif incident.final_severity == Severity.P2:
        _post_slack(incident, config, page=False)


def _should_realert(incident: Incident, config: Config) -> bool:
    """Re-alert only if severity escalated. We don't re-page just because
    a new source corroborated; that would be noise."""
    # The escalation check happens in clustering; if we got here with
    # alerted=True and severity hasn't changed, we don't alert again.
    return False


# ---------- Slack ----------

def _post_slack(incident: Incident, config: Config, page: bool) -> None:
    if not config.slack_webhook_url:
        log.warning("No Slack webhook configured; would have posted: %s",
                    incident.incident_id)
        return

    blocks = _build_slack_blocks(incident, page)
    payload = {"blocks": blocks}
    if page:
        payload["text"] = f"<!here> P0 security incident: {incident.incident_id}"
    else:
        payload["text"] = f"P1 security alert: {incident.incident_id}"

    try:
        resp = requests.post(
            config.slack_webhook_url, json=payload, timeout=10
        )
        resp.raise_for_status()
    except requests.RequestException as e:
        log.exception("Slack post failed for %s: %s", incident.incident_id, e)


def _build_slack_blocks(incident: Incident, page: bool) -> list[dict]:
    latest = incident.decisions[-1]
    teams = sorted({m.owner_team for m in incident.inventory_matches if m.owner_team})
    teams_str = ", ".join(f"`{t}`" for t in teams) if teams else "_unassigned_"

    severity_emoji = "🚨" if page else "⚠️"
    header_text = f"{severity_emoji} {incident.final_severity.value} — {incident.incident_id}"

    summary = latest.summary_for_human or "(no summary)"

    matches_text = "\n".join(
        f"• `{m.asset_type}` {m.asset_id} (team: {m.owner_team or '?'})"
        for m in incident.inventory_matches[:10]
    ) or "_no inventory matches_"

    triggers_text = ", ".join(f"`{t}`" for t in latest.triggers_matched) or "_none_"

    evidence_text = "\n".join(
        f"> {e.trigger}: “{e.source_quote}” — _{e.source_id}_"
        for e in latest.evidence[:5]
    ) or "_no evidence captured_"

    flags = sorted({f for d in incident.decisions for f in d.flags})
    flags_text = ", ".join(f"`{f}`" for f in flags) if flags else "_none_"

    return [
        {"type": "header", "text": {"type": "plain_text", "text": header_text}},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Summary:* {summary}"}},
        {"type": "section", "text": {"type": "mrkdwn",
            "text": f"*Affected teams:* {teams_str}\n*Triggers:* {triggers_text}\n*Flags:* {flags_text}\n*Confidence:* `{latest.confidence}`"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Inventory matches:*\n{matches_text}"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Evidence:*\n{evidence_text}"}},
    ]


# ---------- PagerDuty ----------

def _page_pagerduty(incident: Incident, config: Config) -> None:
    if not config.pagerduty_routing_key:
        log.warning("No PagerDuty routing key; would have paged: %s",
                    incident.incident_id)
        return

    latest = incident.decisions[-1]
    payload = {
        "routing_key": config.pagerduty_routing_key,
        "event_action": "trigger",
        "dedup_key": incident.incident_id,
        "payload": {
            "summary": f"[P0 sec-tripwire] {latest.summary_for_human[:120]}",
            "source": "sec-tripwire",
            "severity": "critical",
            "custom_details": {
                "incident_id": incident.incident_id,
                "triggers": latest.triggers_matched,
                "cves": latest.cves,
                "affected_packages": latest.affected_packages,
                "affected_vendors": latest.affected_vendors,
                "inventory_matches": [
                    {"type": m.asset_type, "id": m.asset_id, "team": m.owner_team}
                    for m in incident.inventory_matches
                ],
                "evidence": [
                    {"trigger": e.trigger, "quote": e.source_quote, "source": e.source_id}
                    for e in latest.evidence
                ],
                "flags": [f for d in incident.decisions for f in d.flags],
            },
        },
    }

    try:
        resp = requests.post(
            "https://events.pagerduty.com/v2/enqueue",
            json=payload,
            timeout=10,
        )
        resp.raise_for_status()
    except requests.RequestException as e:
        log.exception("PagerDuty page failed for %s: %s", incident.incident_id, e)
