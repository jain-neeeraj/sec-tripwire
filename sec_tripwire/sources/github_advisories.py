"""GitHub Security Advisories fetcher.

Uses the public advisories API. Authenticated requests get higher rate
limits — set GITHUB_TOKEN.
"""

from __future__ import annotations

import logging
from datetime import datetime

import requests
from dateutil import parser as dateparser

from sec_tripwire.config import Config, SourceConfig
from sec_tripwire.models import RawItem

log = logging.getLogger(__name__)


def fetch(src: SourceConfig, config: Config) -> list[RawItem]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if config.github_token:
        headers["Authorization"] = f"Bearer {config.github_token}"

    resp = requests.get(src.url, headers=headers, timeout=20)
    if resp.status_code == 403:
        log.warning("GitHub %s rate limited", src.id)
        return []
    resp.raise_for_status()

    advisories = resp.json()
    items: list[RawItem] = []
    for adv in advisories:
        # Build a body that gives the LLM something to chew on.
        body = _build_body(adv)
        published_at = _parse_date(adv.get("published_at"))

        items.append(
            RawItem(
                source_id=src.id,
                source_tier=src.tier,
                source_url=adv.get("html_url", ""),
                title=adv.get("summary", "(no summary)"),
                body=body,
                published_at=published_at,
                source_item_id=adv.get("ghsa_id", ""),
            )
        )
    return items


def _parse_date(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        dt = dateparser.isoparse(s)
        if dt and dt.tzinfo is None:
            from datetime import timezone
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def _build_body(adv: dict) -> str:
    """Pack the advisory into a single textual blob for the triager.

    We include severity, CVEs, affected packages, and the description.
    The triager prompt instructs Claude to extract, not infer.
    """
    parts: list[str] = []

    desc = adv.get("description", "")
    if desc:
        parts.append(desc)

    severity = adv.get("severity")
    if severity:
        parts.append(f"Severity (from GHSA): {severity}")

    cve_id = adv.get("cve_id")
    if cve_id:
        parts.append(f"CVE: {cve_id}")

    cvss = adv.get("cvss") or {}
    if cvss.get("score"):
        parts.append(f"CVSS score: {cvss['score']}")

    vulns = adv.get("vulnerabilities") or []
    if vulns:
        parts.append("Affected packages:")
        for v in vulns:
            pkg = v.get("package") or {}
            ecosystem = pkg.get("ecosystem", "?")
            name = pkg.get("name", "?")
            ranges = v.get("vulnerable_version_range", "?")
            parts.append(f"  - {ecosystem}:{name} {ranges}")

    refs = adv.get("references") or []
    if refs:
        parts.append("References: " + ", ".join(refs[:5]))

    return "\n".join(parts)
