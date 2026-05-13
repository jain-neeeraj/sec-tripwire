"""JSON feed fetcher.

Currently shaped for CISA KEV (which is the most important Tier A JSON
source). For other JSON feeds with different schemas, add a dispatch
on src.id or src.url and a custom parser.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import requests
from dateutil import parser as dateparser

from sec_tripwire.config import Config, SourceConfig
from sec_tripwire.models import RawItem

log = logging.getLogger(__name__)


def fetch(src: SourceConfig, config: Config) -> list[RawItem]:
    resp = requests.get(src.url, timeout=20)
    resp.raise_for_status()
    data = resp.json()

    if "vulnerabilities" in data and src.id.startswith("cisa_kev"):
        return _parse_kev(src, data)

    log.warning("JSON source %s: no parser for this shape", src.id)
    return []


def _parse_kev(src: SourceConfig, data: dict) -> list[RawItem]:
    items: list[RawItem] = []
    for v in data.get("vulnerabilities", []):
        cve = v.get("cveID", "")
        vendor = v.get("vendorProject", "")
        product = v.get("product", "")
        name = v.get("vulnerabilityName", "")
        desc = v.get("shortDescription", "")
        action = v.get("requiredAction", "")
        ransomware = v.get("knownRansomwareCampaignUse", "Unknown")

        body = (
            f"{desc}\n"
            f"Vendor: {vendor}\n"
            f"Product: {product}\n"
            f"Required action: {action}\n"
            f"Known ransomware campaign use: {ransomware}\n"
            f"CVE: {cve}\n"
            # The crucial line — KEV listing IS the active-exploitation
            # signal. We surface it explicitly so the triager sees it.
            f"CISA KEV: This vulnerability is listed in the CISA Known "
            f"Exploited Vulnerabilities catalog, indicating it is being "
            f"actively exploited in the wild."
        )

        published_at = _parse_date(v.get("dateAdded"))

        items.append(
            RawItem(
                source_id=src.id,
                source_tier=src.tier,
                source_url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                title=f"{name} ({cve})" if name else cve,
                body=body,
                published_at=published_at,
                source_item_id=cve,
            )
        )
    return items


def _parse_date(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        dt = dateparser.parse(s)
        # Make naive datetimes UTC-aware so they're comparable with cutoffs.
        if dt and dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None
