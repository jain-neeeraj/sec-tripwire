"""Inventory matcher.

Checks whether an extracted decision touches anything we own. This is the
"does it affect us" gate. If nothing matches and the severity is below P1,
we drop the alert entirely.

REPLACE THIS MODULE in production with one that pulls from your real
inventory source (SBOM service, service catalog API, etc). The interface
to preserve is `match(decision, config) -> list[InventoryMatch]`.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from sec_tripwire.config import Config
from sec_tripwire.models import InventoryMatch, TriageDecision

log = logging.getLogger(__name__)


def match(decision: TriageDecision, config: Config) -> list[InventoryMatch]:
    """Return all inventory matches for this decision.

    The matching is deliberately aggressive — false positives in matching
    are much cheaper than missing a real one, because the final routing
    layer can still filter on severity.
    """
    inventory = _load_inventory(config.inventory_path)
    matches: list[InventoryMatch] = []

    # Package matching: "ecosystem:name" against package inventory
    for pkg_str in decision.affected_packages:
        if ":" not in pkg_str:
            continue
        ecosystem, name = pkg_str.split(":", 1)

        for pkg in inventory.get("packages", []):
            if pkg.get("ecosystem", "").lower() != ecosystem.lower():
                continue
            inv_name = pkg.get("name", "")
            if _pkg_name_matches(name, inv_name):
                matches.append(_pkg_match(pkg, pkg_str))

    # Vendor matching: extracted vendor names against our vendor list.
    # Case-insensitive substring is intentional — "Cloudflare R2" matches
    # an inventory entry of "Cloudflare".
    for vendor in decision.affected_vendors:
        for inv_vendor in inventory.get("vendors", []):
            inv_name = inv_vendor.get("name", "")
            if (
                inv_name
                and inv_name.lower() in vendor.lower()
            ):
                matches.append(
                    InventoryMatch(
                        asset_type="vendor",
                        asset_id=inv_name,
                        matched_on=f"vendor:{vendor}",
                        owner_team=inv_vendor.get("owner_team"),
                    )
                )

    # Infrastructure: match extracted product names against infra list.
    for product in decision.affected_products:
        for infra in inventory.get("infrastructure", []):
            name = infra.get("name", "")
            if name and name.lower() in product.lower():
                matches.append(
                    InventoryMatch(
                        asset_type="infrastructure",
                        asset_id=name,
                        matched_on=f"product:{product}",
                        owner_team=infra.get("owner_team"),
                    )
                )

    # Endpoint: match against endpoint software (EDR, password managers, etc).
    for product in decision.affected_products:
        for ep in inventory.get("endpoints", []):
            name = ep.get("name", "")
            if name and name.lower() in product.lower():
                matches.append(
                    InventoryMatch(
                        asset_type="endpoint",
                        asset_id=name,
                        matched_on=f"product:{product}",
                        owner_team=ep.get("owner_team"),
                    )
                )

    return _dedupe_matches(matches)


def _pkg_name_matches(extracted: str, inv_name: str) -> bool:
    """True if an extracted package name matches an inventory name.

    Handles three cases:
    1. Exact match: "express" == "express"
    2. Namespace glob from model: "@tanstack/*" matches "@tanstack/react-router"
    3. Suffix glob from model: "@tanstack/router-*" matches "@tanstack/react-router"
       — any trailing wildcard after a hyphen or slash prefix
    4. Reverse: inventory name matches extracted scoped-package at namespace level,
       e.g. extracted "@tanstack/router-core" matches inventory "@tanstack/react-router"
       via shared scope "@tanstack/"
    """
    if extracted == inv_name:
        return True

    # Model emitted a glob pattern (contains *)
    if "*" in extracted:
        prefix = extracted.rstrip("*").rstrip("-").rstrip("/")
        # "@tanstack/*" → prefix "@tanstack"
        # "@tanstack/router-*" → prefix "@tanstack/router"
        if inv_name.startswith(prefix):
            return True
        # For scoped packages, fall back to scope-level match:
        # "@tanstack/router-*" doesn't prefix-match "@tanstack/react-router",
        # but they share the "@tanstack" scope so we still consider it a match.
        if extracted.startswith("@") and inv_name.startswith("@"):
            return extracted.split("/")[0] == inv_name.split("/")[0]
        return False

    # No glob — try scoped namespace match:
    # if both names start with the same "@vendor/" scope, treat as a match
    # because LLMs sometimes extract a slightly different sub-package name.
    if extracted.startswith("@") and inv_name.startswith("@"):
        ext_scope = extracted.split("/")[0]  # e.g. "@tanstack"
        inv_scope = inv_name.split("/")[0]
        if ext_scope == inv_scope:
            return True

    return False


def _pkg_match(pkg: dict, matched_on: str) -> InventoryMatch:
    return InventoryMatch(
        asset_type="package",
        asset_id=f"{pkg.get('ecosystem')}:{pkg.get('name')}",
        matched_on=matched_on,
        owner_team=pkg.get("owner_team"),
    )


def _dedupe_matches(matches: list[InventoryMatch]) -> list[InventoryMatch]:
    seen = set()
    out = []
    for m in matches:
        key = (m.asset_type, m.asset_id)
        if key in seen:
            continue
        seen.add(key)
        out.append(m)
    return out


def _load_inventory(path: Path) -> dict:
    if not path.exists():
        log.warning("Inventory file %s does not exist; matching against empty", path)
        return {}
    with open(path) as f:
        return json.load(f)
