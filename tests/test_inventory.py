"""Tests for the inventory matcher."""

import json
import tempfile
from pathlib import Path

from sec_tripwire.config import Config
from sec_tripwire.inventory import match, _pkg_name_matches
from sec_tripwire.models import Severity, TriageDecision


def _config_with_inventory(inv: dict) -> Config:
    f = tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    )
    json.dump(inv, f)
    f.close()
    cfg = Config()
    cfg.inventory_path = Path(f.name)
    return cfg


def test_package_exact_match():
    cfg = _config_with_inventory({
        "packages": [
            {"ecosystem": "npm", "name": "express",
             "versions_in_use": ["4.18.2"], "owner_team": "backend"}
        ]
    })
    d = TriageDecision(
        severity=Severity.P1,
        affected_packages=["npm:express"],
    )
    matches = match(d, cfg)
    assert len(matches) == 1
    assert matches[0].asset_id == "npm:express"
    assert matches[0].owner_team == "backend"


def test_package_glob_match():
    cfg = _config_with_inventory({
        "packages": [
            {"ecosystem": "npm", "name": "@tanstack/react-router",
             "versions_in_use": ["1.45.0"], "owner_team": "frontend"},
            {"ecosystem": "npm", "name": "express",
             "versions_in_use": ["4.18.2"], "owner_team": "backend"},
        ]
    })
    d = TriageDecision(
        severity=Severity.P0,
        affected_packages=["npm:@tanstack/*"],
    )
    matches = match(d, cfg)
    assert len(matches) == 1
    assert matches[0].asset_id == "npm:@tanstack/react-router"


def test_vendor_substring_match():
    cfg = _config_with_inventory({
        "vendors": [{"name": "Cloudflare", "owner_team": "platform"}]
    })
    d = TriageDecision(
        severity=Severity.P0,
        affected_vendors=["Cloudflare R2"],
    )
    matches = match(d, cfg)
    assert len(matches) == 1
    assert matches[0].asset_type == "vendor"


def test_no_match_returns_empty():
    cfg = _config_with_inventory({
        "packages": [
            {"ecosystem": "npm", "name": "express", "owner_team": "backend"}
        ]
    })
    d = TriageDecision(
        severity=Severity.P0,
        affected_packages=["npm:lodash"],
    )
    assert match(d, cfg) == []


def test_suffix_glob_match():
    """@tanstack/router-* should match @tanstack/react-router in inventory."""
    cfg = _config_with_inventory({
        "packages": [
            {"ecosystem": "npm", "name": "@tanstack/react-router",
             "versions_in_use": ["1.45.0"], "owner_team": "frontend"},
        ]
    })
    d = TriageDecision(
        severity=Severity.P0,
        affected_packages=["npm:@tanstack/router-*"],
    )
    matches = match(d, cfg)
    assert len(matches) == 1
    assert matches[0].asset_id == "npm:@tanstack/react-router"


def test_scoped_namespace_match():
    """Extracted @tanstack/router-core matches @tanstack/react-router via shared scope."""
    cfg = _config_with_inventory({
        "packages": [
            {"ecosystem": "npm", "name": "@tanstack/react-router",
             "versions_in_use": ["1.45.0"], "owner_team": "frontend"},
        ]
    })
    d = TriageDecision(
        severity=Severity.P0,
        affected_packages=["npm:@tanstack/router-core"],
    )
    matches = match(d, cfg)
    assert len(matches) == 1


def test_pkg_name_matches_exact():
    assert _pkg_name_matches("express", "express")


def test_pkg_name_matches_namespace_glob():
    assert _pkg_name_matches("@tanstack/*", "@tanstack/react-router")
    assert not _pkg_name_matches("@tanstack/*", "@other/thing")


def test_pkg_name_matches_suffix_glob():
    assert _pkg_name_matches("@tanstack/router-*", "@tanstack/react-router")
    assert _pkg_name_matches("@tanstack/router-*", "@tanstack/router-core")
    assert not _pkg_name_matches("@tanstack/router-*", "@other/react-router")


def test_pkg_name_matches_scoped_namespace():
    assert _pkg_name_matches("@tanstack/router-core", "@tanstack/react-router")
    assert not _pkg_name_matches("@tanstack/router-core", "@other/react-router")
    assert not _pkg_name_matches("express", "express-session")


def test_dedupe_across_match_types():
    cfg = _config_with_inventory({
        "packages": [
            {"ecosystem": "npm", "name": "express", "owner_team": "backend"}
        ],
        "vendors": [{"name": "express", "owner_team": "backend"}],
    })
    d = TriageDecision(
        severity=Severity.P1,
        affected_packages=["npm:express"],
        affected_vendors=["express"],
    )
    matches = match(d, cfg)
    # Package and vendor with same name but different asset_type — both kept.
    asset_types = {m.asset_type for m in matches}
    assert "package" in asset_types
    assert "vendor" in asset_types
