"""Config loader. Reads sources.yaml + env vars."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from dotenv import load_dotenv

load_dotenv()  # loads .env from cwd (or any parent dir) into os.environ

from sec_tripwire.models import SourceTier


@dataclass
class SourceConfig:
    id: str
    tier: SourceTier
    type: str  # "rss" | "github_advisories" | "json"
    url: str
    ecosystem: str | None = None
    notes: str | None = None


@dataclass
class TriagerConfig:
    provider: str = "anthropic"  # "anthropic" | "ollama"
    model: str = "claude-opus-4-7"
    max_tokens: int = 2048
    base_url: str = ""  # required when provider is "ollama", e.g. "http://localhost:11434"
    batch_size: int = 10  # items per LLM call; reduce if hitting context limits


@dataclass
class Settings:
    corroboration_window_hours: int = 6
    max_item_age_hours: int = 24
    realert_cooldown_hours: int = 12
    alert_minimum_severity: str = "P1"  # P0 | P1 | P2 — alert on this level and above


@dataclass
class Config:
    sources: list[SourceConfig] = field(default_factory=list)
    tech_stacks: list[str] = field(default_factory=list)
    triager: TriagerConfig = field(default_factory=TriagerConfig)
    settings: Settings = field(default_factory=Settings)

    # From env
    anthropic_api_key: str = ""
    slack_webhook_url: str = ""
    pagerduty_routing_key: str = ""
    github_token: str = ""  # optional, raises GH rate limits
    tavily_api_key: str = ""  # optional, required only for search_tavily sources

    # Paths
    inventory_path: Path = Path("config/inventory.json")
    state_db_path: Path = Path("data/state.db")


def load_config(
    sources_yaml_path: str | Path = "config/sources.yaml",
    inventory_path: str | Path = "config/inventory.json",
    state_db_path: str | Path = "data/state.db",
) -> Config:
    """Load config from YAML + environment.

    Environment variables (required for real runs, optional for dry-run):
        ANTHROPIC_API_KEY
        SLACK_WEBHOOK_URL
        PAGERDUTY_ROUTING_KEY
        GITHUB_TOKEN (optional)
    """
    with open(sources_yaml_path) as f:
        raw = yaml.safe_load(f)

    explicit_sources = [
        SourceConfig(
            id=s["id"],
            tier=SourceTier(s["tier"]),
            type=s["type"],
            url=s["url"],
            ecosystem=s.get("ecosystem"),
            notes=s.get("notes"),
        )
        for s in raw.get("sources", [])
    ]

    tech_stacks = raw.get("tech_stack", [])
    if tech_stacks:
        from sec_tripwire.stacks import build_sources_from_stacks
        sources = build_sources_from_stacks(tech_stacks, explicit_sources)
    else:
        sources = explicit_sources

    triager_raw = raw.get("triager", {})
    triager = TriagerConfig(
        provider=triager_raw.get("provider", "anthropic"),
        model=triager_raw.get("model", "claude-opus-4-7"),
        max_tokens=triager_raw.get("max_tokens", 2048),
        base_url=triager_raw.get("base_url", ""),
        batch_size=triager_raw.get("batch_size", 10),
    )

    settings_raw = raw.get("settings", {})
    settings = Settings(
        corroboration_window_hours=settings_raw.get(
            "corroboration_window_hours", 6
        ),
        max_item_age_hours=settings_raw.get("max_item_age_hours", 24),
        realert_cooldown_hours=settings_raw.get("realert_cooldown_hours", 12),
        alert_minimum_severity=settings_raw.get("alert_minimum_severity", "P1"),
    )

    return Config(
        sources=sources,
        tech_stacks=tech_stacks,
        triager=triager,
        settings=settings,
        anthropic_api_key=os.environ.get("ANTHROPIC_API_KEY", ""),
        slack_webhook_url=os.environ.get("SLACK_WEBHOOK_URL", ""),
        pagerduty_routing_key=os.environ.get("PAGERDUTY_ROUTING_KEY", ""),
        github_token=os.environ.get("GITHUB_TOKEN", ""),
        tavily_api_key=os.environ.get("TAVILY_API_KEY", ""),
        inventory_path=Path(inventory_path),
        state_db_path=Path(state_db_path),
    )
