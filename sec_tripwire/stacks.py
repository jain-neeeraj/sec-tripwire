"""Tech stack profiles.

Each profile maps a named stack (e.g. "nodejs") to:
  - The GitHub Advisory ecosystem for GHSA feeds
  - Targeted DDGS search queries
  - Pre-filter keywords (fallback when no inventory.json)

Universal sources (CISA KEV, CISA alerts, OSSF) are always included
regardless of which stacks are configured.

Supported stacks: nodejs, python, java, ruby, go, rust, php, dotnet
Aliases also accepted: npm, pip, maven, jvm, gems, rails, golang, cargo,
                       composer, nuget, csharp
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from sec_tripwire.models import SourceTier

log = logging.getLogger(__name__)


@dataclass
class StackProfile:
    display_name: str
    ghsa_ecosystem: str | None      # None if no GHSA feed for this ecosystem
    ddgs_queries: list[str]
    keywords: list[str]             # pre-filter terms when no inventory.json


PROFILES: dict[str, StackProfile] = {
    "nodejs": StackProfile(
        display_name="Node.js / npm",
        ghsa_ecosystem="npm",
        ddgs_queries=[
            "npm package vulnerability exploit CVE",
            "nodejs supply chain malicious package",
        ],
        keywords=[
            "npm", "node", "nodejs", "express", "react", "vue", "angular",
            "next.js", "nextjs", "webpack", "vite", "tanstack",
        ],
    ),
    "python": StackProfile(
        display_name="Python / PyPI",
        ghsa_ecosystem="pip",
        ddgs_queries=[
            "pypi package vulnerability exploit CVE",
            "python security advisory malicious package",
        ],
        keywords=[
            "pip", "pypi", "python", "django", "flask", "fastapi",
            "requests", "numpy", "pandas", "celery", "litellm",
        ],
    ),
    "java": StackProfile(
        display_name="Java / Maven",
        ghsa_ecosystem="maven",
        ddgs_queries=[
            "maven java vulnerability exploit CVE",
            "spring java security advisory",
        ],
        keywords=[
            "java", "maven", "spring", "log4j", "jackson", "struts",
            "gradle", "tomcat", "hibernate",
        ],
    ),
    "ruby": StackProfile(
        display_name="Ruby / Gems",
        ghsa_ecosystem="rubygems",
        ddgs_queries=[
            "ruby gem vulnerability exploit CVE",
            "rails rubygems security advisory",
        ],
        keywords=["ruby", "gem", "rails", "rubygems", "bundler", "rack", "sinatra"],
    ),
    "go": StackProfile(
        display_name="Go",
        ghsa_ecosystem="go",
        ddgs_queries=[
            "golang vulnerability exploit CVE",
            "go module security advisory",
        ],
        keywords=["golang", "go module", "go package", "gorilla", "gin"],
    ),
    "rust": StackProfile(
        display_name="Rust / Cargo",
        ghsa_ecosystem="rust",
        ddgs_queries=[
            "rust crate vulnerability exploit CVE",
            "cargo crates.io security advisory",
        ],
        keywords=["rust", "cargo", "crate", "crates.io"],
    ),
    "php": StackProfile(
        display_name="PHP / Composer",
        ghsa_ecosystem="composer",
        ddgs_queries=[
            "php composer vulnerability exploit CVE",
            "laravel symfony security advisory",
        ],
        keywords=["php", "composer", "laravel", "symfony", "wordpress", "packagist"],
    ),
    "dotnet": StackProfile(
        display_name=".NET / NuGet",
        ghsa_ecosystem="nuget",
        ddgs_queries=[
            "nuget .net vulnerability exploit CVE",
            "dotnet asp.net security advisory",
        ],
        keywords=["nuget", "dotnet", ".net", "csharp", "asp.net", "blazor"],
    ),
}

_ALIASES: dict[str, str] = {
    "npm": "nodejs", "node": "nodejs",
    "pip": "python", "py": "python",
    "maven": "java", "jvm": "java",
    "gems": "ruby", "rails": "ruby",
    "golang": "go",
    "cargo": "rust",
    "composer": "php",
    "nuget": "dotnet", "csharp": "dotnet", "cs": "dotnet",
}

# Always fetched regardless of stack.
_UNIVERSAL: list[dict] = [
    {
        "id": "cisa_kev", "tier": SourceTier.A, "type": "json",
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    },
    {
        "id": "cisa_alerts", "tier": SourceTier.A, "type": "rss",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    },
    {
        "id": "ossf_malicious_packages", "tier": SourceTier.A, "type": "rss",
        "url": "https://github.com/ossf/malicious-packages/commits/main.atom",
    },
    {
        "id": "bleeping_computer", "tier": SourceTier.B, "type": "rss",
        "url": "https://www.bleepingcomputer.com/feed/",
    },
    {
        "id": "the_hacker_news", "tier": SourceTier.B, "type": "rss",
        "url": "https://feeds.feedburner.com/TheHackersNews",
    },
]


def resolve_stack(name: str) -> StackProfile | None:
    """Look up a profile by name or alias. Returns None if unknown."""
    key = _ALIASES.get(name.lower(), name.lower())
    return PROFILES.get(key)


def stack_keywords(tech_stacks: list[str]) -> frozenset[str]:
    """All pre-filter keywords across the given stacks."""
    terms: set[str] = set()
    for name in tech_stacks:
        profile = resolve_stack(name)
        if profile:
            terms.update(kw.lower() for kw in profile.keywords)
    return frozenset(terms)


def build_sources_from_stacks(
    tech_stacks: list[str],
    explicit_sources: list,
) -> list:
    """Return the full source list for the given stacks merged with explicit sources.

    Universal sources + stack GHSA feeds + DDGS searches are auto-generated.
    Explicit sources (from the config `sources:` list) always win on id collision.
    """
    from sec_tripwire.config import SourceConfig  # avoid circular import at module level

    explicit_ids = {s.id for s in explicit_sources}
    generated: list[SourceConfig] = []

    for s in _UNIVERSAL:
        if s["id"] not in explicit_ids:
            generated.append(SourceConfig(
                id=s["id"], tier=s["tier"], type=s["type"], url=s["url"],
            ))

    seen_ecosystems: set[str] = set()
    for name in tech_stacks:
        profile = resolve_stack(name)
        if not profile:
            log.warning("Unknown tech stack '%s' — ignored. Supported: %s",
                        name, ", ".join(PROFILES))
            continue

        log.info("Stack '%s' (%s) activated", name, profile.display_name)

        if profile.ghsa_ecosystem and profile.ghsa_ecosystem not in seen_ecosystems:
            seen_ecosystems.add(profile.ghsa_ecosystem)
            sid = f"ghsa_{profile.ghsa_ecosystem}"
            if sid not in explicit_ids:
                generated.append(SourceConfig(
                    id=sid,
                    tier=SourceTier.A,
                    type="github_advisories",
                    url=f"https://api.github.com/advisories?ecosystem={profile.ghsa_ecosystem}&per_page=50",
                    ecosystem=profile.ghsa_ecosystem,
                ))

        for i, query in enumerate(profile.ddgs_queries):
            sid = f"ddgs_{name.lower()}_{i}"
            if sid not in explicit_ids:
                generated.append(SourceConfig(
                    id=sid, tier=SourceTier.B, type="search_ddgs", url=query,
                ))

    return generated + explicit_sources
