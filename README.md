# sec-tripwire

> Last updated: 2026-05-13 — alerts verified working

A fast-path security alerting agent. Polls credible vulnerability sources,
pre-filters noise without AI, then batch-triages survivors with an LLM and
alerts only on P0/P1 events that match your inventory.

This is **not** a Dependabot replacement. It exists to close the gap between
when a critical security event is reported by researchers or news and when it
lands in structured vuln databases (Snyk, Dependabot, etc).

## Pipeline

```
┌─────────────────────────────────────────────────┐
│  Phase 1 — Fetch                                │
│  RSS · GitHub Advisories · CISA KEV · DDGS      │
│  (Tier A / B / C sources, web search fallback)  │
└────────────────────┬────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────┐
│  Phase 2 — Dedup + Pre-filter  (no AI)          │
│  · Seen-items dedup via sqlite fingerprint       │
│  · Keyword filter: must look like a security     │
│    event (CVE, exploit, RCE, …)                 │
│  · Inventory filter: Tier B/C must mention       │
│    something we own; Tier A always passes        │
└────────────────────┬────────────────────────────┘
                     │ ~10–20% of items survive
┌────────────────────▼────────────────────────────┐
│  Phase 3 — Batch triage  (1 LLM call / batch)  │
│  · N items sent in one prompt, JSON array back  │
│  · Strict rubric: P0 / P1 / P2 / DROP          │
│  · Anti-hallucination: exact ≤15-word quote     │
│    required for every trigger fired             │
└────────────────────┬────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────┐
│  Phase 4 — Inventory match + cluster + route    │
│  · Match affected packages / vendors / infra    │
│    against inventory.json                       │
│  · Cluster into incidents (CVE / pkg / vendor)  │
│  · P0 → PagerDuty + Slack                      │
│  · P1 → Slack                                  │
│  · P2 → weekly digest queue                    │
└─────────────────────────────────────────────────┘
```

## Source tiers

| Tier | Examples | Can trigger |
|------|----------|-------------|
| A | CISA KEV, GitHub Advisories, OSSF, StepSecurity | Any severity |
| B | Bleeping Computer, The Hacker News, Krebs, DDGS search | P1 alone; P0 needs corroboration |
| C | Hacker News aggregator, broad web search | P2 alone |

## Severity rubric

| Level | Triggers |
|-------|----------|
| P0 | ACTIVE_EXPLOITATION, PUBLIC_EXPLOIT, SUPPLY_CHAIN_INSTALL_TIME, CREDENTIAL_EXPOSURE_DIRECT, PREAUTH_RCE_INTERNET_FACING |
| P1 | HIGH_IMPACT_NO_EXPLOIT, VENDOR_CRITICAL_ADVISORY, TRANSITIVE_SUPPLY_CHAIN, MASS_SCANNING_REPORTED |
| P2 | Everything else that is a real security event |
| DROP | Not a specific security event; unclassifiable |

## File layout

```
sec_tripwire/
├── main.py                   # entry point — 4-phase pipeline
├── models.py                 # RawItem, TriageDecision, Incident, …
├── config.py                 # YAML + env loader
├── prefilter.py              # keyword + inventory pre-filters (no AI)
├── triager.py                # batch LLM classifier
├── inventory.py              # inventory matcher (swap for real SBOM adapter)
├── clustering.py             # cluster decisions into incidents
├── router.py                 # Slack blocks + PagerDuty Events API v2
├── state.py                  # sqlite — seen_items + incidents tables
├── backends/
│   ├── base.py               # LLMBackend protocol + get_backend() factory
│   ├── anthropic_backend.py  # Anthropic Claude
│   └── ollama_backend.py     # local Ollama (OpenAI-compatible endpoint)
└── sources/
    ├── base.py               # dispatcher with per-source error isolation
    ├── rss.py                # feedparser + certifi SSL fix
    ├── github_advisories.py  # GHSA API
    ├── json_feed.py          # CISA KEV parser
    └── web_search.py         # Tavily + DuckDuckGo (ddgs)
config/
├── sources.yaml              # source list, tier assignments, triager settings
└── inventory.json            # your packages / vendors / infra (replace this)
tests/                        # 57 passing tests
```

## Setup

```bash
# 1. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 2. Install the package and all dependencies
pip install -e .

# 3. Configure secrets
cp .env.example .env
# Edit .env — only the LLM key for your chosen provider is required
export $(grep -v '^#' .env | xargs)
```

## Configuration

There are two ways to configure which sources the agent monitors:

### Option A — Tech stack shorthand (recommended for getting started)

Specify one or more stacks and the agent auto-configures the right sources (GitHub Advisories, DDGS searches, CISA KEV, etc.):

```yaml
# config/sources_stack_example.yaml
tech_stack:
  - nodejs
  - python

triager:
  provider: ollama
  model: gpt-oss:120b-cloud
  base_url: http://localhost:11434
  max_tokens: 8192
  batch_size: 10
```

Supported stacks: `nodejs`, `python`, `java`, `ruby`, `go`, `rust`, `php`, `dotnet`

Aliases also accepted: `npm`, `pip`, `maven`, `jvm`, `gems`, `rails`, `golang`, `cargo`, `composer`, `nuget`, `csharp`

Run with a specific config file:
```bash
python -m sec_tripwire.main --config config/sources_stack_example.yaml
```

Or override stacks at runtime without editing any file:
```bash
python -m sec_tripwire.main --stack nodejs python
```

### Option B — Explicit source list

Define each feed individually in `config/sources.yaml`:

```yaml
sources:
  - id: cisa_kev
    tier: A
    type: json
    url: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

  - id: bleeping_computer
    tier: B
    type: rss
    url: https://www.bleepingcomputer.com/feed/

  - id: socket_search
    tier: A
    type: search_ddgs
    url: "site:socket.dev malicious package supply chain"

triager:
  provider: ollama
  model: gpt-oss:120b-cloud
  base_url: http://localhost:11434
  max_tokens: 8192
  batch_size: 10

settings:
  corroboration_window_hours: 6   # Tier B P0 → P1 until a second source confirms
  max_item_age_hours: 24          # ignore items older than this on first poll
  realert_cooldown_hours: 12      # don't re-alert the same incident within this window
```

Supported source types: `rss`, `github_advisories`, `json`, `search_ddgs`, `search_tavily`

### Inventory file

`config/inventory.json` tells the agent what you own so it can filter out noise that doesn't affect you:

```json
{
  "packages": [
    {"ecosystem": "npm",  "name": "@tanstack/react-router", "versions_in_use": ["1.45.0"], "owner_team": "frontend"},
    {"ecosystem": "pip",  "name": "django",                 "versions_in_use": ["4.2.1"],  "owner_team": "backend"}
  ],
  "vendors": [
    {"name": "Cloudflare", "owner_team": "platform"}
  ],
  "infrastructure": [
    {"name": "nginx", "owner_team": "platform"}
  ]
}
```

Tier B and C sources are only forwarded to the LLM if they mention something from this file. Tier A sources (CISA, GHSA) always pass through. If no inventory file exists, the inventory filter is disabled.

## LLM provider

The provider is set in `config/sources.yaml` under `triager:`. Switch without touching any Python code.

**Ollama (local, default):**
```yaml
triager:
  provider: ollama
  model: gpt-oss:120b-cloud      # or any model you have pulled
  base_url: http://localhost:11434
  max_tokens: 8192
  batch_size: 10
```

**Anthropic Claude:**
```yaml
triager:
  provider: anthropic
  model: claude-opus-4-7
  max_tokens: 8192
  batch_size: 10
```
Requires `ANTHROPIC_API_KEY` in the environment.

## Run

```bash
# Verify Slack/PagerDuty notifications are working (no real events needed)
python -m sec_tripwire.main --test-alert -v

# Dry run — fetches + deduplicates + pre-filters, but skips the LLM and alerting
python -m sec_tripwire.main --dry-run -v

# Full run (reads config/sources.yaml by default)
python -m sec_tripwire.main

# Full run with a different config
python -m sec_tripwire.main --config config/sources_stack_example.yaml

# Full run with stack override (ignores tech_stack in YAML)
python -m sec_tripwire.main --stack nodejs python

# Scheduled (cron example — every 10 minutes)
*/10 * * * * cd /path/to/sec-tripwire && .venv/bin/python -m sec_tripwire.main >> /var/log/sec-tripwire.log 2>&1
```

### Alert threshold

Control which severity levels trigger notifications via `alert_minimum_severity` in `config/sources.yaml`:

```yaml
settings:
  alert_minimum_severity: P1   # P0 = critical only | P1 = critical+high (default) | P2 = everything
```

To test notifications without waiting for real events:
```bash
python -m sec_tripwire.main --test-alert
```

> **Note:** The pipeline only alerts on items seen for the first time in each run. Items already processed in a previous run are in `seen_items` and won't re-fire. To force a fresh run, delete `data/state.db`.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

## Exploring the state database

The sqlite database at `data/state.db` has two tables:

**`seen_items`** — dedup log, one row per processed item

**`incidents`** — clustered security events with full triage payload

```bash
sqlite3 data/state.db

# Recent headlines
SELECT source_id, title, first_seen FROM seen_items ORDER BY first_seen DESC LIMIT 20;

# All incidents
SELECT incident_id, final_severity, cluster_key, alerted FROM incidents ORDER BY last_updated DESC;

# Human summaries
SELECT incident_id, final_severity,
       json_extract(payload, '$.decisions[0].summary_for_human') AS summary
FROM incidents ORDER BY last_updated DESC;

# CVEs found
SELECT incident_id, json_extract(payload, '$.decisions[0].cves') AS cves
FROM incidents WHERE json_extract(payload, '$.decisions[0].cves') != '[]';

# Items per source
SELECT source_id, COUNT(*) FROM seen_items GROUP BY source_id ORDER BY 2 DESC;
```

## Replacing stubs before production

| File | What to replace |
|------|----------------|
| `config/inventory.json` | Point at your real SBOM / service catalog |
| `config/sources.yaml` | Add/remove sources for your stack |
| `sec_tripwire/router.py` | Wire to your actual Slack channels and PagerDuty service |
| `triager.py` system prompt | Tune P0/P1 triggers against a backtest before going live |
