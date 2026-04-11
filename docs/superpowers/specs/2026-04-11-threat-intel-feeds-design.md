# Threat Intel Feed Integration — Design Spec

**Sub-project**: Threat Intel Feed Integration (AbuseIPDB + VirusTotal)
**Date**: 2026-04-11
**Status**: Approved

## Overview

Replace the stub ThreatIntelProvider with real API integrations for AbuseIPDB (IP reputation) and VirusTotal (IP + file hash intelligence). Pluggable feed architecture with circuit breaker, rate budgeting, and TTL-based caching. Feeds auto-disable when API key is empty.

Key capabilities:
- AbuseIPDB IP reputation scoring (abuse confidence, categories, report count)
- VirusTotal IP reputation + malware hash lookups (captured by Dionaea/log parsers)
- Circuit breaker: skip provider after N consecutive failures for configurable cooldown
- Rate budgeting: per-provider daily/minute limits tracked in-memory
- TTL-based caching in AttackerProfileORM.known_threat_intel
- Background refresh of stale intel for active attacker profiles
- Manual refresh via API endpoint

## Feed Interface

### ThreatIntelFeed Protocol

```python
class ThreatIntelFeed(Protocol):
    name: str
    async def lookup_ip(self, ip: str) -> FeedResult: ...
    async def lookup_hash(self, file_hash: str) -> FeedResult | None: ...
```

### FeedResult Dataclass

| Field | Type | Description |
|-------|------|-------------|
| provider | str | Feed name |
| is_malicious | bool | Whether IP/hash is flagged |
| confidence | float | 0.0-1.0 confidence score |
| raw_data | dict | Full API response data |
| cached_at | datetime | When this result was fetched |

## Circuit Breaker

Shared utility class tracking per-provider failures.

- `is_open(provider) -> bool` — True if `failure_count >= threshold` AND `cooldown_seconds` not elapsed since `last_failure_at`
- `record_failure(provider)` — Increment failure count, update last_failure_at
- `record_success(provider)` — Reset failure count to 0

Uses existing config: `threat_intel_circuit_breaker_threshold=5`, `threat_intel_circuit_breaker_cooldown=300`.

## Feed Implementations

### AbuseIPDBFeed

- **Endpoint**: `GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90`
- **Auth**: `Key: {abuseipdb_api_key}` header
- **Response mapping**:
  - `is_malicious`: True if `abuseConfidenceScore >= 50`
  - `confidence`: `abuseConfidenceScore / 100`
  - `raw_data`: full response including `countryCode`, `totalReports`, `usageType`, `isp`
- **Rate limit**: Daily counter, skip if `>= abuseipdb_daily_limit` (default 1000)
- **Hash lookup**: Not supported (returns None)

### VirusTotalFeed

- **IP endpoint**: `GET https://www.virustotal.com/api/v3/ip_addresses/{ip}`
- **Hash endpoint**: `GET https://www.virustotal.com/api/v3/files/{hash}`
- **Auth**: `x-apikey: {virustotal_api_key}` header
- **Response mapping**:
  - `is_malicious`: True if `last_analysis_stats.malicious > 0`
  - `confidence`: `malicious / (malicious + harmless + undetected)` (clamped to 0-1)
  - `raw_data`: analysis stats, reputation score, tags
- **Rate limit**: Per-minute counter, skip if `>= virustotal_minute_limit` (default 4)
- **Hash lookup**: Supported — returns malware analysis results

## Enhanced ThreatIntelProvider

Replaces the stub in `app/services/enrichment/providers.py`.

### Enrichment Flow

1. **Cache check**: Parse `AttackerProfileORM.known_threat_intel` JSON. If `cached_at` within `threat_intel_cache_ttl` (24h), return cached result immediately.
2. **Feed lookup**: For each enabled feed (API key non-empty), check circuit breaker. If open, skip. If closed, call `lookup_ip()` with `threat_intel_timeout` (5s). Record success/failure on circuit breaker.
3. **Rate check**: Before each call, verify rate budget. If exhausted, skip feed.
4. **Merge results**: `is_malicious = any(feed.is_malicious)`, `confidence = max(feed.confidence)`, combine raw_data by provider name.
5. **Cache update**: Store merged result + `cached_at` in `AttackerProfileORM.known_threat_intel`.
6. **Return**: EnrichmentFragment with merged data.

### Hash Enrichment

When enrichment pipeline processes an event with `payload.sha256`:
- Call `VirusTotalFeed.lookup_hash(sha256)` if enabled
- Include result in enrichment fragment under `file_intel` key

## Configuration

Add to `Settings` in `config.py`:

| Setting | Default | Description |
|---------|---------|-------------|
| abuseipdb_api_key | "" | Empty = disabled |
| abuseipdb_daily_limit | 1000 | Max requests per day |
| virustotal_api_key | "" | Empty = disabled |
| virustotal_minute_limit | 4 | Max requests per minute |
| threat_intel_refresh_interval | 3600 | Background refresh cycle (seconds) |

Existing settings used: `threat_intel_cache_ttl` (86400), `threat_intel_timeout` (5.0), `threat_intel_circuit_breaker_threshold` (5), `threat_intel_circuit_breaker_cooldown` (300).

## Background Refresh Task

`_refresh_threat_intel` — added to main.py lifespan:
- Runs every `threat_intel_refresh_interval` seconds (default 3600)
- Queries AttackerProfileORM where `last_seen` within 24 hours
- Sorts by `total_events` descending, takes top 50
- For each: check if cache is stale (older than `threat_intel_cache_ttl`)
- If stale: call enabled feeds, update cache
- Respects rate limits — stops early if budget exhausted

## API Endpoint

Added to existing attackers router:

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | /api/attackers/{id}/refresh-intel | responder | Force refresh threat intel, return updated profile |

## File Structure

```
backend/app/
  services/
    enrichment/
      providers.py             # (modify) Replace ThreatIntelProvider stub
      threat_feeds/
        __init__.py            # ThreatIntelFeed protocol, FeedResult, CircuitBreaker, RateLimiter
        abuseipdb.py           # AbuseIPDBFeed
        virustotal.py          # VirusTotalFeed
  routers/
    attackers.py               # (modify) Add refresh-intel endpoint
  core/
    config.py                  # (modify) Add feed API key/limit settings
backend/tests/
  test_threat_feeds.py         # Feed unit tests with mocked HTTP
  test_circuit_breaker.py      # Circuit breaker logic tests
  test_threat_intel_enhanced.py # Enhanced ThreatIntelProvider integration tests
  test_refresh_intel_api.py    # Refresh endpoint test
```

## Testing Strategy

- Unit tests for CircuitBreaker: open/close transitions, cooldown, reset on success
- Unit tests for RateLimiter: daily and per-minute tracking, budget exhaustion
- Unit tests for each feed: mock httpx responses, verify FeedResult mapping
- Unit tests for feed error handling: timeout, HTTP errors, malformed responses
- Integration tests for enhanced ThreatIntelProvider: cache hit, cache miss with mock feeds, circuit breaker activation
- API test for refresh-intel endpoint
- All feed tests use mocked HTTP — no real API calls in CI
