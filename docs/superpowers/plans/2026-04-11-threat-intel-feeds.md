# Threat Intel Feed Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the ThreatIntelProvider stub with real AbuseIPDB and VirusTotal API integrations, with circuit breaker, rate budgeting, and TTL-based caching.

**Architecture:** Pluggable feed classes (AbuseIPDBFeed, VirusTotalFeed) behind enhanced ThreatIntelProvider. Shared CircuitBreaker and RateLimiter utilities. Background refresh task for stale intel. All feeds auto-disable when API key is empty.

**Tech Stack:** Python 3.12, httpx (already a dependency), asyncio

---

## File Structure

```
backend/app/
  services/
    enrichment/
      providers.py                 # (modify) Replace ThreatIntelProvider stub
      threat_feeds/
        __init__.py                # FeedResult, ThreatIntelFeed protocol, CircuitBreaker, RateLimiter
        abuseipdb.py               # AbuseIPDBFeed
        virustotal.py              # VirusTotalFeed
  routers/
    attackers.py                   # (modify) Add refresh-intel endpoint
  core/
    config.py                      # (modify) Add feed settings
backend/tests/
  test_circuit_breaker.py
  test_threat_feeds.py
  test_threat_intel_enhanced.py
  test_refresh_intel_api.py
```

---

## Tasks

### Task 1: Circuit Breaker + Rate Limiter + Feed Interface
- Create `backend/app/services/enrichment/threat_feeds/__init__.py` with FeedResult dataclass, ThreatIntelFeed protocol, CircuitBreaker, RateLimiter
- Create `backend/tests/test_circuit_breaker.py` with 11 tests
- Commit: `feat: add circuit breaker, rate limiter, and threat intel feed interface`

### Task 2: AbuseIPDB + VirusTotal Feeds + Config
- Create `backend/app/services/enrichment/threat_feeds/abuseipdb.py`
- Create `backend/app/services/enrichment/threat_feeds/virustotal.py`
- Modify `backend/app/core/config.py` (add abuseipdb_api_key, abuseipdb_daily_limit, virustotal_api_key, virustotal_minute_limit, threat_intel_refresh_interval)
- Create `backend/tests/test_threat_feeds.py` with 8 tests (all mocked HTTP)
- Commit: `feat: add AbuseIPDB and VirusTotal feed implementations`

### Task 3: Enhanced ThreatIntelProvider
- Modify `backend/app/services/enrichment/providers.py` — replace stub with real implementation using _call_feeds, cache checking, feed merging
- Create `backend/tests/test_threat_intel_enhanced.py` with 5 tests
- Commit: `feat: replace ThreatIntelProvider stub with real feed integrations`

### Task 4: Refresh Intel API + Background Task
- Modify `backend/app/routers/attackers.py` — add POST /{id}/refresh-intel (responder)
- Modify `backend/app/main.py` — add _refresh_threat_intel background task (hourly, top 50 active profiles)
- Create `backend/tests/test_refresh_intel_api.py` with 2 tests
- Commit: `feat: add threat intel refresh endpoint and background refresh task`

### Task 5: Update CLAUDE.md
- Add threat_feeds documentation
- Commit: `docs: update CLAUDE.md with threat intel feed documentation`
