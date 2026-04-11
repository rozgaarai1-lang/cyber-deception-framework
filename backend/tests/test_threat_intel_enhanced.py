"""Tests for the enhanced ThreatIntelProvider with live feed integration."""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.services.enrichment.providers import EnrichmentFragment, ThreatIntelProvider
from app.services.enrichment.threat_feeds import FeedResult


def _make_profile(intel: dict | None = None, is_malicious: bool = False):
    """Create a mock AttackerProfileORM with the given intel."""
    profile = MagicMock()
    profile.known_threat_intel = json.dumps(intel) if intel else "{}"
    profile.is_known_malicious = is_malicious
    return profile


# ------------------------------------------------------------------
# 1. Returns cached when fresh
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_returns_cached_when_fresh():
    provider = ThreatIntelProvider()
    fresh_intel = {
        "abuseipdb": {"score": 90},
        "cached_at": datetime.now(timezone.utc).isoformat(),
        "is_malicious": True,
        "confidence": 0.9,
    }
    profile = _make_profile(intel=fresh_intel, is_malicious=True)

    result = await provider.enrich({"source_ip": "1.2.3.4"}, profile)

    assert result.data["cached"] is True
    assert result.data["is_known_malicious"] is True
    assert result.data["intel"]["abuseipdb"]["score"] == 90


# ------------------------------------------------------------------
# 2. Calls feeds when cache is stale
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_calls_feeds_when_cache_stale():
    provider = ThreatIntelProvider()
    stale_intel = {
        "abuseipdb": {"score": 10},
        "cached_at": (datetime.now(timezone.utc) - timedelta(days=5)).isoformat(),
    }
    profile = _make_profile(intel=stale_intel)

    feed_result = FeedResult(
        provider="abuseipdb", is_malicious=True, confidence=0.85, raw_data={"score": 85}
    )
    with patch.object(provider, "_call_feeds", new_callable=AsyncMock, return_value=[feed_result]):
        result = await provider.enrich({"source_ip": "1.2.3.4"}, profile)

    assert result.data["cached"] is False
    assert result.data["is_known_malicious"] is True
    assert result.data["intel"]["abuseipdb"]["score"] == 85


# ------------------------------------------------------------------
# 3. No profile calls feeds
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_no_profile_calls_feeds():
    provider = ThreatIntelProvider()
    feed_result = FeedResult(
        provider="virustotal", is_malicious=False, confidence=0.1, raw_data={"clean": True}
    )
    with patch.object(provider, "_call_feeds", new_callable=AsyncMock, return_value=[feed_result]):
        result = await provider.enrich({"source_ip": "8.8.8.8"}, None)

    assert result.data["cached"] is False
    assert result.data["intel"]["virustotal"]["clean"] is True


# ------------------------------------------------------------------
# 4. Empty API keys skip feeds
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_empty_api_keys_skip_feeds():
    with patch("app.services.enrichment.providers.settings") as mock_settings:
        mock_settings.threat_intel_circuit_breaker_threshold = 5
        mock_settings.threat_intel_circuit_breaker_cooldown = 300
        mock_settings.abuseipdb_daily_limit = 1000
        mock_settings.virustotal_minute_limit = 4
        mock_settings.threat_intel_cache_ttl = 86400
        mock_settings.abuseipdb_api_key = ""
        mock_settings.virustotal_api_key = ""

        provider = ThreatIntelProvider()
        result = await provider.enrich({"source_ip": "1.2.3.4"}, None)

    assert result.data["cached"] is False
    assert result.data["intel"] == {}


# ------------------------------------------------------------------
# 5. Merges multiple feed results
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_merges_multiple_feed_results():
    provider = ThreatIntelProvider()
    results = [
        FeedResult(provider="abuseipdb", is_malicious=False, confidence=0.3, raw_data={"score": 30}),
        FeedResult(provider="virustotal", is_malicious=True, confidence=0.8, raw_data={"detections": 5}),
    ]
    with patch.object(provider, "_call_feeds", new_callable=AsyncMock, return_value=results):
        result = await provider.enrich({"source_ip": "1.2.3.4"}, None)

    assert result.data["is_known_malicious"] is True  # any() → True
    assert result.data["intel"]["confidence"] == 0.8  # max()
    assert result.data["intel"]["abuseipdb"]["score"] == 30
    assert result.data["intel"]["virustotal"]["detections"] == 5
    assert result.data["cached"] is False
