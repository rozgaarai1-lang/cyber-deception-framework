"""Tests for CircuitBreaker, RateLimiter, and FeedResult."""

import time
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from app.services.enrichment.threat_feeds import CircuitBreaker, FeedResult, RateLimiter


# ---------------------------------------------------------------------------
# CircuitBreaker tests
# ---------------------------------------------------------------------------


class TestCircuitBreaker:
    def test_starts_closed(self):
        cb = CircuitBreaker(threshold=3, cooldown_seconds=60)
        assert cb.is_open("provider_a") is False

    def test_opens_after_threshold_failures(self):
        cb = CircuitBreaker(threshold=3, cooldown_seconds=60)
        for _ in range(3):
            cb.record_failure("provider_a")
        assert cb.is_open("provider_a") is True

    def test_stays_closed_below_threshold(self):
        cb = CircuitBreaker(threshold=3, cooldown_seconds=60)
        cb.record_failure("provider_a")
        cb.record_failure("provider_a")
        assert cb.is_open("provider_a") is False

    def test_resets_on_success(self):
        cb = CircuitBreaker(threshold=2, cooldown_seconds=60)
        cb.record_failure("provider_a")
        cb.record_failure("provider_a")
        assert cb.is_open("provider_a") is True
        cb.record_success("provider_a")
        assert cb.is_open("provider_a") is False

    def test_closes_after_cooldown(self):
        cb = CircuitBreaker(threshold=2, cooldown_seconds=0)
        cb.record_failure("provider_a")
        cb.record_failure("provider_a")
        # cooldown is 0 seconds, so it should already be closed
        assert cb.is_open("provider_a") is False

    def test_tracks_providers_independently(self):
        cb = CircuitBreaker(threshold=2, cooldown_seconds=60)
        cb.record_failure("provider_a")
        cb.record_failure("provider_a")
        assert cb.is_open("provider_a") is True
        assert cb.is_open("provider_b") is False


# ---------------------------------------------------------------------------
# RateLimiter tests
# ---------------------------------------------------------------------------


class TestRateLimiter:
    def test_allows_within_budget(self):
        rl = RateLimiter()
        rl.configure("p", daily_limit=10, minute_limit=5)
        assert rl.can_proceed("p") is True

    def test_blocks_daily_exceeded(self):
        rl = RateLimiter()
        rl.configure("p", daily_limit=2, minute_limit=100)
        rl.record("p")
        rl.record("p")
        assert rl.can_proceed("p") is False

    def test_blocks_minute_exceeded(self):
        rl = RateLimiter()
        rl.configure("p", daily_limit=100, minute_limit=2)
        rl.record("p")
        rl.record("p")
        assert rl.can_proceed("p") is False

    def test_tracks_providers_independently(self):
        rl = RateLimiter()
        rl.configure("a", daily_limit=1, minute_limit=1)
        rl.configure("b", daily_limit=10, minute_limit=10)
        rl.record("a")
        assert rl.can_proceed("a") is False
        assert rl.can_proceed("b") is True


# ---------------------------------------------------------------------------
# FeedResult tests
# ---------------------------------------------------------------------------


class TestFeedResult:
    def test_creation(self):
        result = FeedResult(
            provider="test",
            is_malicious=True,
            confidence=0.95,
            raw_data={"key": "value"},
        )
        assert result.provider == "test"
        assert result.is_malicious is True
        assert result.confidence == 0.95
        assert result.raw_data == {"key": "value"}
        assert isinstance(result.cached_at, datetime)
