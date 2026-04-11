"""Threat intelligence feed integration utilities."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol, runtime_checkable


@dataclass
class FeedResult:
    """Result from a threat intelligence feed lookup."""

    provider: str
    is_malicious: bool
    confidence: float  # 0.0 – 1.0
    raw_data: dict
    cached_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@runtime_checkable
class ThreatIntelFeed(Protocol):
    """Protocol that all threat intel feed implementations must satisfy."""

    @property
    def name(self) -> str: ...

    async def lookup_ip(self, ip: str) -> FeedResult: ...

    async def lookup_hash(self, hash: str) -> FeedResult | None: ...


# ---------------------------------------------------------------------------
# Circuit Breaker
# ---------------------------------------------------------------------------

class CircuitBreaker:
    """Per-provider circuit breaker that opens after *threshold* consecutive
    failures and re-closes after *cooldown_seconds* have elapsed."""

    def __init__(self, threshold: int = 5, cooldown_seconds: int = 300) -> None:
        self.threshold = threshold
        self.cooldown_seconds = cooldown_seconds
        self._failures: dict[str, int] = {}
        self._last_failure: dict[str, float] = {}

    def is_open(self, provider: str) -> bool:
        failures = self._failures.get(provider, 0)
        if failures < self.threshold:
            return False
        last = self._last_failure.get(provider, 0.0)
        if time.monotonic() - last >= self.cooldown_seconds:
            return False
        return True

    def record_failure(self, provider: str) -> None:
        self._failures[provider] = self._failures.get(provider, 0) + 1
        self._last_failure[provider] = time.monotonic()

    def record_success(self, provider: str) -> None:
        self._failures[provider] = 0


# ---------------------------------------------------------------------------
# Rate Limiter
# ---------------------------------------------------------------------------

class RateLimiter:
    """Token-bucket-style rate limiter with per-provider daily and per-minute
    budgets.  Windows auto-reset when their period elapses."""

    def __init__(self) -> None:
        self._daily_limit: dict[str, int] = {}
        self._minute_limit: dict[str, int] = {}
        self._daily_count: dict[str, int] = {}
        self._minute_count: dict[str, int] = {}
        self._daily_reset: dict[str, float] = {}
        self._minute_reset: dict[str, float] = {}

    def configure(self, provider: str, daily_limit: int, minute_limit: int) -> None:
        self._daily_limit[provider] = daily_limit
        self._minute_limit[provider] = minute_limit
        now = time.monotonic()
        self._daily_count[provider] = 0
        self._minute_count[provider] = 0
        self._daily_reset[provider] = now + 86400
        self._minute_reset[provider] = now + 60

    def _maybe_reset(self, provider: str) -> None:
        now = time.monotonic()
        if provider in self._daily_reset and now >= self._daily_reset[provider]:
            self._daily_count[provider] = 0
            self._daily_reset[provider] = now + 86400
        if provider in self._minute_reset and now >= self._minute_reset[provider]:
            self._minute_count[provider] = 0
            self._minute_reset[provider] = now + 60

    def can_proceed(self, provider: str) -> bool:
        if provider not in self._daily_limit:
            return True
        self._maybe_reset(provider)
        if self._daily_count.get(provider, 0) >= self._daily_limit[provider]:
            return False
        if self._minute_count.get(provider, 0) >= self._minute_limit[provider]:
            return False
        return True

    def record(self, provider: str) -> None:
        self._maybe_reset(provider)
        self._daily_count[provider] = self._daily_count.get(provider, 0) + 1
        self._minute_count[provider] = self._minute_count.get(provider, 0) + 1
