"""AbuseIPDB threat intelligence feed."""

from __future__ import annotations

import httpx

from app.core.config import settings
from . import FeedResult


class AbuseIPDBFeed:
    """Queries the AbuseIPDB v2 API for IP reputation data."""

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key = api_key or settings.abuseipdb_api_key

    @property
    def name(self) -> str:
        return "abuseipdb"

    async def lookup_ip(self, ip: str) -> FeedResult:
        async with httpx.AsyncClient(timeout=settings.threat_intel_timeout) as client:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": self._api_key, "Accept": "application/json"},
            )
            resp.raise_for_status()

        data = resp.json()["data"]
        score = data["abuseConfidenceScore"]
        return FeedResult(
            provider=self.name,
            is_malicious=score >= 50,
            confidence=score / 100,
            raw_data=data,
        )

    async def lookup_hash(self, hash: str) -> FeedResult | None:
        return None
