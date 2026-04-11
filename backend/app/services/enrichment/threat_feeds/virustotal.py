"""VirusTotal threat intelligence feed."""

from __future__ import annotations

import httpx

from app.core.config import settings
from . import FeedResult


class VirusTotalFeed:
    """Queries the VirusTotal v3 API for IP and file hash reputation."""

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key = api_key or settings.virustotal_api_key

    @property
    def name(self) -> str:
        return "virustotal"

    def _parse_stats(self, stats: dict) -> tuple[bool, float]:
        malicious = stats.get("malicious", 0)
        total = sum(stats.values())
        if total == 0:
            return False, 0.0
        return malicious > 0, malicious / total

    async def lookup_ip(self, ip: str) -> FeedResult:
        async with httpx.AsyncClient(timeout=settings.threat_intel_timeout) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": self._api_key},
            )
            resp.raise_for_status()

        data = resp.json()["data"]
        stats = data["attributes"]["last_analysis_stats"]
        is_mal, conf = self._parse_stats(stats)
        return FeedResult(
            provider=self.name,
            is_malicious=is_mal,
            confidence=conf,
            raw_data=data,
        )

    async def lookup_hash(self, hash: str) -> FeedResult | None:
        async with httpx.AsyncClient(timeout=settings.threat_intel_timeout) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/files/{hash}",
                headers={"x-apikey": self._api_key},
            )
            if resp.status_code == 404:
                return None
            resp.raise_for_status()

        data = resp.json()["data"]
        stats = data["attributes"]["last_analysis_stats"]
        is_mal, conf = self._parse_stats(stats)
        return FeedResult(
            provider=self.name,
            is_malicious=is_mal,
            confidence=conf,
            raw_data=data,
        )
