"""Enrichment providers for attacker profiling and threat intelligence."""

import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.services.enrichment.threat_feeds import CircuitBreaker, FeedResult, RateLimiter


@dataclass
class EnrichmentFragment:
    provider_name: str
    data: dict


# ---------------------------------------------------------------------------
# MITRE ATT&CK TTP mapping
# ---------------------------------------------------------------------------

TTP_MAPPING: dict[str, str] = {
    "ssh_brute_force": "T1110",
    "port_scan": "T1046",
    "lateral_movement": "T1021",
    "honeypot_interaction": "T1595",
    "credential_stuffing": "T1110.004",
    "privilege_escalation": "T1548",
    "data_exfiltration": "T1041",
    "command_and_control": "T1071",
    "dns_tunneling": "T1572",
    "web_exploit": "T1190",
}


class GeoIPProvider:
    """Classify IPs into private/public with stub geo data."""

    name = "geoip"

    async def enrich(
        self, event: dict, profile: Optional[AttackerProfileORM] = None
    ) -> EnrichmentFragment:
        src_ip: str = event.get("source_ip", "")
        if not src_ip:
            return EnrichmentFragment(provider_name=self.name, data={})

        try:
            addr = ipaddress.ip_address(src_ip)
        except ValueError:
            return EnrichmentFragment(provider_name=self.name, data={})

        if addr.is_private:
            return EnrichmentFragment(
                provider_name=self.name,
                data={
                    "country": None,
                    "city": None,
                    "asn": None,
                    "is_private": True,
                },
            )

        return EnrichmentFragment(
            provider_name=self.name,
            data={
                "country": "unknown",
                "city": "unknown",
                "asn": "unknown",
                "is_private": False,
            },
        )


class HistoricalProvider:
    """Query DB for prior attacker activity."""

    name = "historical"

    def __init__(self, db_session: AsyncSession) -> None:
        self.db = db_session

    async def enrich(
        self, event: dict, profile: Optional[AttackerProfileORM] = None
    ) -> EnrichmentFragment:
        src_ip = event.get("source_ip", "")
        if not src_ip:
            return EnrichmentFragment(
                provider_name=self.name,
                data={
                    "total_prior_events": 0,
                    "prior_honeypots": [],
                    "known_ttps": [],
                    "first_seen": None,
                    "days_active": 0,
                },
            )

        result = await self.db.execute(
            select(AttackerProfileORM).where(
                AttackerProfileORM.ip_address == src_ip
            )
        )
        existing = result.scalar_one_or_none()

        if existing is None:
            return EnrichmentFragment(
                provider_name=self.name,
                data={
                    "total_prior_events": 0,
                    "prior_honeypots": [],
                    "known_ttps": [],
                    "first_seen": None,
                    "days_active": 0,
                },
            )

        # Gather sessions
        sess_result = await self.db.execute(
            select(AttackerSessionORM).where(
                AttackerSessionORM.attacker_id == existing.id
            )
        )
        sessions = list(sess_result.scalars().all())

        prior_honeypots = list({s.honeypot_id for s in sessions})
        known_ttps_raw = json.loads(existing.ttps) if existing.ttps else []
        known_ttps = known_ttps_raw if isinstance(known_ttps_raw, list) else []

        first_seen_str = (
            existing.first_seen.isoformat() if existing.first_seen else None
        )
        days_active = 0
        if existing.first_seen and existing.last_seen:
            delta = existing.last_seen - existing.first_seen
            days_active = max(delta.days, 0)

        return EnrichmentFragment(
            provider_name=self.name,
            data={
                "total_prior_events": existing.total_events,
                "prior_honeypots": prior_honeypots,
                "known_ttps": known_ttps,
                "first_seen": first_seen_str,
                "days_active": days_active,
            },
        )


class ThreatIntelProvider:
    """Query external threat-intel feeds with caching, circuit breaking, and
    rate limiting.  Falls back to cached profile data when feeds are unavailable."""

    name = "threat_intel"

    def __init__(self) -> None:
        self._circuit_breaker = CircuitBreaker(
            threshold=settings.threat_intel_circuit_breaker_threshold,
            cooldown_seconds=settings.threat_intel_circuit_breaker_cooldown,
        )
        self._rate_limiter = RateLimiter()
        self._rate_limiter.configure(
            "abuseipdb",
            daily_limit=settings.abuseipdb_daily_limit,
            minute_limit=settings.abuseipdb_daily_limit,  # no per-minute cap for abuseipdb
        )
        self._rate_limiter.configure(
            "virustotal",
            daily_limit=settings.virustotal_minute_limit * 60 * 24,  # generous daily
            minute_limit=settings.virustotal_minute_limit,
        )

    # ------------------------------------------------------------------

    @staticmethod
    def _is_cache_fresh(intel: dict) -> bool:
        cached_at_str = intel.get("cached_at")
        if not cached_at_str:
            return False
        try:
            cached_at = datetime.fromisoformat(cached_at_str)
        except (TypeError, ValueError):
            return False
        age = (datetime.now(timezone.utc) - cached_at).total_seconds()
        return age < settings.threat_intel_cache_ttl

    # ------------------------------------------------------------------

    async def _call_feeds(self, ip: str) -> list[FeedResult]:
        from app.services.enrichment.threat_feeds.abuseipdb import AbuseIPDBFeed
        from app.services.enrichment.threat_feeds.virustotal import VirusTotalFeed

        feeds = []
        if settings.abuseipdb_api_key:
            feeds.append(AbuseIPDBFeed(settings.abuseipdb_api_key))
        if settings.virustotal_api_key:
            feeds.append(VirusTotalFeed(settings.virustotal_api_key))

        results: list[FeedResult] = []
        for feed in feeds:
            provider_name = feed.name
            if self._circuit_breaker.is_open(provider_name):
                continue
            if not self._rate_limiter.can_proceed(provider_name):
                continue
            try:
                result = await feed.lookup_ip(ip)
                self._circuit_breaker.record_success(provider_name)
                self._rate_limiter.record(provider_name)
                results.append(result)
            except Exception:
                self._circuit_breaker.record_failure(provider_name)
        return results

    # ------------------------------------------------------------------

    async def enrich(
        self, event: dict, profile: Optional[AttackerProfileORM] = None
    ) -> EnrichmentFragment:
        # Check cached intel on the profile first
        if profile is not None:
            intel_raw = profile.known_threat_intel or "{}"
            intel = json.loads(intel_raw) if isinstance(intel_raw, str) else intel_raw
            if intel and self._is_cache_fresh(intel):
                return EnrichmentFragment(
                    provider_name=self.name,
                    data={
                        "cached": True,
                        "is_known_malicious": profile.is_known_malicious,
                        "intel": intel,
                    },
                )

        # Call live feeds
        src_ip = event.get("source_ip", "")
        if not src_ip:
            return EnrichmentFragment(
                provider_name=self.name,
                data={"cached": False, "is_known_malicious": False, "intel": {}},
            )

        results = await self._call_feeds(src_ip)

        if not results:
            return EnrichmentFragment(
                provider_name=self.name,
                data={"cached": False, "is_known_malicious": False, "intel": {}},
            )

        # Merge results
        is_malicious = any(r.is_malicious for r in results)
        confidence = max(r.confidence for r in results)
        merged_intel: dict = {}
        for r in results:
            merged_intel[r.provider] = r.raw_data
        merged_intel["cached_at"] = datetime.now(timezone.utc).isoformat()
        merged_intel["is_malicious"] = is_malicious
        merged_intel["confidence"] = confidence

        return EnrichmentFragment(
            provider_name=self.name,
            data={
                "cached": False,
                "is_known_malicious": is_malicious,
                "intel": merged_intel,
            },
        )


class TTPClassifier:
    """Map event types to MITRE ATT&CK technique IDs."""

    name = "ttp_classifier"

    async def enrich(
        self, event: dict, profile: Optional[AttackerProfileORM] = None
    ) -> EnrichmentFragment:
        event_type = event.get("event_type", "")
        techniques: list[str] = []

        if event_type in TTP_MAPPING:
            techniques.append(TTP_MAPPING[event_type])

        # Deception-specific techniques
        interaction_depth = event.get("interaction_depth", "shallow")
        if interaction_depth in ("deep",):
            techniques.append("deception:interaction-depth")

        session_duration = event.get("session_duration", 0)
        if session_duration > 300 and interaction_depth in ("deep",):
            techniques.append("deception:awareness-indicator")

        return EnrichmentFragment(
            provider_name=self.name, data={"techniques": techniques}
        )
