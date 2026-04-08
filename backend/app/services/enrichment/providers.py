"""Enrichment providers for attacker profiling and threat intelligence."""

import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrichment import AttackerProfileORM, AttackerSessionORM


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
    """Return cached threat-intel data from the attacker profile."""

    name = "threat_intel"

    async def enrich(
        self, event: dict, profile: Optional[AttackerProfileORM] = None
    ) -> EnrichmentFragment:
        if profile is None:
            return EnrichmentFragment(
                provider_name=self.name,
                data={"cached": False, "is_known_malicious": False, "intel": {}},
            )

        intel_raw = profile.known_threat_intel or "{}"
        intel = json.loads(intel_raw) if isinstance(intel_raw, str) else intel_raw

        if intel:
            return EnrichmentFragment(
                provider_name=self.name,
                data={
                    "cached": True,
                    "is_known_malicious": profile.is_known_malicious,
                    "intel": intel,
                },
            )

        return EnrichmentFragment(
            provider_name=self.name,
            data={"cached": False, "is_known_malicious": False, "intel": {}},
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
