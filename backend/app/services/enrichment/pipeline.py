"""Enrichment pipeline — orchestrates providers and persists results."""

import asyncio
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.services.enrichment.providers import (
    EnrichmentFragment,
    GeoIPProvider,
    HistoricalProvider,
    ThreatIntelProvider,
    TTPClassifier,
)


@dataclass
class EnrichmentResult:
    attacker_ip: str
    attacker_profile_id: str
    event: dict
    fragments: list[EnrichmentFragment]
    threat_score: float
    techniques: list[str]

    @property
    def severity_override(self) -> Optional[str]:
        if self.threat_score >= 0.8:
            return "critical"
        if self.threat_score >= 0.6:
            return "high"
        return None

    def to_dict(self) -> dict:
        return {
            "attacker_ip": self.attacker_ip,
            "attacker_profile_id": self.attacker_profile_id,
            "event": self.event,
            "fragments": [
                {"provider_name": f.provider_name, "data": f.data}
                for f in self.fragments
            ],
            "threat_score": self.threat_score,
            "techniques": self.techniques,
            "severity_override": self.severity_override,
        }


class EnrichmentPipeline:
    """Run all enrichment providers, merge results, persist profile & session."""

    def __init__(self, db_session: AsyncSession) -> None:
        self.db = db_session
        self.geoip = GeoIPProvider()
        self.historical = HistoricalProvider(db_session)
        self.threat_intel = ThreatIntelProvider()
        self.ttp_classifier = TTPClassifier()

    async def _get_or_create_profile(self, ip: str) -> AttackerProfileORM:
        result = await self.db.execute(
            select(AttackerProfileORM).where(
                AttackerProfileORM.ip_address == ip
            )
        )
        profile = result.scalar_one_or_none()
        if profile is not None:
            return profile

        now = datetime.now(timezone.utc)
        profile = AttackerProfileORM(
            id=str(uuid.uuid4()),
            ip_address=ip,
            first_seen=now,
            last_seen=now,
            total_events=0,
            threat_score=0.0,
            ttps="[]",
            known_threat_intel="{}",
            is_known_malicious=False,
            false_positive=False,
        )
        self.db.add(profile)
        await self.db.flush()
        return profile

    def _compute_threat_score(
        self,
        fragments: list[EnrichmentFragment],
        profile: AttackerProfileORM,
    ) -> float:
        score = 0.0

        frag_map = {f.provider_name: f.data for f in fragments}

        # Threat intel contribution (up to 0.35)
        ti = frag_map.get("threat_intel", {})
        if ti.get("is_known_malicious"):
            score += 0.35
        elif ti.get("cached"):
            score += 0.15

        # Historical activity (up to 0.25)
        hist = frag_map.get("historical", {})
        total_prior = hist.get("total_prior_events", 0)
        if total_prior > 50:
            score += 0.25
        elif total_prior > 10:
            score += 0.15
        elif total_prior > 0:
            score += 0.05

        # TTP sophistication (up to 0.25)
        ttp = frag_map.get("ttp_classifier", {})
        techniques = ttp.get("techniques", [])
        if len(techniques) > 3:
            score += 0.25
        elif len(techniques) > 1:
            score += 0.15
        elif len(techniques) > 0:
            score += 0.08

        # Honeypot spread (up to 0.15)
        prior_honeypots = hist.get("prior_honeypots", [])
        if len(prior_honeypots) > 3:
            score += 0.15
        elif len(prior_honeypots) > 1:
            score += 0.08
        elif len(prior_honeypots) > 0:
            score += 0.03

        return min(score, 1.0)

    async def _upsert_session(
        self,
        profile: AttackerProfileORM,
        event: dict,
        techniques: list[str],
    ) -> AttackerSessionORM:
        honeypot_id = event.get("honeypot_id", "unknown")
        event_id = event.get("event_id", str(uuid.uuid4()))
        now = datetime.now(timezone.utc)
        interaction_depth = event.get("interaction_depth", "shallow")

        session = AttackerSessionORM(
            id=str(uuid.uuid4()),
            attacker_id=profile.id,
            honeypot_id=honeypot_id,
            event_ids=json.dumps([event_id]),
            started_at=now,
            techniques_observed=json.dumps(techniques),
            interaction_depth=interaction_depth,
            deception_awareness_score=0.0,
        )
        self.db.add(session)
        await self.db.flush()
        return session

    async def enrich(self, event: dict) -> EnrichmentResult:
        src_ip = event.get("source_ip") or event.get("source", "0.0.0.0")

        # Upsert profile
        profile = await self._get_or_create_profile(src_ip)

        # Run all providers concurrently
        fragments = await asyncio.gather(
            self.geoip.enrich(event, profile),
            self.historical.enrich(event, profile),
            self.threat_intel.enrich(event, profile),
            self.ttp_classifier.enrich(event, profile),
        )
        fragments = list(fragments)

        # Extract techniques
        techniques: list[str] = []
        for frag in fragments:
            if frag.provider_name == "ttp_classifier":
                techniques = frag.data.get("techniques", [])

        # Compute threat score
        threat_score = self._compute_threat_score(fragments, profile)

        # ML-enhanced scoring
        from app.services.ml_client import ml_client

        # Anomaly detection on the event
        anomaly_result = await ml_client.predict_anomaly({
            "source_ip": src_ip,
            "event_type": event.get("event_type", ""),
            "severity": event.get("severity", "low"),
            "payload": event.get("payload", {}),
        })

        # Threat classification on the attacker profile
        existing_ttps = json.loads(profile.ttps) if profile.ttps else []
        threat_result = await ml_client.predict_threat({
            "ip": src_ip,
            "total_events": profile.total_events,
            "threat_score": threat_score,
            "ttps_count": len(existing_ttps),
            "is_known_malicious": profile.is_known_malicious,
        })

        # Boost threat score if ML detects anomaly or APT
        if anomaly_result.get("is_anomaly"):
            threat_score = min(threat_score + 0.15, 1.0)
        if threat_result.get("class") == "apt":
            threat_score = min(threat_score + 0.2, 1.0)
        elif threat_result.get("class") == "intermediate":
            threat_score = min(threat_score + 0.1, 1.0)

        # Add ML results to fragments
        fragments.append(EnrichmentFragment("ml_anomaly", anomaly_result))
        fragments.append(EnrichmentFragment("ml_threat", threat_result))

        # Update profile
        now = datetime.now(timezone.utc)
        profile.last_seen = now
        profile.total_events += 1
        profile.threat_score = threat_score

        # Merge TTPs
        existing_ttps = json.loads(profile.ttps) if profile.ttps else []
        merged_ttps = list(set(existing_ttps + techniques))
        profile.ttps = json.dumps(merged_ttps)

        # Update geo if available
        geo_frag = next(
            (f for f in fragments if f.provider_name == "geoip"), None
        )
        if geo_frag and geo_frag.data:
            profile.geo_country = geo_frag.data.get("country")
            profile.geo_city = geo_frag.data.get("city")
            profile.geo_asn = geo_frag.data.get("asn")

        # Create session
        session = await self._upsert_session(profile, event, techniques)

        await self.db.commit()

        from app.core.event_bus import event_bus
        try:
            await event_bus.publish("attackers", {"id": profile.id, "ip_address": src_ip, "threat_score": threat_score, "total_events": profile.total_events})
        except Exception:
            pass

        return EnrichmentResult(
            attacker_ip=src_ip,
            attacker_profile_id=profile.id,
            event=event,
            fragments=fragments,
            threat_score=threat_score,
            techniques=techniques,
        )
