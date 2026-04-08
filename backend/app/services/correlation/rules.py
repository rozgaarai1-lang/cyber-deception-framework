"""Correlation rules for detecting multi-event attack patterns."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrichment import AlertORM, AttackerSessionORM
from app.services.enrichment.pipeline import EnrichmentResult


@dataclass
class CorrelationMatch:
    rule_name: str
    matched_event_ids: list[str]
    severity_override: str | None
    incident_grouping_key: str


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


# ---------------------------------------------------------------------------
# Rule 1: MultiHoneypotRule
# ---------------------------------------------------------------------------

class MultiHoneypotRule:
    """Triggers when an attacker hits 2+ unique honeypots within 1 hour."""

    name = "multi_honeypot"

    def __init__(self, db_session: AsyncSession) -> None:
        self.db = db_session

    async def matches(
        self,
        enriched: EnrichmentResult,
        recent_alerts: list[AlertORM],
    ) -> CorrelationMatch | None:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        result = await self.db.execute(
            select(AttackerSessionORM).where(
                AttackerSessionORM.attacker_id == enriched.attacker_profile_id,
                AttackerSessionORM.started_at >= cutoff,
            )
        )
        sessions = list(result.scalars().all())
        unique_honeypots = {s.honeypot_id for s in sessions}

        if len(unique_honeypots) >= 2:
            event_id = enriched.event.get("event_id", str(uuid.uuid4()))
            return CorrelationMatch(
                rule_name=self.name,
                matched_event_ids=[event_id],
                severity_override="high",
                incident_grouping_key=enriched.attacker_profile_id,
            )
        return None


# ---------------------------------------------------------------------------
# Rule 2: RapidEscalationRule
# ---------------------------------------------------------------------------

class RapidEscalationRule:
    """Triggers when probe/shallow AND deep/persistent depths both appear within 15 min."""

    name = "rapid_escalation"

    def __init__(self, db_session: AsyncSession) -> None:
        self.db = db_session

    async def matches(
        self,
        enriched: EnrichmentResult,
        recent_alerts: list[AlertORM],
    ) -> CorrelationMatch | None:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)
        result = await self.db.execute(
            select(AttackerSessionORM).where(
                AttackerSessionORM.attacker_id == enriched.attacker_profile_id,
                AttackerSessionORM.started_at >= cutoff,
            )
        )
        sessions = list(result.scalars().all())
        depths = {s.interaction_depth for s in sessions}

        shallow_set = {"probe", "shallow"}
        deep_set = {"deep", "persistent"}

        has_shallow = bool(depths & shallow_set)
        has_deep = bool(depths & deep_set)

        if has_shallow and has_deep:
            event_id = enriched.event.get("event_id", str(uuid.uuid4()))
            return CorrelationMatch(
                rule_name=self.name,
                matched_event_ids=[event_id],
                severity_override="high",
                incident_grouping_key=enriched.attacker_profile_id,
            )
        return None


# ---------------------------------------------------------------------------
# Rule 3: KnownThreatActorRule
# ---------------------------------------------------------------------------

class KnownThreatActorRule:
    """Triggers when threat intel indicates a known malicious actor."""

    name = "known_threat_actor"

    async def matches(
        self,
        enriched: EnrichmentResult,
        recent_alerts: list[AlertORM],
    ) -> CorrelationMatch | None:
        frag_map = {f.provider_name: f.data for f in enriched.fragments}
        threat_intel = frag_map.get("threat_intel", {})

        if threat_intel.get("is_known_malicious"):
            event_id = enriched.event.get("event_id", str(uuid.uuid4()))
            return CorrelationMatch(
                rule_name=self.name,
                matched_event_ids=[event_id],
                severity_override="high",
                incident_grouping_key=enriched.attacker_profile_id,
            )
        return None


# ---------------------------------------------------------------------------
# Rule 4: LateralMovementRule
# ---------------------------------------------------------------------------

class LateralMovementRule:
    """Triggers on lateral_movement events spanning 2+ segments."""

    name = "lateral_movement"

    async def matches(
        self,
        enriched: EnrichmentResult,
        recent_alerts: list[AlertORM],
    ) -> CorrelationMatch | None:
        event = enriched.event
        if event.get("event_type") != "lateral_movement":
            return None

        payload = event.get("payload", {})
        segments = payload.get("segments", [])
        if len(segments) >= 2:
            event_id = event.get("event_id", str(uuid.uuid4()))
            return CorrelationMatch(
                rule_name=self.name,
                matched_event_ids=[event_id],
                severity_override="critical",
                incident_grouping_key=enriched.attacker_profile_id,
            )
        return None


# ---------------------------------------------------------------------------
# Rule 5: DeceptionAwareRule
# ---------------------------------------------------------------------------

class DeceptionAwareRule:
    """Triggers when attacker shows signs of deception awareness."""

    name = "deception_aware"

    async def matches(
        self,
        enriched: EnrichmentResult,
        recent_alerts: list[AlertORM],
    ) -> CorrelationMatch | None:
        has_awareness = "deception:awareness-indicator" in enriched.techniques
        if has_awareness and enriched.threat_score >= 0.7:
            event_id = enriched.event.get("event_id", str(uuid.uuid4()))
            return CorrelationMatch(
                rule_name=self.name,
                matched_event_ids=[event_id],
                severity_override="high",
                incident_grouping_key=enriched.attacker_profile_id,
            )
        return None
