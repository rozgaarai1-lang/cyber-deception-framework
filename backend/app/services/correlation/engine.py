"""Correlation engine — evaluates enriched events against all rules."""

from __future__ import annotations

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrichment import AlertORM
from app.services.correlation.rules import (
    CorrelationMatch,
    DeceptionAwareRule,
    KnownThreatActorRule,
    LateralMovementRule,
    MultiHoneypotRule,
    RapidEscalationRule,
    SEVERITY_RANK,
)
from app.services.enrichment.pipeline import EnrichmentResult


class CorrelationEngine:
    """Run all correlation rules and return the highest-severity match."""

    def __init__(self, db_session: AsyncSession) -> None:
        self.db = db_session
        self.rules = [
            MultiHoneypotRule(db_session),
            RapidEscalationRule(db_session),
            KnownThreatActorRule(),
            LateralMovementRule(),
            DeceptionAwareRule(),
        ]

    async def evaluate(
        self,
        enriched: EnrichmentResult,
        recent_alerts: list[AlertORM] | None = None,
    ) -> CorrelationMatch:
        if recent_alerts is None:
            recent_alerts = []

        matches: list[CorrelationMatch] = []
        for rule in self.rules:
            match = await rule.matches(enriched, recent_alerts)
            if match is not None:
                matches.append(match)

        if not matches:
            event_id = enriched.event.get("event_id", str(uuid.uuid4()))
            return CorrelationMatch(
                rule_name="default",
                matched_event_ids=[event_id],
                severity_override=None,
                incident_grouping_key=enriched.attacker_profile_id,
            )

        # Return highest severity match
        matches.sort(
            key=lambda m: SEVERITY_RANK.get(m.severity_override or "low", 0),
            reverse=True,
        )
        return matches[0]
