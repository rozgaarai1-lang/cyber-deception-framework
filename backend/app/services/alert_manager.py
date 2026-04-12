"""Alert manager — deduplication, aggregation, incident grouping, and feedback loop."""

import hashlib
import json
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.enrichment import AlertORM, AttackerProfileORM, IncidentORM
from app.services.correlation.rules import CorrelationMatch
from app.services.enrichment.pipeline import EnrichmentResult

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class AlertManager:
    def __init__(self, db_session: AsyncSession) -> None:
        self.db = db_session

    # ------------------------------------------------------------------
    # Deduplication
    # ------------------------------------------------------------------

    def _compute_dedup_hash(self, attacker_ip: str, rule_name: str) -> str:
        now = datetime.now(timezone.utc)
        time_bucket = int(now.timestamp()) // settings.alert_dedup_window_seconds
        raw = f"{attacker_ip}:{rule_name}:{time_bucket}"
        return hashlib.sha256(raw.encode()).hexdigest()

    async def _find_existing_alert(self, dedup_hash: str) -> AlertORM | None:
        result = await self.db.execute(
            select(AlertORM).where(
                AlertORM.dedup_hash == dedup_hash,
                AlertORM.status.in_(["open", "acknowledged", "investigating", "suppressed"]),
            )
        )
        return result.scalar_one_or_none()

    # ------------------------------------------------------------------
    # Incident grouping
    # ------------------------------------------------------------------

    async def _get_or_create_incident(
        self,
        grouping_key: str,
        severity: str,
        alert_id: str,
    ) -> IncidentORM:
        # Search open/investigating incidents whose attacker_ids contain the grouping key
        result = await self.db.execute(
            select(IncidentORM).where(
                IncidentORM.status.in_(["open", "investigating"]),
            )
        )
        incidents = list(result.scalars().all())

        for inc in incidents:
            attacker_ids = json.loads(inc.attacker_ids) if inc.attacker_ids else []
            if grouping_key in attacker_ids:
                # Add alert to existing incident
                alert_ids = json.loads(inc.alert_ids) if inc.alert_ids else []
                if alert_id not in alert_ids:
                    alert_ids.append(alert_id)
                inc.alert_ids = json.dumps(alert_ids)
                inc.updated_at = datetime.now(timezone.utc)

                # Auto-escalation check
                if (
                    len(alert_ids) >= settings.alert_auto_escalation_threshold
                    and severity == "high"
                ):
                    inc.severity = "critical"
                    inc.escalation_level = "critical"
                    inc.auto_escalated = True

                return inc

        # Create new incident
        now = datetime.now(timezone.utc)
        incident = IncidentORM(
            id=str(uuid.uuid4()),
            title=f"Incident for {grouping_key}",
            severity=severity,
            status="open",
            alert_ids=json.dumps([alert_id]),
            attacker_ids=json.dumps([grouping_key]),
            escalation_level=severity,
            auto_escalated=False,
            created_at=now,
            updated_at=now,
        )
        self.db.add(incident)
        await self.db.flush()
        from app.core.event_bus import event_bus
        try:
            await event_bus.publish("incidents", {"id": incident.id, "title": incident.title, "severity": incident.severity, "status": incident.status})
        except Exception:
            pass
        return incident

    # ------------------------------------------------------------------
    # Main processing
    # ------------------------------------------------------------------

    async def process(
        self,
        enriched: EnrichmentResult,
        correlation: CorrelationMatch,
    ) -> AlertORM:
        severity = correlation.severity_override or enriched.event.get("severity", "medium")
        event_id = enriched.event.get("event_id", str(uuid.uuid4()))
        dedup_hash = self._compute_dedup_hash(enriched.attacker_ip, correlation.rule_name)

        existing = await self._find_existing_alert(dedup_hash)

        # --- Existing alert, suppressed ---
        if existing and existing.suppressed_until:
            now = datetime.now(timezone.utc)
            if existing.suppressed_until > now:
                return existing

        # --- Existing alert, not suppressed ---
        if existing:
            event_ids = json.loads(existing.source_event_ids) if existing.source_event_ids else []
            if event_id not in event_ids:
                event_ids.append(event_id)
            existing.source_event_ids = json.dumps(event_ids)

            # Bump severity if higher
            if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(existing.severity, 0):
                existing.severity = severity

            existing.updated_at = datetime.now(timezone.utc)
            await self.db.commit()
            from app.core.event_bus import event_bus
            try:
                await event_bus.publish("alerts", {"id": existing.id, "title": existing.title, "severity": existing.severity, "status": existing.status})
            except Exception:
                pass
            return existing

        # --- New alert ---
        now = datetime.now(timezone.utc)
        alert = AlertORM(
            id=str(uuid.uuid4()),
            title=f"Alert: {correlation.rule_name} from {enriched.attacker_ip}",
            severity=severity,
            status="open",
            source_event_ids=json.dumps([event_id]),
            attacker_id=enriched.attacker_profile_id,
            correlation_rule=correlation.rule_name,
            dedup_hash=dedup_hash,
            enrichment_data=json.dumps(enriched.to_dict()),
            created_at=now,
            updated_at=now,
        )
        self.db.add(alert)
        await self.db.flush()

        # Create or join incident
        incident = await self._get_or_create_incident(
            correlation.incident_grouping_key,
            severity,
            alert.id,
        )
        alert.incident_id = incident.id
        await self.db.commit()
        from app.core.event_bus import event_bus
        try:
            await event_bus.publish("alerts", {"id": alert.id, "title": alert.title, "severity": alert.severity, "status": alert.status})
        except Exception:
            pass
        return alert

    # ------------------------------------------------------------------
    # Feedback loop
    # ------------------------------------------------------------------

    async def mark_false_positive(
        self, alert_id: str, analyst_id: str
    ) -> AlertORM:
        result = await self.db.execute(
            select(AlertORM).where(AlertORM.id == alert_id)
        )
        alert = result.scalar_one()
        alert.status = "false_positive"
        alert.resolved_by = analyst_id

        if alert.attacker_id:
            prof_result = await self.db.execute(
                select(AttackerProfileORM).where(
                    AttackerProfileORM.id == alert.attacker_id
                )
            )
            profile = prof_result.scalar_one_or_none()
            if profile:
                profile.false_positive = True

        await self.db.commit()
        return alert
