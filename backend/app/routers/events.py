import json
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select

from app.core.config import settings
from app.core.security import CurrentUser, require_role
from app.core.tenant_db import get_tenant_db
from app.models.response import EventCreate, EventORM, EventResponse
from app.services.audit_logger import AuditLogger
from app.services.playbook_engine import PlaybookEngine

router = APIRouter(prefix="/events", tags=["events"])


@router.post("", response_model=EventResponse, status_code=201)
async def ingest_event(event: EventCreate, db=Depends(get_tenant_db), _: CurrentUser = Depends(require_role("responder"))):
    orm = EventORM(
        id=str(uuid.uuid4()), event_type=event.event_type,
        source=event.source, severity=event.severity,
        payload=json.dumps(event.payload), processed=False,
    )
    db.add(orm)
    await db.commit()

    audit_file = Path(settings.audit_log_file)
    logger = AuditLogger(db, audit_file)
    engine = PlaybookEngine(db, logger)
    engine.load_playbooks()
    event_dict = {"event_type": event.event_type, "source": event.source, "severity": event.severity, "payload": event.payload}
    await engine.process_event(event_dict)

    # Enrichment pipeline
    from app.services.enrichment.pipeline import EnrichmentPipeline
    from app.services.correlation.engine import CorrelationEngine
    from app.services.alert_manager import AlertManager
    from app.services.siem.dispatch_router import DispatchRouter

    enrichment = EnrichmentPipeline(db)
    enriched = await enrichment.enrich(event_dict)

    correlation = CorrelationEngine(db)
    match = await correlation.evaluate(enriched)

    alert_mgr = AlertManager(db)
    alert = await alert_mgr.process(enriched, match)

    dispatch = DispatchRouter(db)
    await dispatch.dispatch(alert, None)

    # Adaptive campaign trigger — only for significant threats
    if enriched.threat_score >= 0.6:
        from app.services.campaign_templates import get_templates_for_rule
        from app.services.campaign_orchestrator import CampaignOrchestrator
        from app.services.credential_manager import CredentialManager

        camp_templates = get_templates_for_rule(match.rule_name)
        if camp_templates:
            camp_cred_mgr = CredentialManager(db)
            # Campaign orchestrator without Docker dependency for auto-trigger
            camp_orch = CampaignOrchestrator(db, None, camp_cred_mgr)
            if not await camp_orch.has_active_campaign(enriched.attacker_profile_id):
                try:
                    await camp_orch.launch(
                        attacker_id=enriched.attacker_profile_id,
                        incident_id=alert.incident_id,
                        template=camp_templates[0],
                        target_segments=[event.source.rsplit("-", 1)[0]] if "-" in event.source else ["default"],
                        trigger_type="correlation",
                    )
                except Exception:
                    pass

    # Track session depth dynamically
    from app.services.session_tracker import SessionTracker
    tracker = SessionTracker(db)
    honeypot_id = event.payload.get("honeypot_id", event.source)
    active_session = await tracker.get_active_session(enriched.attacker_profile_id, honeypot_id)
    if active_session:
        await tracker.update_session_depth(active_session.id, orm.id)

    from app.core.event_bus import event_bus
    try:
        await event_bus.publish("events", {"id": orm.id, "event_type": event.event_type, "source": event.source, "severity": event.severity})
        # Publish enrichment results to WebSocket channels
        await event_bus.publish("attackers", {
            "action": "updated",
            "attacker_id": enriched.attacker_profile_id,
            "ip": enriched.attacker_ip,
            "threat_score": enriched.threat_score,
        })
        await event_bus.publish("alerts", {
            "action": "created" if alert else "updated",
            "alert_id": alert.id,
            "title": alert.title,
            "severity": alert.severity,
            "attacker_id": alert.attacker_id,
        })
        if alert.incident_id:
            await event_bus.publish("incidents", {
                "action": "updated",
                "incident_id": alert.incident_id,
                "severity": alert.severity,
            })
        # Adaptive engagement
        from app.services.engagement_adapter import EngagementAdapter
        adapter = EngagementAdapter(db)
        engagement = await adapter.evaluate(enriched.attacker_profile_id)
        await event_bus.publish("attackers", {
            "action": "engagement_updated",
            "attacker_id": enriched.attacker_profile_id,
            "engagement": engagement,
        })
    except Exception:
        pass

    orm.processed = True
    await db.commit()
    return EventResponse.model_validate(orm)


@router.get("", response_model=list[EventResponse])
async def list_events(event_type: str | None = None, processed: bool | None = None, db=Depends(get_tenant_db), _: CurrentUser = Depends(require_role("viewer"))):
    query = select(EventORM).order_by(EventORM.created_at.desc())
    if event_type: query = query.where(EventORM.event_type == event_type)
    if processed is not None: query = query.where(EventORM.processed == processed)
    result = await db.execute(query)
    return [EventResponse.model_validate(e) for e in result.scalars().all()]
