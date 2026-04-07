import json
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.database import get_db
from app.models.response import EventCreate, EventORM, EventResponse
from app.services.audit_logger import AuditLogger
from app.services.playbook_engine import PlaybookEngine

router = APIRouter(prefix="/events", tags=["events"])


@router.post("", response_model=EventResponse, status_code=201)
async def ingest_event(event: EventCreate, db: AsyncSession = Depends(get_db)):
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
    orm.processed = True
    await db.commit()
    return EventResponse.model_validate(orm)


@router.get("", response_model=list[EventResponse])
async def list_events(event_type: str | None = None, processed: bool | None = None, db: AsyncSession = Depends(get_db)):
    query = select(EventORM).order_by(EventORM.created_at.desc())
    if event_type: query = query.where(EventORM.event_type == event_type)
    if processed is not None: query = query.where(EventORM.processed == processed)
    result = await db.execute(query)
    return [EventResponse.model_validate(e) for e in result.scalars().all()]
