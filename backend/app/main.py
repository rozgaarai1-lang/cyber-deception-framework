import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from app.core.config import settings
from app.models.database import async_session_factory, init_db
from app.routers import health, honeypots, segments, suggestions
from app.routers import approvals, audit, events
from app.routers import playbooks_api
from app.services.audit_logger import AuditLogger
from app.services.escalation import EscalationManager
from app.services.playbook_engine import PlaybookEngine


async def _poll_events():
    from sqlalchemy import select
    from app.models.response import EventORM
    import json
    while True:
        try:
            async with async_session_factory() as db:
                result = await db.execute(select(EventORM).where(EventORM.processed == False))
                for event_orm in result.scalars().all():
                    event_dict = {"event_type": event_orm.event_type, "source": event_orm.source, "severity": event_orm.severity, "payload": json.loads(event_orm.payload)}
                    logger = AuditLogger(db, Path(settings.audit_log_file))
                    eng = PlaybookEngine(db, logger)
                    eng.load_playbooks()
                    await eng.process_event(event_dict)
                    event_orm.processed = True
                await db.commit()
        except Exception:
            pass
        await asyncio.sleep(settings.engine_poll_interval)


async def _check_approval_timeouts():
    while True:
        try:
            async with async_session_factory() as db:
                logger = AuditLogger(db, Path(settings.audit_log_file))
                escalation = EscalationManager(db, logger)
                await escalation.check_timeouts()
        except Exception:
            pass
        await asyncio.sleep(settings.approval_check_interval)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    poll_task = asyncio.create_task(_poll_events())
    timeout_task = asyncio.create_task(_check_approval_timeouts())
    yield
    poll_task.cancel()
    timeout_task.cancel()


app = FastAPI(
    title="Cyber Deception Framework",
    description="API for the Cyber Deception Framework",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(health.router, prefix="/api")
app.include_router(segments.router, prefix="/api")
app.include_router(honeypots.router, prefix="/api")
app.include_router(suggestions.router, prefix="/api")
app.include_router(events.router, prefix="/api")
app.include_router(approvals.router, prefix="/api")
app.include_router(playbooks_api.router, prefix="/api")
app.include_router(audit.router, prefix="/api")
