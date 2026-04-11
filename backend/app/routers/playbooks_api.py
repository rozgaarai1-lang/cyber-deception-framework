from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.response import AuditLogORM, AuditEntryResponse
from app.services.playbook_engine import PlaybookEngine
from app.services.audit_logger import AuditLogger

router = APIRouter(prefix="/playbooks", tags=["playbooks"])


def _get_engine(db: AsyncSession) -> PlaybookEngine:
    logger = AuditLogger(db, Path(settings.audit_log_file))
    engine = PlaybookEngine(db, logger)
    engine.load_playbooks()
    return engine


@router.get("")
async def list_playbooks(db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    engine = _get_engine(db)
    return [{"id": pb_id, "name": pb.get("name", ""), "description": pb.get("description", ""), "enabled": pb.get("enabled", True), "trigger_event_type": pb.get("trigger", {}).get("event_type", ""), "action_count": len(pb.get("actions", []))} for pb_id, pb in engine.playbooks.items()]


@router.get("/{playbook_id}")
async def get_playbook(playbook_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    engine = _get_engine(db)
    pb = engine.playbooks.get(playbook_id)
    if not pb: raise HTTPException(status_code=404, detail="Playbook not found")
    result = await db.execute(select(AuditLogORM).where(AuditLogORM.playbook_id == playbook_id).order_by(AuditLogORM.timestamp.desc()).limit(20))
    history = [AuditEntryResponse.model_validate(e) for e in result.scalars().all()]
    return {"playbook": pb, "recent_executions": [h.model_dump() for h in history]}


@router.post("/{playbook_id}/enable")
async def enable_playbook(playbook_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("commander"))):
    engine = _get_engine(db)
    if playbook_id not in engine.playbooks: raise HTTPException(status_code=404, detail="Playbook not found")
    engine.playbooks[playbook_id]["enabled"] = True
    return {"id": playbook_id, "enabled": True}


@router.post("/{playbook_id}/disable")
async def disable_playbook(playbook_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("commander"))):
    engine = _get_engine(db)
    if playbook_id not in engine.playbooks: raise HTTPException(status_code=404, detail="Playbook not found")
    engine.playbooks[playbook_id]["enabled"] = False
    return {"id": playbook_id, "enabled": False}
