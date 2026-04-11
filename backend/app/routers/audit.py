from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.response import AuditEntryResponse, AuditLogORM, ChainVerificationResponse
from app.services.audit_logger import AuditLogger

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=list[AuditEntryResponse])
async def query_audit(playbook_id: str | None = None, action_type: str | None = None, from_time: datetime | None = Query(None, alias="from"), to_time: datetime | None = Query(None, alias="to"), limit: int = 100, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    query = select(AuditLogORM).order_by(AuditLogORM.timestamp.desc()).limit(limit)
    if playbook_id: query = query.where(AuditLogORM.playbook_id == playbook_id)
    if action_type: query = query.where(AuditLogORM.action_type == action_type)
    if from_time: query = query.where(AuditLogORM.timestamp >= from_time)
    if to_time: query = query.where(AuditLogORM.timestamp <= to_time)
    result = await db.execute(query)
    return [AuditEntryResponse.model_validate(e) for e in result.scalars().all()]


@router.get("/verify", response_model=ChainVerificationResponse)
async def verify_chain(db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    logger = AuditLogger(db, Path(settings.audit_log_file))
    result = await logger.verify()
    return ChainVerificationResponse(**result)
