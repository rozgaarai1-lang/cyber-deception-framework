from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.response import ApprovalRequestORM, ApprovalResponse, ApproveRequest, OverrideRequest, RejectRequest
from app.services.audit_logger import AuditLogger
from app.services.escalation import EscalationManager

router = APIRouter(prefix="/approvals", tags=["approvals"])


def _get_escalation(db: AsyncSession) -> EscalationManager:
    logger = AuditLogger(db, Path(settings.audit_log_file))
    return EscalationManager(db, logger)


@router.get("", response_model=list[ApprovalResponse])
async def list_approvals(status: str | None = None, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    query = select(ApprovalRequestORM).order_by(ApprovalRequestORM.created_at.desc())
    if status: query = query.where(ApprovalRequestORM.status == status)
    result = await db.execute(query)
    return [ApprovalResponse.model_validate(a) for a in result.scalars().all()]


@router.get("/{approval_id}", response_model=ApprovalResponse)
async def get_approval(approval_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    result = await db.execute(select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval_id))
    approval = result.scalar_one_or_none()
    if not approval: raise HTTPException(status_code=404, detail="Approval not found")
    return ApprovalResponse.model_validate(approval)


@router.post("/{approval_id}/approve", response_model=ApprovalResponse)
async def approve(approval_id: str, request: ApproveRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("responder"))):
    escalation = _get_escalation(db)
    try:
        result = await escalation.approve(approval_id, request.approver_id)
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
    return ApprovalResponse.model_validate(result)


@router.post("/{approval_id}/reject", response_model=ApprovalResponse)
async def reject(approval_id: str, request: RejectRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("responder"))):
    escalation = _get_escalation(db)
    try:
        result = await escalation.reject(approval_id, request.approver_id, request.reason)
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
    return ApprovalResponse.model_validate(result)


@router.post("/{approval_id}/override", response_model=ApprovalResponse)
async def override(approval_id: str, request: OverrideRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("commander"))):
    escalation = _get_escalation(db)
    try:
        result = await escalation.override(approval_id, request.commander_id, request.decision, request.reason)
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
    return ApprovalResponse.model_validate(result)
