from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import CurrentUser, require_role
from app.models.containment import (
    ContainmentDetailResponse, ContainmentRecordORM, ContainmentResponse,
    FirewallRuleORM, FirewallRuleResponse, ReleaseRequest,
    SinkholeEntryORM, SinkholeEntryResponse,
)
from app.models.database import get_db
from app.services.audit_logger import AuditLogger
from app.services.containment_manager import ContainmentManager
from app.services.iptables_manager import IptablesManager

router = APIRouter(prefix="/containment", tags=["containment"])


def _get_manager(db: AsyncSession) -> ContainmentManager:
    ipt = IptablesManager()
    logger = AuditLogger(db, Path(settings.audit_log_file))
    return ContainmentManager(db, ipt, logger)


@router.get("", response_model=list[ContainmentResponse])
async def list_containments(status: str | None = None, containment_type: str | None = None, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    query = select(ContainmentRecordORM).order_by(ContainmentRecordORM.created_at.desc())
    if status:
        query = query.where(ContainmentRecordORM.status == status)
    if containment_type:
        query = query.where(ContainmentRecordORM.containment_type == containment_type)
    result = await db.execute(query)
    return [ContainmentResponse.model_validate(r) for r in result.scalars().all()]


@router.get("/{containment_id}", response_model=ContainmentDetailResponse)
async def get_containment(containment_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    manager = _get_manager(db)
    detail = await manager.get_detail(containment_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Containment not found")
    return ContainmentDetailResponse(
        containment=ContainmentResponse.model_validate(detail["containment"]),
        firewall_rules=[FirewallRuleResponse.model_validate(r) for r in detail["firewall_rules"]],
        sinkhole_entries=[SinkholeEntryResponse.model_validate(e) for e in detail["sinkhole_entries"]],
    )


@router.post("/{containment_id}/release", response_model=ContainmentResponse)
async def release_containment(containment_id: str, request: ReleaseRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("responder"))):
    manager = _get_manager(db)
    try:
        record = await manager.release(containment_id, reason=request.reason)
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
    return ContainmentResponse.model_validate(record)


@router.post("/flush", status_code=200)
async def flush_all(db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("commander"))):
    manager = _get_manager(db)
    count = await manager.flush_all()
    return {"flushed": count, "status": "all containments released"}
