import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.enrichment import (
    AcknowledgeRequest,
    AlertORM,
    AlertResponse,
    AttackerProfileORM,
    ResolveAlertRequest,
    SuppressRequest,
)

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertResponse])
async def list_alerts(
    status: str | None = None,
    severity: str | None = None,
    attacker_id: str | None = None,
    incident_id: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    query = select(AlertORM).order_by(AlertORM.created_at.desc())
    if status:
        query = query.where(AlertORM.status == status)
    if severity:
        query = query.where(AlertORM.severity == severity)
    if attacker_id:
        query = query.where(AlertORM.attacker_id == attacker_id)
    if incident_id:
        query = query.where(AlertORM.incident_id == incident_id)
    result = await db.execute(query)
    return [AlertResponse.model_validate(a) for a in result.scalars().all()]


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(alert_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    result = await db.execute(select(AlertORM).where(AlertORM.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/acknowledge", response_model=AlertResponse)
async def acknowledge_alert(
    alert_id: str, body: AcknowledgeRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("analyst")),
):
    result = await db.execute(select(AlertORM).where(AlertORM.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "acknowledged"
    alert.acknowledged_by = body.analyst_id
    alert.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/resolve", response_model=AlertResponse)
async def resolve_alert(
    alert_id: str, body: ResolveAlertRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("analyst")),
):
    result = await db.execute(select(AlertORM).where(AlertORM.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "resolved"
    alert.resolved_by = body.analyst_id
    alert.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/false-positive", response_model=AlertResponse)
async def mark_false_positive(
    alert_id: str, body: AcknowledgeRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("analyst")),
):
    result = await db.execute(select(AlertORM).where(AlertORM.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "false_positive"
    alert.resolved_by = body.analyst_id
    alert.updated_at = datetime.now(timezone.utc)
    if alert.attacker_id:
        attacker_result = await db.execute(
            select(AttackerProfileORM).where(AttackerProfileORM.id == alert.attacker_id)
        )
        attacker = attacker_result.scalar_one_or_none()
        if attacker:
            attacker.false_positive = True
    await db.commit()
    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/suppress", response_model=AlertResponse)
async def suppress_alert(
    alert_id: str, body: SuppressRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("analyst")),
):
    result = await db.execute(select(AlertORM).where(AlertORM.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "suppressed"
    alert.suppressed_until = datetime.now(timezone.utc) + timedelta(minutes=body.duration_minutes)
    alert.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return AlertResponse.model_validate(alert)
