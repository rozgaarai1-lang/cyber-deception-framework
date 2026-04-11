from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.enrichment import (
    EscalateIncidentRequest,
    IncidentORM,
    IncidentResponse,
    ResolveIncidentRequest,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=list[IncidentResponse])
async def list_incidents(
    status: str | None = None,
    severity: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    query = select(IncidentORM).order_by(IncidentORM.created_at.desc())
    if status:
        query = query.where(IncidentORM.status == status)
    if severity:
        query = query.where(IncidentORM.severity == severity)
    result = await db.execute(query)
    return [IncidentResponse.model_validate(i) for i in result.scalars().all()]


@router.get("/{incident_id}", response_model=IncidentResponse)
async def get_incident(incident_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    result = await db.execute(select(IncidentORM).where(IncidentORM.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return IncidentResponse.model_validate(incident)


@router.post("/{incident_id}/escalate", response_model=IncidentResponse)
async def escalate_incident(
    incident_id: str, body: EscalateIncidentRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("responder")),
):
    result = await db.execute(select(IncidentORM).where(IncidentORM.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident.severity = body.new_severity
    incident.escalation_level = body.new_severity
    incident.assigned_to = body.analyst_id
    incident.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return IncidentResponse.model_validate(incident)


@router.post("/{incident_id}/resolve", response_model=IncidentResponse)
async def resolve_incident(
    incident_id: str, body: ResolveIncidentRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("analyst")),
):
    result = await db.execute(select(IncidentORM).where(IncidentORM.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident.status = "resolved"
    incident.resolution_notes = body.resolution_notes
    incident.assigned_to = body.analyst_id
    incident.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return IncidentResponse.model_validate(incident)
