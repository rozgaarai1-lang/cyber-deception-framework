import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.enrichment import (
    AcknowledgeRequest,
    AttackerNoteRequest,
    AttackerProfileORM,
    AttackerProfileResponse,
    AttackerSessionORM,
    AttackerSessionResponse,
)
from app.services.enrichment.providers import ThreatIntelProvider

router = APIRouter(prefix="/attackers", tags=["attackers"])


@router.get("", response_model=list[AttackerProfileResponse])
async def list_attackers(
    sort_by: str = "last_seen",
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    column = getattr(AttackerProfileORM, sort_by, AttackerProfileORM.last_seen)
    query = select(AttackerProfileORM).order_by(column.desc())
    result = await db.execute(query)
    return [AttackerProfileResponse.model_validate(a) for a in result.scalars().all()]


@router.get("/{attacker_id}", response_model=AttackerProfileResponse)
async def get_attacker(attacker_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    result = await db.execute(
        select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id)
    )
    attacker = result.scalar_one_or_none()
    if not attacker:
        raise HTTPException(status_code=404, detail="Attacker not found")
    return AttackerProfileResponse.model_validate(attacker)


@router.get("/{attacker_id}/sessions", response_model=list[AttackerSessionResponse])
async def list_attacker_sessions(attacker_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    # Verify attacker exists
    result = await db.execute(
        select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id)
    )
    if not result.scalar_one_or_none():
        raise HTTPException(status_code=404, detail="Attacker not found")

    sessions_result = await db.execute(
        select(AttackerSessionORM)
        .where(AttackerSessionORM.attacker_id == attacker_id)
        .order_by(AttackerSessionORM.started_at.desc())
    )
    return [AttackerSessionResponse.model_validate(s) for s in sessions_result.scalars().all()]


@router.post("/{attacker_id}/notes", response_model=AttackerProfileResponse)
async def add_attacker_note(
    attacker_id: str, body: AttackerNoteRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("analyst")),
):
    result = await db.execute(
        select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id)
    )
    attacker = result.scalar_one_or_none()
    if not attacker:
        raise HTTPException(status_code=404, detail="Attacker not found")
    existing = attacker.notes or ""
    entry = f"[{body.analyst_id}] {body.note}"
    attacker.notes = f"{existing}\n{entry}".strip()
    await db.commit()
    return AttackerProfileResponse.model_validate(attacker)


@router.post("/{attacker_id}/false-positive", response_model=AttackerProfileResponse)
async def mark_attacker_false_positive(
    attacker_id: str, body: AcknowledgeRequest, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("analyst")),
):
    result = await db.execute(
        select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id)
    )
    attacker = result.scalar_one_or_none()
    if not attacker:
        raise HTTPException(status_code=404, detail="Attacker not found")
    attacker.false_positive = True
    await db.commit()
    return AttackerProfileResponse.model_validate(attacker)


@router.post("/{attacker_id}/refresh-intel", response_model=AttackerProfileResponse)
async def refresh_intel(
    attacker_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("responder")),
):
    result = await db.execute(
        select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id)
    )
    attacker = result.scalar_one_or_none()
    if not attacker:
        raise HTTPException(status_code=404, detail="Attacker not found")

    provider = ThreatIntelProvider()
    event = {"source": attacker.ip_address, "event_type": "refresh", "severity": "low", "payload": {}}
    fragment = await provider.enrich(event, attacker)

    intel = fragment.data.get("intel", {})
    if intel:
        attacker.known_threat_intel = json.dumps(intel)
        attacker.is_known_malicious = fragment.data.get("is_known_malicious", False)
    await db.commit()
    return AttackerProfileResponse.model_validate(attacker)
