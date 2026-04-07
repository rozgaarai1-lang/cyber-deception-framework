import uuid
from datetime import datetime, timezone

import docker
import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.database import get_db
from app.models.honeypot import (
    DeploymentSuggestionORM,
    HoneypotResponse,
    SegmentORM,
    SuggestionResponse,
)
from app.services.honeypot_manager import HoneypotManager

router = APIRouter(prefix="/suggestions", tags=["suggestions"])


def get_docker_client() -> docker.DockerClient:
    return docker.from_env()


@router.post("/generate", response_model=list[SuggestionResponse], status_code=201)
async def generate_suggestions(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SegmentORM))
    segments = result.scalars().all()
    if not segments:
        raise HTTPException(status_code=400, detail="No segments configured")

    segment_payloads = [
        {
            "segment_id": seg.id,
            "honeypot_count": 0,
            "production_host_count": 100,
            "honeypot_coverage": 0.0,
            "attack_volume_24h": 0,
            "services_exposed": ["ssh", "http", "smb"],
        }
        for seg in segments
    ]

    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{settings.ml_service_url}/predict/recommend",
                json=segment_payloads,
                timeout=30.0,
            )
            response.raise_for_status()
            recommendations = response.json()
    except httpx.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"ML service error: {str(e)}")

    suggestions = []
    for rec in recommendations[:10]:
        suggestion = DeploymentSuggestionORM(
            id=str(uuid.uuid4()),
            segment_id=rec["segment_id"],
            service_type=rec["service_type"],
            priority_score=rec["priority_score"],
            rationale=rec["rationale"],
            status="pending",
        )
        db.add(suggestion)
        suggestions.append(suggestion)

    await db.commit()
    return [SuggestionResponse.model_validate(s) for s in suggestions]


@router.get("", response_model=list[SuggestionResponse])
async def list_suggestions(
    status: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(DeploymentSuggestionORM)
    if status:
        query = query.where(DeploymentSuggestionORM.status == status)
    result = await db.execute(query)
    return [SuggestionResponse.model_validate(s) for s in result.scalars().all()]


@router.post("/{suggestion_id}/approve", response_model=dict)
async def approve_suggestion(
    suggestion_id: str,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
):
    result = await db.execute(
        select(DeploymentSuggestionORM).where(DeploymentSuggestionORM.id == suggestion_id)
    )
    suggestion = result.scalar_one_or_none()
    if not suggestion:
        raise HTTPException(status_code=404, detail="Suggestion not found")
    if suggestion.status != "pending":
        raise HTTPException(status_code=409, detail=f"Suggestion is already {suggestion.status}")

    suggestion.status = "approved"
    suggestion.reviewed_at = datetime.now(timezone.utc)

    hm = HoneypotManager(docker_client, db)
    try:
        honeypot = await hm.deploy(suggestion.segment_id, suggestion.service_type)
        suggestion.status = "deployed"
    except ValueError as e:
        suggestion.status = "approved"
        await db.commit()
        raise HTTPException(status_code=400, detail=f"Deploy failed: {str(e)}")

    await db.commit()
    return {
        "suggestion": SuggestionResponse.model_validate(suggestion).model_dump(),
        "honeypot": HoneypotResponse.model_validate(honeypot).model_dump(),
    }


@router.post("/{suggestion_id}/reject", response_model=SuggestionResponse)
async def reject_suggestion(
    suggestion_id: str,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(DeploymentSuggestionORM).where(DeploymentSuggestionORM.id == suggestion_id)
    )
    suggestion = result.scalar_one_or_none()
    if not suggestion:
        raise HTTPException(status_code=404, detail="Suggestion not found")
    if suggestion.status != "pending":
        raise HTTPException(status_code=409, detail=f"Suggestion is already {suggestion.status}")

    suggestion.status = "rejected"
    suggestion.reviewed_at = datetime.now(timezone.utc)
    await db.commit()
    return SuggestionResponse.model_validate(suggestion)
