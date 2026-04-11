import uuid
from datetime import datetime, timezone

import docker
import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import CurrentUser, require_role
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
async def generate_suggestions(db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("commander"))):
    from app.models.enrichment import AttackerProfileORM
    import json as json_mod

    result = await db.execute(select(SegmentORM))
    segments = result.scalars().all()
    if not segments:
        raise HTTPException(status_code=400, detail="No segments configured")

    # Query attacker profiles for TTP intelligence
    profiles_result = await db.execute(select(AttackerProfileORM))
    profiles = profiles_result.scalars().all()

    # Aggregate technique counts across all profiles
    technique_counts: dict[str, int] = {}
    total_attack_events = 0
    for profile in profiles:
        total_attack_events += profile.total_events or 0
        try:
            ttps = json_mod.loads(profile.ttps) if isinstance(profile.ttps, str) else profile.ttps
        except (json_mod.JSONDecodeError, TypeError):
            ttps = []
        for technique in ttps:
            technique_counts[technique] = technique_counts.get(technique, 0) + 1

    # Top 10 techniques sorted by frequency
    top_techniques = sorted(technique_counts.items(), key=lambda t: t[1], reverse=True)[:10]

    # Map techniques to recommended service types
    technique_to_service = {
        "T1110": "ssh",
        "T1078": "ssh",
        "T1021": "rdp",
        "T1046": "http",
        "T1190": "http",
        "T1210": "smb",
        "T1105": "ftp",
        "T1003": "ssh",
        "T1595": "http",
        "T1041": "ftp",
    }

    services_in_demand: list[str] = []
    seen_services: set[str] = set()
    for technique, _count in top_techniques:
        service = technique_to_service.get(technique)
        if service and service not in seen_services:
            seen_services.add(service)
            services_in_demand.append(service)

    segment_payloads = [
        {
            "segment_id": seg.id,
            "honeypot_count": 0,
            "production_host_count": 100,
            "honeypot_coverage": 0.0,
            "attack_volume_24h": total_attack_events,
            "services_exposed": ["ssh", "http", "smb"],
            "top_attack_techniques": [t[0] for t in top_techniques],
            "services_in_demand": services_in_demand,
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
    _: CurrentUser = Depends(require_role("viewer")),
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
    _: CurrentUser = Depends(require_role("responder")),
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
    _: CurrentUser = Depends(require_role("responder")),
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
