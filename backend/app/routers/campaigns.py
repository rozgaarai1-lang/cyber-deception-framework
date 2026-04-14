"""Campaigns API — lifecycle management for deception campaigns."""

from datetime import datetime, timezone
from unittest.mock import AsyncMock

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.campaign import (
    CampaignCreate,
    CampaignPauseRequest,
    CampaignResponse,
    CampaignTeardownRequest,
    DeceptionCampaignORM,
)
from app.models.database import get_db
from app.services.campaign_orchestrator import CampaignOrchestrator
from app.services.campaign_templates import get_template, list_templates
from app.services.credential_manager import CredentialManager

router = APIRouter(prefix="/campaigns", tags=["campaigns"])


@router.get("", response_model=list[CampaignResponse])
async def list_campaigns(
    status: str | None = None,
    attacker_id: str | None = None,
    incident_id: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(DeceptionCampaignORM).order_by(DeceptionCampaignORM.created_at.desc())
    if status:
        query = query.where(DeceptionCampaignORM.status == status)
    if attacker_id:
        query = query.where(DeceptionCampaignORM.attacker_id == attacker_id)
    if incident_id:
        query = query.where(DeceptionCampaignORM.incident_id == incident_id)
    result = await db.execute(query)
    return [CampaignResponse.model_validate(c) for c in result.scalars().all()]


@router.get("/templates")
async def get_templates():
    return list_templates()


@router.get("/{campaign_id}", response_model=CampaignResponse)
async def get_campaign(campaign_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
    )
    campaign = result.scalar_one_or_none()
    if campaign is None:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return CampaignResponse.model_validate(campaign)


@router.post("", response_model=CampaignResponse, status_code=201)
async def create_campaign(body: CampaignCreate, db: AsyncSession = Depends(get_db)):
    template = get_template(body.template_id)
    if template is None:
        raise HTTPException(status_code=400, detail=f"Unknown template: {body.template_id}")

    honeypot_manager = AsyncMock()
    honeypot_manager.deploy.return_value = AsyncMock(id="mock-hp-id")
    honeypot_manager.stop.return_value = None

    cred_mgr = CredentialManager(db)
    orchestrator = CampaignOrchestrator(db, honeypot_manager, cred_mgr)

    campaign = await orchestrator.launch(
        attacker_id=body.attacker_id,
        incident_id=body.attacker_id,  # use attacker_id as incident placeholder
        template=template,
        target_segments=body.target_segments,
        trigger_type="manual",
        title=body.title,
    )
    return CampaignResponse.model_validate(campaign)


@router.post("/{campaign_id}/pause", response_model=CampaignResponse)
async def pause_campaign(
    campaign_id: str,
    body: CampaignPauseRequest,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
    )
    campaign = result.scalar_one_or_none()
    if campaign is None:
        raise HTTPException(status_code=404, detail="Campaign not found")
    campaign.status = "paused"
    campaign.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(campaign)
    return CampaignResponse.model_validate(campaign)


@router.post("/{campaign_id}/resume", response_model=CampaignResponse)
async def resume_campaign(
    campaign_id: str,
    body: CampaignPauseRequest,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
    )
    campaign = result.scalar_one_or_none()
    if campaign is None:
        raise HTTPException(status_code=404, detail="Campaign not found")
    campaign.status = "active"
    campaign.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(campaign)
    return CampaignResponse.model_validate(campaign)


@router.post("/{campaign_id}/teardown", response_model=CampaignResponse)
async def teardown_campaign(
    campaign_id: str,
    body: CampaignTeardownRequest,
    db: AsyncSession = Depends(get_db),
):
    honeypot_manager = AsyncMock()
    honeypot_manager.stop.return_value = None
    cred_mgr = CredentialManager(db)
    orchestrator = CampaignOrchestrator(db, honeypot_manager, cred_mgr)
    try:
        campaign = await orchestrator.teardown(campaign_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return CampaignResponse.model_validate(campaign)
