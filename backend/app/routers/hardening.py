import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.hardening import (
    HardeningProfileCreate,
    HardeningProfileORM,
    HardeningProfileResponse,
    HardeningProfileUpdate,
)
from app.services.os_templates import list_templates

router = APIRouter(prefix="/hardening-profiles", tags=["hardening"])


@router.get("", response_model=list[HardeningProfileResponse])
async def list_hardening_profiles(
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(select(HardeningProfileORM))
    return [HardeningProfileResponse.model_validate(p) for p in result.scalars().all()]


@router.get("/templates", response_model=list[str])
async def list_os_templates(
    _: CurrentUser = Depends(require_role("viewer")),
):
    return list_templates()


@router.get("/{profile_id}", response_model=HardeningProfileResponse)
async def get_hardening_profile(
    profile_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(
        select(HardeningProfileORM).where(HardeningProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Hardening profile not found")
    return HardeningProfileResponse.model_validate(profile)


@router.post("", response_model=HardeningProfileResponse, status_code=201)
async def create_hardening_profile(
    request: HardeningProfileCreate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    profile = HardeningProfileORM(
        name=request.name,
        os_template=request.os_template,
        hostname_pattern=request.hostname_pattern,
        vendor_oui=request.vendor_oui,
        user_count=request.user_count,
        uptime_days=request.uptime_days,
        timezone=request.timezone,
        extra_config=json.dumps(request.extra_config),
    )
    db.add(profile)
    await db.commit()
    await db.refresh(profile)
    return HardeningProfileResponse.model_validate(profile)


@router.put("/{profile_id}", response_model=HardeningProfileResponse)
async def update_hardening_profile(
    profile_id: str,
    request: HardeningProfileUpdate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(
        select(HardeningProfileORM).where(HardeningProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Hardening profile not found")
    if request.name is not None:
        profile.name = request.name
    if request.hostname_pattern is not None:
        profile.hostname_pattern = request.hostname_pattern
    if request.vendor_oui is not None:
        profile.vendor_oui = request.vendor_oui
    if request.user_count is not None:
        profile.user_count = request.user_count
    if request.uptime_days is not None:
        profile.uptime_days = request.uptime_days
    if request.timezone is not None:
        profile.timezone = request.timezone
    if request.extra_config is not None:
        profile.extra_config = json.dumps(request.extra_config)
    await db.commit()
    await db.refresh(profile)
    return HardeningProfileResponse.model_validate(profile)


@router.delete("/{profile_id}", status_code=204)
async def delete_hardening_profile(
    profile_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(
        select(HardeningProfileORM).where(HardeningProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Hardening profile not found")
    await db.delete(profile)
    await db.commit()
