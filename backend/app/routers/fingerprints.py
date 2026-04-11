import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.honeypot import (
    FingerprintProfileCreate,
    FingerprintProfileORM,
    FingerprintProfileResponse,
    FingerprintProfileUpdate,
)

router = APIRouter(prefix="/fingerprints", tags=["fingerprints"])


@router.get("", response_model=list[FingerprintProfileResponse])
async def list_fingerprint_profiles(
    service_type: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    stmt = select(FingerprintProfileORM)
    if service_type:
        stmt = stmt.where(FingerprintProfileORM.service_type == service_type)
    result = await db.execute(stmt)
    return [FingerprintProfileResponse.model_validate(r) for r in result.scalars().all()]


@router.get("/{profile_id}", response_model=FingerprintProfileResponse)
async def get_fingerprint_profile(profile_id: str, db: AsyncSession = Depends(get_db), _: CurrentUser = Depends(require_role("viewer"))):
    result = await db.execute(
        select(FingerprintProfileORM).where(FingerprintProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Fingerprint profile not found")
    return FingerprintProfileResponse.model_validate(profile)


@router.post("", response_model=FingerprintProfileResponse, status_code=201)
async def create_fingerprint_profile(
    request: FingerprintProfileCreate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    profile = FingerprintProfileORM(
        name=request.name,
        service_type=request.service_type,
        config=json.dumps(request.config),
    )
    db.add(profile)
    await db.commit()
    await db.refresh(profile)
    return FingerprintProfileResponse.model_validate(profile)


@router.put("/{profile_id}", response_model=FingerprintProfileResponse)
async def update_fingerprint_profile(
    profile_id: str,
    request: FingerprintProfileUpdate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(
        select(FingerprintProfileORM).where(FingerprintProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Fingerprint profile not found")
    if request.name is not None:
        profile.name = request.name
    if request.config is not None:
        profile.config = json.dumps(request.config)
    await db.commit()
    await db.refresh(profile)
    return FingerprintProfileResponse.model_validate(profile)


@router.delete("/{profile_id}", status_code=204)
async def delete_fingerprint_profile(
    profile_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(
        select(FingerprintProfileORM).where(FingerprintProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Fingerprint profile not found")
    await db.delete(profile)
    await db.commit()
