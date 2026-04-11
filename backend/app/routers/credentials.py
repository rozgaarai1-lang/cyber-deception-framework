from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.honeypot import (
    CredentialBaitCreate,
    CredentialBaitORM,
    CredentialBaitResponse,
    CredentialCheckRequest,
)
from app.services.credential_manager import CredentialManager

router = APIRouter(prefix="/credentials", tags=["credentials"])


@router.get("", response_model=list[CredentialBaitResponse])
async def list_credentials(
    service_type: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    mgr = CredentialManager(db)
    if service_type:
        baits = await mgr.list_for_service(service_type)
    else:
        baits = await mgr.list_all()
    return [CredentialBaitResponse.model_validate(b) for b in baits]


@router.post("", response_model=CredentialBaitResponse, status_code=201)
async def create_credential(
    request: CredentialBaitCreate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("responder")),
):
    mgr = CredentialManager(db)
    bait = await mgr.create(
        username=request.username,
        password=request.password,
        service_type=request.service_type,
        source_description=request.source_description,
    )
    return CredentialBaitResponse.model_validate(bait)


@router.post("/check")
async def check_credential(
    request: CredentialCheckRequest,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("responder")),
):
    mgr = CredentialManager(db)
    bait = await mgr.check(username=request.username, password=request.password)
    if bait:
        return {"match": True, "bait": CredentialBaitResponse.model_validate(bait)}
    return {"match": False, "bait": None}


@router.delete("/{bait_id}", status_code=204)
async def delete_credential(
    bait_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("responder")),
):
    result = await db.execute(
        select(CredentialBaitORM).where(CredentialBaitORM.id == bait_id)
    )
    bait = result.scalar_one_or_none()
    if not bait:
        raise HTTPException(status_code=404, detail="Credential bait not found")
    await db.delete(bait)
    await db.commit()
