from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, get_current_user, has_role, require_role
from app.models.auth import APIKeyCreate, APIKeyCreateResponse, APIKeyResponse
from app.models.database import get_db
from app.services.api_key_service import APIKeyService

router = APIRouter(tags=["api-keys"])


@router.get("/keys", response_model=list[APIKeyResponse])
async def list_keys(
    current_user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    svc = APIKeyService(db)
    if has_role(current_user.role, "commander"):
        keys = await svc.list_all()
    else:
        keys = await svc.list_by_creator(current_user.id)
    return [APIKeyResponse.model_validate(k) for k in keys]


@router.post("/keys", response_model=APIKeyCreateResponse, status_code=201)
async def create_key(
    body: APIKeyCreate,
    current_user: CurrentUser = Depends(require_role("commander")),
    db: AsyncSession = Depends(get_db),
):
    svc = APIKeyService(db)
    key_orm, plaintext = await svc.create(body.name, body.role, current_user.id)
    return APIKeyCreateResponse(
        id=key_orm.id,
        name=key_orm.name,
        key=plaintext,
        key_prefix=key_orm.key_prefix,
        role=key_orm.role,
        created_at=key_orm.created_at,
    )


@router.delete("/keys/{key_id}", status_code=204)
async def delete_key(
    key_id: str,
    current_user: CurrentUser = Depends(require_role("commander")),
    db: AsyncSession = Depends(get_db),
):
    svc = APIKeyService(db)
    await svc.revoke(key_id)
