from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import ROLE_HIERARCHY
from app.models.database import get_db


@dataclass
class CurrentUser:
    id: str
    username: str
    role: str
    tenant_id: str | None = None


def has_role(user_role: str, required_role: str) -> bool:
    return ROLE_HIERARCHY.get(user_role, -1) >= ROLE_HIERARCHY.get(required_role, 999)


async def get_current_user(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> CurrentUser:
    # Try JWT Bearer token first
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:]
        from app.services.auth_service import AuthService
        svc = AuthService(db)
        payload = svc.decode_token(token)
        if payload and payload.get("type") == "access":
            user = await svc.get_user_by_id(payload["sub"])
            if user and user.is_active:
                return CurrentUser(id=user.id, username=user.username, role=user.role, tenant_id=user.tenant_id)
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    # Try API key
    api_key = request.headers.get("X-API-Key", "")
    if api_key:
        from app.services.api_key_service import APIKeyService
        key_svc = APIKeyService(db)
        key_orm = await key_svc.validate(api_key)
        if key_orm:
            return CurrentUser(id=f"apikey:{key_orm.id}", username=f"key:{key_orm.name}", role=key_orm.role, tenant_id=key_orm.tenant_id)
        raise HTTPException(status_code=401, detail="Invalid API key")

    raise HTTPException(status_code=401, detail="Authentication required")


def require_role(minimum_role: str):
    async def _check(current_user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if not has_role(current_user.role, minimum_role):
            raise HTTPException(status_code=403, detail=f"Requires {minimum_role} role or higher")
        return current_user
    return _check


def require_superadmin():
    async def _check(current_user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if current_user.role != "superadmin":
            raise HTTPException(status_code=403, detail="Superadmin access required")
        return current_user
    return _check
