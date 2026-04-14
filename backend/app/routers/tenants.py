"""Superadmin-only tenant management CRUD router."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_superadmin
from app.models.database import get_db
from app.models.tenant import TenantORM, TenantCreate, TenantUpdate, TenantResponse, SeedAdminRequest
from app.models.auth import UserResponse

router = APIRouter(tags=["tenants"])


@router.get("/tenants", response_model=list[TenantResponse])
async def list_tenants(
    _user: CurrentUser = Depends(require_superadmin()),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(TenantORM).order_by(TenantORM.created_at))
    return list(result.scalars().all())


@router.post("/tenants", response_model=TenantResponse, status_code=201)
async def create_tenant(
    body: TenantCreate,
    _user: CurrentUser = Depends(require_superadmin()),
    db: AsyncSession = Depends(get_db),
):
    tenant = TenantORM(name=body.name, slug=body.slug)
    db.add(tenant)
    await db.commit()
    await db.refresh(tenant)
    return tenant


@router.get("/tenants/{tenant_id}", response_model=TenantResponse)
async def get_tenant(
    tenant_id: str,
    _user: CurrentUser = Depends(require_superadmin()),
    db: AsyncSession = Depends(get_db),
):
    tenant = await db.get(TenantORM, tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")
    return tenant


@router.put("/tenants/{tenant_id}", response_model=TenantResponse)
async def update_tenant(
    tenant_id: str,
    body: TenantUpdate,
    _user: CurrentUser = Depends(require_superadmin()),
    db: AsyncSession = Depends(get_db),
):
    tenant = await db.get(TenantORM, tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")
    if body.name is not None:
        tenant.name = body.name
    if body.enabled is not None:
        tenant.enabled = body.enabled
    await db.commit()
    await db.refresh(tenant)
    return tenant


@router.delete("/tenants/{tenant_id}", response_model=TenantResponse)
async def disable_tenant(
    tenant_id: str,
    _user: CurrentUser = Depends(require_superadmin()),
    db: AsyncSession = Depends(get_db),
):
    tenant = await db.get(TenantORM, tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")
    tenant.enabled = False
    await db.commit()
    await db.refresh(tenant)
    return tenant


@router.post("/tenants/{tenant_id}/seed-admin", response_model=UserResponse, status_code=201)
async def seed_admin(
    tenant_id: str,
    body: SeedAdminRequest,
    _user: CurrentUser = Depends(require_superadmin()),
    db: AsyncSession = Depends(get_db),
):
    tenant = await db.get(TenantORM, tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")

    from app.services.auth_service import AuthService
    svc = AuthService(db)
    user = await svc.register(body.username, body.email, body.password, role="commander")
    user.tenant_id = tenant_id
    await db.commit()
    await db.refresh(user)
    return user
