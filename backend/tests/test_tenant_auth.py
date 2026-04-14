"""Tests for multi-tenant auth: superadmin role, tenant_id on ORM models, JWT, CurrentUser."""

import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.core.security import CurrentUser, has_role
from app.models.auth import (
    ROLE_HIERARCHY,
    VALID_ROLES,
    APIKeyORM,
    UserORM,
)
from app.models.database import Base
from app.models.tenant import TenantORM
from app.services.auth_service import AuthService


@pytest_asyncio.fixture
async def async_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async_session = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with async_session() as session:
        yield session
    await engine.dispose()


# ---------- role constants ----------


def test_superadmin_in_role_hierarchy():
    assert "superadmin" in ROLE_HIERARCHY
    assert ROLE_HIERARCHY["superadmin"] > ROLE_HIERARCHY["commander"]


def test_superadmin_in_valid_roles():
    assert "superadmin" in VALID_ROLES


def test_has_role_superadmin_above_commander():
    assert has_role("superadmin", "commander") is True
    assert has_role("commander", "superadmin") is False


# ---------- CurrentUser ----------


def test_current_user_has_tenant_id():
    user = CurrentUser(id="u1", username="alice", role="analyst", tenant_id="t1")
    assert user.tenant_id == "t1"


def test_current_user_superadmin_no_tenant():
    user = CurrentUser(id="u2", username="root", role="superadmin")
    assert user.tenant_id is None


# ---------- ORM tenant_id ----------


@pytest.mark.asyncio
async def test_user_orm_has_tenant_id(async_db: AsyncSession):
    user = UserORM(
        id=str(uuid.uuid4()),
        username="tenant_user",
        email="tu@test.local",
        hashed_password="x",
        role="viewer",
        tenant_id="t-abc",
        created_at=datetime.now(timezone.utc),
    )
    async_db.add(user)
    await async_db.commit()

    result = await async_db.execute(select(UserORM).where(UserORM.username == "tenant_user"))
    row = result.scalar_one()
    assert row.tenant_id == "t-abc"


@pytest.mark.asyncio
async def test_api_key_orm_has_tenant_id(async_db: AsyncSession):
    key = APIKeyORM(
        id=str(uuid.uuid4()),
        name="test-key",
        key_hash="hash",
        key_prefix="cdf_",
        role="analyst",
        created_by="u1",
        tenant_id="t-xyz",
        created_at=datetime.now(timezone.utc),
    )
    async_db.add(key)
    await async_db.commit()

    result = await async_db.execute(select(APIKeyORM).where(APIKeyORM.name == "test-key"))
    row = result.scalar_one()
    assert row.tenant_id == "t-xyz"


# ---------- JWT tenant_id ----------


def test_jwt_contains_tenant_id():
    svc = AuthService.__new__(AuthService)
    token = svc.create_access_token("u1", "analyst", tenant_id="t-123")
    payload = svc.decode_token(token)
    assert payload is not None
    assert payload["tenant_id"] == "t-123"


def test_jwt_superadmin_no_tenant():
    svc = AuthService.__new__(AuthService)
    token = svc.create_access_token("u2", "superadmin")
    payload = svc.decode_token(token)
    assert payload is not None
    assert "tenant_id" not in payload


# ---------- seed_default_admin ----------


@pytest.mark.asyncio
async def test_seed_default_admin_creates_tenant_and_superadmin(async_db: AsyncSession):
    svc = AuthService(async_db)
    await svc.seed_default_admin()

    # Default tenant exists
    result = await async_db.execute(select(TenantORM))
    tenant = result.scalar_one()
    assert tenant.slug == "default"
    assert tenant.enabled is True

    # Superadmin user exists
    result = await async_db.execute(select(UserORM))
    admin = result.scalar_one()
    assert admin.role == "superadmin"
    assert admin.tenant_id is None
    assert admin.username == "admin"
