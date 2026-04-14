import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.tenant import (
    SeedAdminRequest,
    TenantCreate,
    TenantORM,
    TenantResponse,
)


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_tenant_crud(db):
    tenant = TenantORM(
        id=str(uuid.uuid4()),
        name="Acme Corp",
        slug="acme-corp",
        enabled=True,
        created_at=datetime.now(timezone.utc),
    )
    db.add(tenant)
    await db.commit()

    result = await db.execute(
        select(TenantORM).where(TenantORM.slug == "acme-corp")
    )
    fetched = result.scalar_one()
    assert fetched.name == "Acme Corp"
    assert fetched.slug == "acme-corp"
    assert fetched.enabled is True


@pytest.mark.asyncio
async def test_tenant_unique_slug(db):
    t1 = TenantORM(
        id=str(uuid.uuid4()),
        name="Tenant One",
        slug="duplicate",
        created_at=datetime.now(timezone.utc),
    )
    db.add(t1)
    await db.commit()

    t2 = TenantORM(
        id=str(uuid.uuid4()),
        name="Tenant Two",
        slug="duplicate",
        created_at=datetime.now(timezone.utc),
    )
    db.add(t2)
    with pytest.raises(IntegrityError):
        await db.commit()


def test_tenant_response():
    now = datetime.now(timezone.utc)
    resp = TenantResponse.model_validate({
        "id": "t-1",
        "name": "Test Tenant",
        "slug": "test-tenant",
        "enabled": True,
        "created_at": now,
    })
    assert resp.id == "t-1"
    assert resp.name == "Test Tenant"
    assert resp.slug == "test-tenant"
    assert resp.enabled is True
    assert resp.created_at == now


def test_tenant_create():
    req = TenantCreate(name="New Tenant", slug="new-tenant")
    assert req.name == "New Tenant"
    assert req.slug == "new-tenant"


def test_seed_admin_request():
    req = SeedAdminRequest(
        username="admin",
        email="admin@example.com",
        password="supersecret",
    )
    assert req.username == "admin"
    assert req.email == "admin@example.com"
    assert req.password == "supersecret"
