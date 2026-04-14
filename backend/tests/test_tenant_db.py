"""Tests for TenantDB scoped session wrapper."""

import uuid

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.models.database import Base
from app.models.honeypot import SegmentORM, FingerprintProfileORM, HoneypotORM
from app.models.enrichment import AlertORM
from app.core.tenant_db import (
    TenantDB,
    TENANT_SCOPED_MODELS,
    TENANT_TIERED_MODELS,
)


@pytest_asyncio.fixture
async def engine():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield eng
    await eng.dispose()


@pytest_asyncio.fixture
async def raw_session(engine):
    async_session = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with async_session() as session:
        yield session


@pytest.mark.asyncio
async def test_tenant_db_auto_sets_tenant_id_on_add(raw_session):
    """TenantDB.add() auto-sets tenant_id on scoped models."""
    tdb = TenantDB(raw_session, tenant_id="t-alpha", scoped=True)
    seg = SegmentORM(id="seg-1", name="Alpha Net", subnet="10.0.0.0/24")
    tdb.add(seg)
    assert seg.tenant_id == "t-alpha"


@pytest.mark.asyncio
async def test_tenant_db_filters_select(raw_session):
    """TenantDB.execute() filters scoped selects to the active tenant."""
    # Seed two tenants worth of segments via raw session
    s1 = SegmentORM(id="s1", name="T1 Seg", subnet="10.1.0.0/24", tenant_id="t1")
    s2 = SegmentORM(id="s2", name="T2 Seg", subnet="10.2.0.0/24", tenant_id="t2")
    raw_session.add_all([s1, s2])
    await raw_session.commit()

    tdb = TenantDB(raw_session, tenant_id="t1", scoped=True)
    result = await tdb.execute(select(SegmentORM))
    rows = result.scalars().all()
    assert len(rows) == 1
    assert rows[0].id == "s1"


@pytest.mark.asyncio
async def test_tenant_db_superadmin_unscoped(raw_session):
    """TenantDB with scoped=False sees all rows regardless of tenant."""
    s1 = SegmentORM(id="s1", name="T1 Seg", subnet="10.1.0.0/24", tenant_id="t1")
    s2 = SegmentORM(id="s2", name="T2 Seg", subnet="10.2.0.0/24", tenant_id="t2")
    raw_session.add_all([s1, s2])
    await raw_session.commit()

    tdb = TenantDB(raw_session, tenant_id=None, scoped=False)
    result = await tdb.execute(select(SegmentORM))
    rows = result.scalars().all()
    assert len(rows) == 2


@pytest.mark.asyncio
async def test_tenant_db_tiered_model_sees_global_and_own(raw_session):
    """Tiered models return rows with matching tenant_id OR null (global)."""
    fp_global = FingerprintProfileORM(
        id="fp-g", name="Global SSH", service_type="ssh", tenant_id=None,
    )
    fp_t1 = FingerprintProfileORM(
        id="fp-t1", name="T1 SSH", service_type="ssh", tenant_id="t1",
    )
    fp_t2 = FingerprintProfileORM(
        id="fp-t2", name="T2 SSH", service_type="ssh", tenant_id="t2",
    )
    raw_session.add_all([fp_global, fp_t1, fp_t2])
    await raw_session.commit()

    tdb = TenantDB(raw_session, tenant_id="t1", scoped=True)
    result = await tdb.execute(select(FingerprintProfileORM))
    rows = result.scalars().all()
    ids = {r.id for r in rows}
    assert "fp-g" in ids, "should see global profile"
    assert "fp-t1" in ids, "should see own profile"
    assert "fp-t2" not in ids, "should not see other tenant's profile"


@pytest.mark.asyncio
async def test_tenant_db_delegates_commit(raw_session):
    """commit() delegates to the underlying session."""
    tdb = TenantDB(raw_session, tenant_id="t1", scoped=True)
    seg = SegmentORM(id="seg-c", name="Commit Test", subnet="10.3.0.0/24")
    tdb.add(seg)
    await tdb.commit()

    result = await raw_session.execute(select(SegmentORM).where(SegmentORM.id == "seg-c"))
    row = result.scalar_one_or_none()
    assert row is not None
    assert row.tenant_id == "t1"


@pytest.mark.asyncio
async def test_tenant_db_delegates_flush(raw_session):
    """flush() delegates to the underlying session."""
    tdb = TenantDB(raw_session, tenant_id="t1", scoped=True)
    seg = SegmentORM(id="seg-f", name="Flush Test", subnet="10.4.0.0/24")
    tdb.add(seg)
    await tdb.flush()

    result = await raw_session.execute(select(SegmentORM).where(SegmentORM.id == "seg-f"))
    row = result.scalar_one_or_none()
    assert row is not None


@pytest.mark.asyncio
async def test_scoped_models_registry():
    """Key operational models are in TENANT_SCOPED_MODELS."""
    assert SegmentORM in TENANT_SCOPED_MODELS
    assert AlertORM in TENANT_SCOPED_MODELS
    assert HoneypotORM in TENANT_SCOPED_MODELS


@pytest.mark.asyncio
async def test_tiered_models_registry():
    """Tiered models are in TENANT_TIERED_MODELS."""
    assert FingerprintProfileORM in TENANT_TIERED_MODELS
