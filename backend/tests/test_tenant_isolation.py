"""Verify that tenant-scoped DB sessions enforce data isolation."""
import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.honeypot import SegmentORM
from app.models.enrichment import AlertORM, AttackerProfileORM
from app.core.tenant_db import TenantDB


TENANT_A = str(uuid.uuid4())
TENANT_B = str(uuid.uuid4())


@pytest_asyncio.fixture
async def raw_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        yield session
    await engine.dispose()


def scoped_db(raw_session, tenant_id):
    return TenantDB(raw_session, tenant_id=tenant_id, scoped=True)


def superadmin_db(raw_session):
    return TenantDB(raw_session, tenant_id=None, scoped=False)


@pytest.mark.asyncio
async def test_tenant_a_cannot_see_tenant_b_segments(raw_db):
    from sqlalchemy import select
    # Insert segment for tenant B using raw session
    seg = SegmentORM(id="seg-b", name="B-net", subnet="10.1.0.0/24", tenant_id=TENANT_B)
    raw_db.add(seg)
    await raw_db.commit()

    # Tenant A query should return nothing
    db_a = scoped_db(raw_db, TENANT_A)
    result = await db_a.execute(select(SegmentORM))
    assert list(result.scalars().all()) == []


@pytest.mark.asyncio
async def test_tenant_b_cannot_see_tenant_a_alerts(raw_db):
    from sqlalchemy import select
    alert = AlertORM(
        id="alert-a", title="Test", severity="high", status="open",
        source_event_ids=json.dumps([]), enrichment_data=json.dumps({}),
        correlation_rule="test", dedup_hash="h1",
        tenant_id=TENANT_A,
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    raw_db.add(alert)
    await raw_db.commit()

    db_b = scoped_db(raw_db, TENANT_B)
    result = await db_b.execute(select(AlertORM))
    assert list(result.scalars().all()) == []


@pytest.mark.asyncio
async def test_superadmin_sees_all_segments(raw_db):
    from sqlalchemy import select
    raw_db.add(SegmentORM(id="seg-a", name="A-net", subnet="10.0.0.0/24", tenant_id=TENANT_A))
    raw_db.add(SegmentORM(id="seg-b", name="B-net", subnet="10.1.0.0/24", tenant_id=TENANT_B))
    await raw_db.commit()

    db_super = superadmin_db(raw_db)
    result = await db_super.execute(select(SegmentORM))
    segments = list(result.scalars().all())
    assert len(segments) == 2


@pytest.mark.asyncio
async def test_insert_auto_scopes_to_tenant(raw_db):
    from sqlalchemy import select
    db_a = scoped_db(raw_db, TENANT_A)
    seg = SegmentORM(id="seg-new", name="Auto-scoped", subnet="10.2.0.0/24")
    db_a.add(seg)
    await db_a.commit()

    # Verify tenant_id was auto-set
    result = await raw_db.execute(select(SegmentORM).where(SegmentORM.id == "seg-new"))
    fetched = result.scalar_one()
    assert fetched.tenant_id == TENANT_A


@pytest.mark.asyncio
async def test_tenant_a_cannot_see_tenant_b_attacker_profiles(raw_db):
    from sqlalchemy import select
    profile = AttackerProfileORM(
        id="p-b", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.5,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
        tenant_id=TENANT_B,
    )
    raw_db.add(profile)
    await raw_db.commit()

    db_a = scoped_db(raw_db, TENANT_A)
    result = await db_a.execute(select(AttackerProfileORM))
    assert list(result.scalars().all()) == []
