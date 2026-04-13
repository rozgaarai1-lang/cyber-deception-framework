"""Tests for the VM agent listener service."""

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.models.database import Base
from app.models.response import EventORM
from app.services.vm_agent_listener import process_vm_events


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    import app.models.vm_image
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_process_vm_events_creates_event_orm(db):
    events = [
        {"event_type": "login_attempt", "source": "vm-1", "severity": "medium", "payload": {"user": "root"}},
        {"event_type": "port_scan", "source": "vm-2", "severity": "high", "payload": {"ports": [22, 80]}},
    ]
    count = await process_vm_events(db, events)
    assert count == 2
    result = await db.execute(select(EventORM))
    rows = list(result.scalars().all())
    assert len(rows) == 2
    types = {r.event_type for r in rows}
    assert types == {"login_attempt", "port_scan"}


@pytest.mark.asyncio
async def test_process_vm_events_empty_list(db):
    count = await process_vm_events(db, [])
    assert count == 0
    result = await db.execute(select(EventORM))
    rows = list(result.scalars().all())
    assert len(rows) == 0


@pytest.mark.asyncio
async def test_process_vm_events_handles_malformed(db):
    events = [
        {},  # missing all fields
        {"event_type": "test"},  # missing source and severity
    ]
    count = await process_vm_events(db, events)
    assert count == 2
    result = await db.execute(select(EventORM))
    rows = list(result.scalars().all())
    assert len(rows) == 2
    # Verify defaults were applied
    defaults = {r.event_type for r in rows}
    assert "unknown" in defaults
    assert "test" in defaults
    for r in rows:
        assert r.processed is False
