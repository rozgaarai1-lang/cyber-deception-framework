import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AttackerSessionORM
from app.services.session_tracker import SessionTracker, compute_depth


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        yield session
    await engine.dispose()


def test_compute_depth_thresholds():
    assert compute_depth(0, 0) == "probe"
    assert compute_depth(2, 10) == "probe"
    assert compute_depth(3, 30) == "shallow"
    assert compute_depth(5, 60) == "shallow"
    assert compute_depth(10, 300) == "deep"
    assert compute_depth(15, 600) == "deep"
    assert compute_depth(25, 3600) == "persistent"
    assert compute_depth(100, 7200) == "persistent"


@pytest.mark.asyncio
async def test_update_session_depth_evolves(db):
    session = AttackerSessionORM(
        id="s1", attacker_id="p1", honeypot_id="hp-1",
        event_ids=json.dumps(["e1", "e2"]),
        started_at=datetime.now(timezone.utc) - timedelta(minutes=10),
        techniques_observed=json.dumps([]),
        interaction_depth="probe", deception_awareness_score=0.0,
    )
    db.add(session)
    await db.commit()

    tracker = SessionTracker(db)
    # Add events to push past shallow threshold
    for i in range(3, 12):
        depth = await tracker.update_session_depth("s1", f"e{i}")
    assert depth == "deep"  # 11 events, 10+ minutes


@pytest.mark.asyncio
async def test_update_session_missing_returns_probe(db):
    tracker = SessionTracker(db)
    depth = await tracker.update_session_depth("nonexistent", "e1")
    assert depth == "probe"


@pytest.mark.asyncio
async def test_get_active_session(db):
    db.add(AttackerSessionORM(
        id="s1", attacker_id="p1", honeypot_id="hp-1",
        event_ids=json.dumps(["e1"]),
        started_at=datetime.now(timezone.utc) - timedelta(minutes=30),
        techniques_observed=json.dumps([]),
        interaction_depth="probe", deception_awareness_score=0.0,
    ))
    await db.commit()

    tracker = SessionTracker(db)
    active = await tracker.get_active_session("p1", "hp-1")
    assert active is not None
    assert active.id == "s1"
