"""Tests for the simulation engine — verifies pipeline execution without side effects."""

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base

# Import all model modules so create_all picks up every table
import app.models.honeypot  # noqa: F401
import app.models.response  # noqa: F401
import app.models.containment  # noqa: F401
import app.models.enrichment  # noqa: F401
import app.models.auth  # noqa: F401
import app.models.simulation  # noqa: F401

from app.models.enrichment import AlertORM, AttackerProfileORM, IncidentORM
from app.models.response import EventORM
from app.models.simulation import SimulationResultORM, SimulationRunORM
from app.services.simulation_engine import SimulationEngine


def _make_event(event_type="ssh_brute_force", severity="high", source_ip="10.0.0.99"):
    return {
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "source": "honeypot-ssh-1",
        "severity": severity,
        "source_ip": source_ip,
        "payload": {"source_ip": source_ip},
    }


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def _make_run(run_id: str, mode: str = "single_event") -> SimulationRunORM:
    return SimulationRunORM(
        id=run_id,
        name="Test Simulation",
        mode=mode,
        status="pending",
        config=json.dumps({}),
        total_events=0,
        created_by="test-operator",
        created_at=datetime.now(timezone.utc),
        summary=json.dumps({}),
    )


# ------------------------------------------------------------------
# 1. Single event produces results with enrichment type
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_single_event_produces_results(db):
    run_id = str(uuid.uuid4())
    db.add(_make_run(run_id))
    await db.commit()

    sim = SimulationEngine(db)
    results = await sim.run_single_event(_make_event(), {}, run_id)

    assert len(results) > 0
    result_types = {r.result_type for r in results}
    assert "enrichment" in result_types


# ------------------------------------------------------------------
# 2. Single event produces alert result with severity and title
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_single_event_produces_alert_result(db):
    run_id = str(uuid.uuid4())
    db.add(_make_run(run_id))
    await db.commit()

    sim = SimulationEngine(db)
    results = await sim.run_single_event(_make_event(), {}, run_id)

    result_types = {r.result_type for r in results}
    assert "alert" in result_types

    alert_results = [r for r in results if r.result_type == "alert"]
    alert_data = json.loads(alert_results[0].data)
    assert "severity" in alert_data
    assert "title" in alert_data


# ------------------------------------------------------------------
# 3. Single event does NOT create real AlertORM
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_single_event_does_not_create_real_alert(db):
    run_id = str(uuid.uuid4())
    db.add(_make_run(run_id))
    await db.commit()

    sim = SimulationEngine(db)
    await sim.run_single_event(_make_event(), {}, run_id)

    result = await db.execute(select(AlertORM))
    alerts = list(result.scalars().all())
    assert len(alerts) == 0


# ------------------------------------------------------------------
# 4. Single event does NOT create real AttackerProfileORM
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_single_event_does_not_create_real_attacker_profile(db):
    sim_ip = "192.168.99.99"
    run_id = str(uuid.uuid4())
    db.add(_make_run(run_id))
    await db.commit()

    sim = SimulationEngine(db)
    await sim.run_single_event(_make_event(source_ip=sim_ip), {}, run_id)

    result = await db.execute(
        select(AttackerProfileORM).where(AttackerProfileORM.ip_address == sim_ip)
    )
    profile = result.scalar_one_or_none()
    assert profile is None


# ------------------------------------------------------------------
# 5. Action results have status="simulated"
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_single_event_action_simulation(db):
    run_id = str(uuid.uuid4())
    db.add(_make_run(run_id))
    await db.commit()

    sim = SimulationEngine(db)
    # Use an event that may or may not match playbooks — either way, check action results
    results = await sim.run_single_event(_make_event(), {}, run_id)

    action_results = [r for r in results if r.result_type == "action"]
    for ar in action_results:
        data = json.loads(ar.data)
        assert data["status"] == "simulated"


# ------------------------------------------------------------------
# 6. Batch replay processes seeded events
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_batch_replay(db):
    run_id = str(uuid.uuid4())
    db.add(_make_run(run_id, mode="batch_replay"))
    await db.commit()

    now = datetime.now(timezone.utc)
    for i in range(3):
        evt = EventORM(
            id=str(uuid.uuid4()),
            event_type="port_scan",
            source=f"honeypot-{i}",
            severity="medium",
            payload=json.dumps({"source_ip": f"10.0.0.{i + 1}"}),
            processed=False,
            created_at=now - timedelta(minutes=10 - i),
        )
        db.add(evt)
    await db.commit()

    from_time = (now - timedelta(minutes=15)).isoformat()
    to_time = (now + timedelta(minutes=1)).isoformat()

    sim = SimulationEngine(db)
    results = await sim.run_batch_replay(
        {"from_time": from_time, "to_time": to_time}, run_id
    )

    assert len(results) > 0

    # Verify run was updated
    run_result = await db.execute(
        select(SimulationRunORM).where(SimulationRunORM.id == run_id)
    )
    run = run_result.scalar_one()
    assert run.total_events == 3
    assert run.status == "completed"


# ------------------------------------------------------------------
# 7. Batch replay does NOT create real alerts or incidents
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_batch_replay_no_real_side_effects(db):
    run_id = str(uuid.uuid4())
    db.add(_make_run(run_id, mode="batch_replay"))
    await db.commit()

    now = datetime.now(timezone.utc)
    evt = EventORM(
        id=str(uuid.uuid4()),
        event_type="ssh_brute_force",
        source="honeypot-ssh-1",
        severity="high",
        payload=json.dumps({"source_ip": "10.0.0.50"}),
        processed=False,
        created_at=now,
    )
    db.add(evt)
    await db.commit()

    from_time = (now - timedelta(minutes=5)).isoformat()
    to_time = (now + timedelta(minutes=5)).isoformat()

    sim = SimulationEngine(db)
    await sim.run_batch_replay({"from_time": from_time, "to_time": to_time}, run_id)

    alert_result = await db.execute(select(AlertORM))
    assert len(list(alert_result.scalars().all())) == 0

    incident_result = await db.execute(select(IncidentORM))
    assert len(list(incident_result.scalars().all())) == 0
