import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.simulation import (
    VALID_RESULT_TYPES,
    VALID_SIM_MODES,
    VALID_SIM_STATUSES,
    SimulationCreateBatchReplay,
    SimulationCreateSingleEvent,
    SimulationResultORM,
    SimulationResultResponse,
    SimulationRunORM,
    SimulationRunResponse,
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
async def test_simulation_run_crud(db):
    run = SimulationRunORM(
        id=str(uuid.uuid4()),
        name="Test Run",
        mode="single_event",
        status="pending",
        config=json.dumps({"dry_run": True}),
        total_events=0,
        created_by="operator-1",
        created_at=datetime.now(timezone.utc),
        summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()
    result = await db.execute(select(SimulationRunORM).where(SimulationRunORM.name == "Test Run"))
    fetched = result.scalar_one()
    assert fetched.mode == "single_event"
    assert fetched.status == "pending"
    assert fetched.created_by == "operator-1"


@pytest.mark.asyncio
async def test_simulation_result_crud(db):
    run = SimulationRunORM(
        id="run-1",
        name="Result Test Run",
        mode="batch_replay",
        created_by="operator-2",
    )
    db.add(run)
    await db.commit()

    sim_result = SimulationResultORM(
        id=str(uuid.uuid4()),
        run_id="run-1",
        result_type="action",
        data=json.dumps({"action_type": "deploy_honeypot", "target": "seg-1"}),
        event_id="evt-1",
        created_at=datetime.now(timezone.utc),
    )
    db.add(sim_result)
    await db.commit()
    result = await db.execute(select(SimulationResultORM).where(SimulationResultORM.run_id == "run-1"))
    fetched = result.scalar_one()
    assert fetched.result_type == "action"
    assert fetched.event_id == "evt-1"


def test_valid_constants():
    assert VALID_SIM_MODES == {"single_event", "batch_replay"}
    assert VALID_SIM_STATUSES == {"pending", "running", "completed", "failed"}
    assert VALID_RESULT_TYPES == {"action", "alert", "incident", "enrichment"}


def test_run_response_parses_json():
    resp = SimulationRunResponse.model_validate({
        "id": "r1",
        "name": "Parse Test",
        "mode": "single_event",
        "status": "completed",
        "config": '{"dry_run": true}',
        "total_events": 5,
        "created_by": "operator-1",
        "created_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "summary": '{"actions": 3, "alerts": 2}',
    })
    assert resp.config == {"dry_run": True}
    assert resp.summary["actions"] == 3


def test_result_response_parses_json():
    resp = SimulationResultResponse.model_validate({
        "id": "res-1",
        "run_id": "r1",
        "result_type": "alert",
        "data": '{"severity": "high", "title": "SSH brute force"}',
        "event_id": None,
        "created_at": datetime.now(timezone.utc),
    })
    assert resp.data["severity"] == "high"
    assert resp.event_id is None


def test_single_event_create_schema():
    schema = SimulationCreateSingleEvent(
        name="Single Test",
        mode="single_event",
        event={"event_type": "login_attempt", "source": "ssh"},
        config={"dry_run": True},
    )
    assert schema.name == "Single Test"
    assert schema.event["event_type"] == "login_attempt"

    with pytest.raises(ValueError):
        SimulationCreateSingleEvent(
            name="Bad Mode",
            mode="batch_replay",
            event={"event_type": "test"},
        )


def test_batch_replay_create_schema():
    schema = SimulationCreateBatchReplay(
        name="Batch Test",
        mode="batch_replay",
        config={"replay_speed": 2.0},
    )
    assert schema.name == "Batch Test"
    assert schema.config["replay_speed"] == 2.0

    with pytest.raises(ValueError):
        SimulationCreateBatchReplay(
            name="Bad Mode",
            mode="single_event",
        )
