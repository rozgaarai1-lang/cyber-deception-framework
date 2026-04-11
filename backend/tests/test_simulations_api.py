"""Tests for the simulations API router."""

import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db

# Import all model modules so create_all picks up every table
import app.models.honeypot  # noqa: F401
import app.models.response  # noqa: F401
import app.models.containment  # noqa: F401
import app.models.enrichment  # noqa: F401
import app.models.auth  # noqa: F401
import app.models.simulation  # noqa: F401

from app.models.response import EventORM


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def mock_docker():
    client = MagicMock()
    client.networks = MagicMock()
    client.containers = MagicMock()
    mock_network = MagicMock()
    mock_network.id = "net-test-123"
    client.networks.create.return_value = mock_network
    mock_container = MagicMock()
    mock_container.id = "container-test-123"
    mock_container.status = "running"
    mock_container.logs.return_value = b"test log line\n"
    client.containers.run.return_value = mock_container
    client.containers.get.return_value = mock_container
    return client


@pytest.fixture
def app(db, mock_docker):
    from app.main import app as real_app

    async def override_get_db():
        yield db

    def override_get_docker():
        return mock_docker

    real_app.dependency_overrides[get_db] = override_get_db

    from app.core.security import get_current_user, CurrentUser

    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")

    real_app.dependency_overrides[get_current_user] = override_auth

    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker
    from app.routers.decoys import get_docker_client as decoy_docker

    real_app.dependency_overrides[seg_docker] = override_get_docker
    real_app.dependency_overrides[hp_docker] = override_get_docker
    real_app.dependency_overrides[sug_docker] = override_get_docker
    real_app.dependency_overrides[decoy_docker] = override_get_docker

    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


def _single_event_body(name="Test Single", event_type="ssh_brute_force"):
    return {
        "name": name,
        "mode": "single_event",
        "event": {
            "event_id": str(uuid.uuid4()),
            "event_type": event_type,
            "source": "honeypot-ssh-1",
            "severity": "high",
            "source_ip": "10.0.0.99",
            "payload": {"source_ip": "10.0.0.99"},
        },
        "config": {},
    }


# ------------------------------------------------------------------
# 1. Create single-event simulation
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_create_single_event_simulation(client):
    resp = await client.post("/api/simulations", json=_single_event_body())
    assert resp.status_code == 201
    data = resp.json()
    assert data["status"] == "completed"
    assert data["summary"]["total_events"] == 1
    # Should have at least 1 alert result
    assert data["summary"]["result_types"].get("alert", 0) >= 1


# ------------------------------------------------------------------
# 2. Create batch-replay simulation
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_create_batch_replay_simulation(client, db):
    now = datetime.now(timezone.utc)
    for i in range(2):
        evt = EventORM(
            id=str(uuid.uuid4()),
            event_type="port_scan",
            source=f"honeypot-{i}",
            severity="medium",
            payload=json.dumps({"source_ip": f"10.0.0.{i + 1}"}),
            processed=False,
            created_at=now - timedelta(minutes=5 - i),
        )
        db.add(evt)
    await db.commit()

    from_time = (now - timedelta(minutes=10)).isoformat()
    to_time = (now + timedelta(minutes=1)).isoformat()

    body = {
        "name": "Batch Replay Test",
        "mode": "batch_replay",
        "config": {"from_time": from_time, "to_time": to_time},
    }
    resp = await client.post("/api/simulations", json=body)
    assert resp.status_code == 201
    data = resp.json()
    assert data["status"] == "completed"
    assert data["total_events"] == 2


# ------------------------------------------------------------------
# 3. List simulations
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_list_simulations(client):
    await client.post("/api/simulations", json=_single_event_body("Run 1"))
    await client.post("/api/simulations", json=_single_event_body("Run 2"))

    resp = await client.get("/api/simulations")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 2


# ------------------------------------------------------------------
# 4. Get simulation by ID
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_simulation(client):
    create_resp = await client.post("/api/simulations", json=_single_event_body())
    run_id = create_resp.json()["id"]

    resp = await client.get(f"/api/simulations/{run_id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == run_id


# ------------------------------------------------------------------
# 5. Get simulation results (enrichment + alert types present)
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_simulation_results(client):
    create_resp = await client.post("/api/simulations", json=_single_event_body())
    run_id = create_resp.json()["id"]

    resp = await client.get(f"/api/simulations/{run_id}/results")
    assert resp.status_code == 200
    data = resp.json()
    result_types = {r["result_type"] for r in data}
    assert "enrichment" in result_types
    assert "alert" in result_types


# ------------------------------------------------------------------
# 6. Get simulation results with type filter
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_simulation_results_filter_type(client):
    create_resp = await client.post("/api/simulations", json=_single_event_body())
    run_id = create_resp.json()["id"]

    resp = await client.get(f"/api/simulations/{run_id}/results?result_type=alert")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) > 0
    assert all(r["result_type"] == "alert" for r in data)


# ------------------------------------------------------------------
# 7. Delete simulation
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_delete_simulation(client):
    create_resp = await client.post("/api/simulations", json=_single_event_body())
    run_id = create_resp.json()["id"]

    del_resp = await client.delete(f"/api/simulations/{run_id}")
    assert del_resp.status_code == 204

    get_resp = await client.get(f"/api/simulations/{run_id}")
    assert get_resp.status_code == 404


# ------------------------------------------------------------------
# 8. Get nonexistent simulation returns 404
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_simulation_not_found(client):
    resp = await client.get(f"/api/simulations/{uuid.uuid4()}")
    assert resp.status_code == 404
