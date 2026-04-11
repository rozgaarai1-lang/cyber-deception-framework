"""Tests for parsed log API endpoints."""

import json
import uuid
from datetime import datetime, timezone, timedelta

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from unittest.mock import MagicMock

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db

# Import ALL model modules before create_all
import app.models.honeypot
import app.models.response
import app.models.containment
import app.models.enrichment
import app.models.auth
import app.models.simulation

from app.models.honeypot import HoneypotLogEntryORM, HoneypotORM


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def db_session():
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
def app(db_session, mock_docker):
    from app.main import app as real_app

    async def override_get_db():
        yield db_session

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

    real_app.dependency_overrides[seg_docker] = override_get_docker
    real_app.dependency_overrides[hp_docker] = override_get_docker
    real_app.dependency_overrides[sug_docker] = override_get_docker

    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def seeded_db(db_session):
    """Seed a honeypot + 5 log entries: 3 ssh_login_attempt + 2 ssh_command."""
    hp = HoneypotORM(
        id="hp-test-001",
        container_id="container-abc",
        segment_id="seg-001",
        service_type="ssh",
        status="running",
        host_port=10022,
        container_image="cowrie/cowrie:latest",
        last_log_offset=0,
    )
    db_session.add(hp)

    base_time = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
    ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"]

    for i in range(3):
        entry = HoneypotLogEntryORM(
            id=str(uuid.uuid4()),
            honeypot_id="hp-test-001",
            service_type="ssh",
            timestamp=base_time + timedelta(minutes=i),
            source_ip=ips[i],
            event_type="ssh_login_attempt",
            session_id=f"sess-{i}",
            details=json.dumps({"username": "root", "password": "pass", "success": False}),
            event_generated=True,
        )
        db_session.add(entry)

    for i in range(2):
        entry = HoneypotLogEntryORM(
            id=str(uuid.uuid4()),
            honeypot_id="hp-test-001",
            service_type="ssh",
            timestamp=base_time + timedelta(minutes=3 + i),
            source_ip=ips[3 + i],
            event_type="ssh_command",
            session_id=f"sess-cmd-{i}",
            details=json.dumps({"input": "ls"}),
            event_generated=True,
        )
        db_session.add(entry)

    await db_session.commit()
    return db_session


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_parsed_logs(client, seeded_db):
    """GET parsed logs returns all 5 entries."""
    resp = await client.get("/api/honeypots/hp-test-001/logs/parsed")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 5


@pytest.mark.asyncio
async def test_get_parsed_logs_filter_event_type(client, seeded_db):
    """Filter by ssh_command returns 2 entries."""
    resp = await client.get("/api/honeypots/hp-test-001/logs/parsed?event_type=ssh_command")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 2
    for entry in data:
        assert entry["event_type"] == "ssh_command"


@pytest.mark.asyncio
async def test_get_parsed_logs_filter_source_ip(client, seeded_db):
    """Filter by specific IP returns 1 entry."""
    resp = await client.get("/api/honeypots/hp-test-001/logs/parsed?source_ip=10.0.0.3")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["source_ip"] == "10.0.0.3"


@pytest.mark.asyncio
async def test_get_parsed_logs_limit(client, seeded_db):
    """Limit=2 returns only 2 entries."""
    resp = await client.get("/api/honeypots/hp-test-001/logs/parsed?limit=2")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 2


@pytest.mark.asyncio
async def test_get_parsed_logs_stats(client, seeded_db):
    """Stats endpoint returns correct aggregations."""
    resp = await client.get("/api/honeypots/hp-test-001/logs/parsed/stats")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_entries"] == 5
    assert data["unique_ips"] == 5
    assert "ssh_login_attempt" in data["event_type_counts"]
    assert "ssh_command" in data["event_type_counts"]
    assert data["event_type_counts"]["ssh_login_attempt"] == 3
    assert data["event_type_counts"]["ssh_command"] == 2
    assert data["earliest"] is not None
    assert data["latest"] is not None


@pytest.mark.asyncio
async def test_get_parsed_logs_not_found(client, seeded_db):
    """Nonexistent honeypot returns empty list."""
    resp = await client.get("/api/honeypots/hp-nonexistent/logs/parsed")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 0
