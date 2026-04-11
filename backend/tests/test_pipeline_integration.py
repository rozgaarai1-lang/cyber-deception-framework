import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import AlertORM, AttackerProfileORM, AttackerSessionORM, IncidentORM


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot  # noqa: F401
    import app.models.response  # noqa: F401
    import app.models.containment  # noqa: F401
    import app.models.enrichment  # noqa: F401
    import app.models.auth  # noqa: F401
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def app(db):
    from app.main import app as real_app

    async def override_get_db():
        yield db

    real_app.dependency_overrides[get_db] = override_get_db

    from app.core.security import get_current_user, CurrentUser

    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")

    real_app.dependency_overrides[get_current_user] = override_auth

    mock_docker = MagicMock()
    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker

    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker

    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest.mark.asyncio
async def test_event_ingestion_creates_attacker_profile(client, db):
    resp = await client.post("/api/events", json={
        "event_type": "ssh_brute_force",
        "source": "10.0.0.99",
        "severity": "high",
        "payload": {"honeypot_id": "cowrie-1", "attempts": 100},
    })
    assert resp.status_code == 201

    result = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "10.0.0.99"))
    profile = result.scalar_one()
    assert profile.total_events == 1


@pytest.mark.asyncio
async def test_event_ingestion_creates_alert(client, db):
    resp = await client.post("/api/events", json={
        "event_type": "ssh_brute_force",
        "source": "10.0.0.99",
        "severity": "high",
        "payload": {"honeypot_id": "cowrie-1"},
    })
    assert resp.status_code == 201

    result = await db.execute(select(AlertORM))
    alerts = list(result.scalars().all())
    assert len(alerts) >= 1
    assert alerts[0].status == "open"


@pytest.mark.asyncio
async def test_event_ingestion_creates_session(client, db):
    resp = await client.post("/api/events", json={
        "event_type": "honeypot_interaction",
        "source": "10.0.0.99",
        "severity": "medium",
        "payload": {"honeypot_id": "cowrie-1", "interaction_depth": "deep"},
    })
    assert resp.status_code == 201

    result = await db.execute(select(AttackerSessionORM))
    sessions = list(result.scalars().all())
    assert len(sessions) == 1
    assert sessions[0].interaction_depth == "deep"


@pytest.mark.asyncio
async def test_event_ingestion_creates_incident(client, db):
    resp = await client.post("/api/events", json={
        "event_type": "ssh_brute_force",
        "source": "10.0.0.99",
        "severity": "high",
        "payload": {"honeypot_id": "cowrie-1"},
    })
    assert resp.status_code == 201

    result = await db.execute(select(IncidentORM))
    incidents = list(result.scalars().all())
    assert len(incidents) >= 1


@pytest.mark.asyncio
async def test_full_pipeline_end_to_end(client, db):
    # Submit event
    resp = await client.post("/api/events", json={
        "event_type": "ssh_brute_force",
        "source": "192.168.50.100",
        "severity": "high",
        "payload": {"honeypot_id": "cowrie-1", "attempts": 200},
    })
    assert resp.status_code == 201

    # Check attacker profile exists
    profiles = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "192.168.50.100"))
    profile = profiles.scalar_one()

    # Check alert exists
    alerts_result = await db.execute(select(AlertORM).where(AlertORM.attacker_id == profile.id))
    alert = alerts_result.scalar_one()
    assert alert.severity in ("high", "critical")

    # Check incident exists
    incidents_result = await db.execute(select(IncidentORM).where(IncidentORM.id == alert.incident_id))
    incident = incidents_result.scalar_one()
    assert incident.status == "open"

    # Verify alerts API returns it
    alerts_resp = await client.get("/api/alerts")
    assert alerts_resp.status_code == 200
    assert len(alerts_resp.json()) >= 1

    # Verify attacker API returns it
    attacker_resp = await client.get(f"/api/attackers/{profile.id}")
    assert attacker_resp.status_code == 200
    assert attacker_resp.json()["ip_address"] == "192.168.50.100"
