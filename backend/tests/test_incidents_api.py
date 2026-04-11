import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import IncidentORM


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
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
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def sample_incident(db):
    incident = IncidentORM(
        id=str(uuid.uuid4()),
        title="Test Incident",
        severity="medium",
        status="open",
        alert_ids="[]",
        attacker_ids="[]",
        escalation_level="low",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(incident)
    await db.commit()
    return incident


@pytest.mark.asyncio
async def test_list_incidents_empty(client):
    resp = await client.get("/api/incidents")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_list_incidents(client, sample_incident):
    resp = await client.get("/api/incidents")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["id"] == sample_incident.id


@pytest.mark.asyncio
async def test_list_incidents_filter(client, sample_incident):
    resp = await client.get("/api/incidents?severity=high")
    assert resp.status_code == 200
    assert len(resp.json()) == 0

    resp = await client.get("/api/incidents?status=open")
    assert resp.status_code == 200
    assert len(resp.json()) == 1


@pytest.mark.asyncio
async def test_get_incident(client, sample_incident):
    resp = await client.get(f"/api/incidents/{sample_incident.id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == sample_incident.id


@pytest.mark.asyncio
async def test_get_incident_not_found(client):
    resp = await client.get("/api/incidents/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_escalate_incident(client, sample_incident):
    resp = await client.post(
        f"/api/incidents/{sample_incident.id}/escalate",
        json={"analyst_id": "analyst-1", "new_severity": "critical"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["severity"] == "critical"
    assert data["escalation_level"] == "critical"
    assert data["assigned_to"] == "analyst-1"


@pytest.mark.asyncio
async def test_resolve_incident(client, sample_incident):
    resp = await client.post(
        f"/api/incidents/{sample_incident.id}/resolve",
        json={"analyst_id": "analyst-2", "resolution_notes": "All clear"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "resolved"
    assert data["resolution_notes"] == "All clear"
    assert data["assigned_to"] == "analyst-2"
