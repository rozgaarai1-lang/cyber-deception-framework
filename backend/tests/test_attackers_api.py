import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM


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
async def sample_attacker(db):
    attacker = AttackerProfileORM(
        id=str(uuid.uuid4()),
        ip_address="192.168.1.100",
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
        total_events=10,
        threat_score=0.75,
        ttps='["T1059"]',
        known_threat_intel="{}",
        false_positive=False,
    )
    db.add(attacker)
    await db.commit()
    return attacker


@pytest_asyncio.fixture
async def attacker_with_sessions(db, sample_attacker):
    session1 = AttackerSessionORM(
        id=str(uuid.uuid4()),
        attacker_id=sample_attacker.id,
        honeypot_id="hp-001",
        event_ids="[]",
        started_at=datetime.now(timezone.utc),
        techniques_observed='["T1059"]',
        interaction_depth="medium",
        deception_awareness_score=0.3,
    )
    db.add(session1)
    await db.commit()
    return sample_attacker, [session1]


@pytest.mark.asyncio
async def test_list_attackers_empty(client):
    resp = await client.get("/api/attackers")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_list_attackers(client, sample_attacker):
    resp = await client.get("/api/attackers")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["id"] == sample_attacker.id


@pytest.mark.asyncio
async def test_get_attacker(client, sample_attacker):
    resp = await client.get(f"/api/attackers/{sample_attacker.id}")
    assert resp.status_code == 200
    assert resp.json()["ip_address"] == "192.168.1.100"


@pytest.mark.asyncio
async def test_get_attacker_not_found(client):
    resp = await client.get("/api/attackers/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_list_attacker_sessions(client, attacker_with_sessions):
    attacker, sessions = attacker_with_sessions
    resp = await client.get(f"/api/attackers/{attacker.id}/sessions")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["honeypot_id"] == "hp-001"


@pytest.mark.asyncio
async def test_list_sessions_attacker_not_found(client):
    resp = await client.get("/api/attackers/nonexistent/sessions")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_add_attacker_note(client, sample_attacker):
    resp = await client.post(
        f"/api/attackers/{sample_attacker.id}/notes",
        json={"analyst_id": "analyst-1", "note": "Suspicious activity observed"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "[analyst-1] Suspicious activity observed" in data["notes"]


@pytest.mark.asyncio
async def test_mark_attacker_false_positive(client, sample_attacker):
    resp = await client.post(
        f"/api/attackers/{sample_attacker.id}/false-positive",
        json={"analyst_id": "analyst-2"},
    )
    assert resp.status_code == 200
    assert resp.json()["false_positive"] is True
