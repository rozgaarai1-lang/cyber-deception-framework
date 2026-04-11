import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import AlertORM, AttackerProfileORM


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
async def sample_alert(db):
    alert = AlertORM(
        id=str(uuid.uuid4()),
        title="Test Alert",
        severity="high",
        status="open",
        source_event_ids="[]",
        enrichment_data="{}",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(alert)
    await db.commit()
    return alert


@pytest_asyncio.fixture
async def alert_with_attacker(db):
    attacker = AttackerProfileORM(
        id=str(uuid.uuid4()),
        ip_address="10.0.0.99",
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
        total_events=5,
        threat_score=0.8,
        false_positive=False,
    )
    db.add(attacker)
    alert = AlertORM(
        id=str(uuid.uuid4()),
        title="Attacker Alert",
        severity="critical",
        status="open",
        source_event_ids="[]",
        enrichment_data="{}",
        attacker_id=attacker.id,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(alert)
    await db.commit()
    return alert, attacker


@pytest.mark.asyncio
async def test_list_alerts_empty(client):
    resp = await client.get("/api/alerts")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_list_alerts(client, sample_alert):
    resp = await client.get("/api/alerts")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["id"] == sample_alert.id


@pytest.mark.asyncio
async def test_list_alerts_filter_severity(client, sample_alert):
    resp = await client.get("/api/alerts?severity=low")
    assert resp.status_code == 200
    assert len(resp.json()) == 0

    resp = await client.get("/api/alerts?severity=high")
    assert resp.status_code == 200
    assert len(resp.json()) == 1


@pytest.mark.asyncio
async def test_get_alert(client, sample_alert):
    resp = await client.get(f"/api/alerts/{sample_alert.id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == sample_alert.id


@pytest.mark.asyncio
async def test_get_alert_not_found(client):
    resp = await client.get("/api/alerts/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_acknowledge_alert(client, sample_alert):
    resp = await client.post(
        f"/api/alerts/{sample_alert.id}/acknowledge",
        json={"analyst_id": "analyst-1"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "acknowledged"
    assert data["acknowledged_by"] == "analyst-1"


@pytest.mark.asyncio
async def test_resolve_alert(client, sample_alert):
    resp = await client.post(
        f"/api/alerts/{sample_alert.id}/resolve",
        json={"analyst_id": "analyst-2", "notes": "resolved it"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "resolved"
    assert data["resolved_by"] == "analyst-2"


@pytest.mark.asyncio
async def test_false_positive_marks_attacker(client, alert_with_attacker, db):
    alert, attacker = alert_with_attacker
    resp = await client.post(
        f"/api/alerts/{alert.id}/false-positive",
        json={"analyst_id": "analyst-3"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "false_positive"
    assert data["resolved_by"] == "analyst-3"

    # Verify attacker was marked
    from sqlalchemy import select
    result = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.id == attacker.id))
    updated = result.scalar_one()
    assert updated.false_positive is True


@pytest.mark.asyncio
async def test_suppress_alert(client, sample_alert):
    resp = await client.post(
        f"/api/alerts/{sample_alert.id}/suppress",
        json={"duration_minutes": 60},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "suppressed"
    assert data["suppressed_until"] is not None
