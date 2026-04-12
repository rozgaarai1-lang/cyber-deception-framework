import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.models.forensics import ForensicArtifactORM
from app.models.honeypot import HoneypotLogEntryORM
from app.services.forensic_service import ForensicService


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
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
async def sample_data(db, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.forensic_service.settings.artifacts_dir", str(tmp_path))
    now = datetime.now(timezone.utc)
    attacker_id = str(uuid.uuid4())

    profile = AttackerProfileORM(
        id=attacker_id,
        ip_address="10.0.0.99",
        first_seen=now,
        last_seen=now,
        total_events=5,
        threat_score=0.8,
    )
    db.add(profile)

    session = AttackerSessionORM(
        id=str(uuid.uuid4()),
        attacker_id=attacker_id,
        honeypot_id="hp-1",
        started_at=now,
        ended_at=now,
        techniques_observed='["T1059"]',
    )
    db.add(session)

    log = HoneypotLogEntryORM(
        id=str(uuid.uuid4()),
        honeypot_id="hp-1",
        service_type="cowrie",
        timestamp=now,
        source_ip="10.0.0.99",
        event_type="ssh_login_attempt",
        details='{"username":"root","success":false}',
    )
    db.add(log)
    await db.commit()

    svc = ForensicService(db)
    art = await svc.capture_artifact("hp-1", attacker_id, session.id, b"MZmalware", "payload.exe")

    return {"attacker_id": attacker_id, "session_id": session.id, "artifact": art, "tmp_path": tmp_path}


@pytest.mark.asyncio
async def test_get_timeline(client, sample_data):
    resp = await client.get(f"/api/forensics/timeline/{sample_data['attacker_id']}")
    assert resp.status_code == 200
    data = resp.json()
    entry_types = [e["entry_type"] for e in data]
    assert "session_start" in entry_types
    assert "session_end" in entry_types
    assert "log_entry" in entry_types
    assert "artifact" in entry_types
    assert "enrichment" in entry_types


@pytest.mark.asyncio
async def test_get_session_timeline(client, sample_data):
    resp = await client.get(
        f"/api/forensics/timeline/{sample_data['attacker_id']}/{sample_data['session_id']}"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) > 0


@pytest.mark.asyncio
async def test_get_timeline_empty(client):
    resp = await client.get("/api/forensics/timeline/nonexistent")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_list_artifacts(client, sample_data):
    resp = await client.get("/api/forensics/artifacts")
    assert resp.status_code == 200
    assert len(resp.json()) == 1


@pytest.mark.asyncio
async def test_list_artifacts_filter(client, sample_data):
    resp = await client.get(f"/api/forensics/artifacts?attacker_id={sample_data['attacker_id']}")
    assert resp.status_code == 200
    assert len(resp.json()) == 1

    resp2 = await client.get("/api/forensics/artifacts?attacker_id=nonexistent")
    assert resp2.status_code == 200
    assert len(resp2.json()) == 0


@pytest.mark.asyncio
async def test_get_artifact_metadata(client, sample_data):
    sha = sample_data["artifact"].sha256
    resp = await client.get(f"/api/forensics/artifacts/{sha}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["sha256"] == sha
    assert data["file_name"] == "payload.exe"
    assert data["file_type"] == "PE32"


@pytest.mark.asyncio
async def test_get_artifact_not_found(client):
    resp = await client.get(f"/api/forensics/artifacts/{'0' * 64}")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_download_artifact(client, sample_data):
    sha = sample_data["artifact"].sha256
    resp = await client.get(f"/api/forensics/artifacts/{sha}/download")
    assert resp.status_code == 200
    assert resp.content == b"MZmalware"
    assert "attachment" in resp.headers.get("content-disposition", "")
