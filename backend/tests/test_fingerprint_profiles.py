import json
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.honeypot import FingerprintProfileORM, FingerprintProfileResponse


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
async def test_create_fingerprint_profile(client):
    resp = await client.post("/api/fingerprints", json={
        "name": "OpenSSH 8.9",
        "service_type": "ssh",
        "config": {"banner": "SSH-2.0-OpenSSH_8.9", "key_exchange": ["curve25519-sha256"]},
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "OpenSSH 8.9"
    assert data["service_type"] == "ssh"
    assert data["config"]["banner"] == "SSH-2.0-OpenSSH_8.9"
    assert "id" in data
    assert "created_at" in data


@pytest.mark.asyncio
async def test_list_fingerprint_profiles(client):
    await client.post("/api/fingerprints", json={
        "name": "Profile A", "service_type": "ssh", "config": {},
    })
    await client.post("/api/fingerprints", json={
        "name": "Profile B", "service_type": "http", "config": {},
    })
    resp = await client.get("/api/fingerprints")
    assert resp.status_code == 200
    assert len(resp.json()) == 2


@pytest.mark.asyncio
async def test_list_fingerprints_filter_by_service_type(client):
    await client.post("/api/fingerprints", json={
        "name": "SSH Profile", "service_type": "ssh", "config": {},
    })
    await client.post("/api/fingerprints", json={
        "name": "RDP Profile", "service_type": "rdp", "config": {},
    })
    resp = await client.get("/api/fingerprints?service_type=ssh")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["service_type"] == "ssh"


@pytest.mark.asyncio
async def test_get_fingerprint_profile(client):
    create_resp = await client.post("/api/fingerprints", json={
        "name": "Test Profile", "service_type": "ssh", "config": {"port": 22},
    })
    profile_id = create_resp.json()["id"]
    resp = await client.get(f"/api/fingerprints/{profile_id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == profile_id
    assert resp.json()["name"] == "Test Profile"


@pytest.mark.asyncio
async def test_get_fingerprint_not_found(client):
    resp = await client.get("/api/fingerprints/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_update_fingerprint_profile(client):
    create_resp = await client.post("/api/fingerprints", json={
        "name": "Original", "service_type": "ssh", "config": {"version": "1.0"},
    })
    profile_id = create_resp.json()["id"]
    resp = await client.put(f"/api/fingerprints/{profile_id}", json={
        "name": "Updated",
        "config": {"version": "2.0"},
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["name"] == "Updated"
    assert data["config"]["version"] == "2.0"
    assert data["service_type"] == "ssh"


@pytest.mark.asyncio
async def test_delete_fingerprint_profile(client):
    create_resp = await client.post("/api/fingerprints", json={
        "name": "ToDelete", "service_type": "http", "config": {},
    })
    profile_id = create_resp.json()["id"]
    resp = await client.delete(f"/api/fingerprints/{profile_id}")
    assert resp.status_code == 204
    # Verify gone
    resp = await client.get(f"/api/fingerprints/{profile_id}")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_fingerprint_config_json_roundtrip(db):
    config = {"banner": "SSH-2.0-OpenSSH_8.9", "algorithms": ["aes256-ctr", "aes128-ctr"]}
    profile = FingerprintProfileORM(
        id=str(uuid.uuid4()),
        name="Roundtrip Test",
        service_type="ssh",
        config=json.dumps(config),
        created_at=datetime.now(timezone.utc),
    )
    db.add(profile)
    await db.commit()
    await db.refresh(profile)

    # Verify raw DB value is a JSON string
    assert isinstance(profile.config, str)
    assert json.loads(profile.config) == config

    # Verify Pydantic schema parses it correctly
    parsed = FingerprintProfileResponse.model_validate(profile)
    assert isinstance(parsed.config, dict)
    assert parsed.config == config
