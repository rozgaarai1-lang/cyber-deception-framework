import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.honeypot import CredentialBaitORM
from app.services.credential_manager import CredentialManager


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Service-layer tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_create_credential_bait(db):
    mgr = CredentialManager(db)
    bait = await mgr.create("admin", "P@ssw0rd!", "ssh", "Planted in /etc/shadow")
    assert bait.username == "admin"
    assert bait.password == "P@ssw0rd!"
    assert bait.service_type == "ssh"
    assert bait.source_description == "Planted in /etc/shadow"
    assert bait.times_used == 0
    assert bait.id is not None


@pytest.mark.asyncio
async def test_check_credential_miss(db):
    mgr = CredentialManager(db)
    result = await mgr.check("nobody", "wrong")
    assert result is None


@pytest.mark.asyncio
async def test_check_credential_hit(db):
    mgr = CredentialManager(db)
    await mgr.create("root", "toor", "ssh", "Decoy root password")
    hit = await mgr.check("root", "toor", source_ip="10.0.0.99")
    assert hit is not None
    assert hit.times_used == 1
    assert hit.last_used_by_ip == "10.0.0.99"
    assert hit.last_used_at is not None


@pytest.mark.asyncio
async def test_check_increments_usage(db):
    mgr = CredentialManager(db)
    await mgr.create("svc_account", "hunter2", "smb", "Share cred")
    await mgr.check("svc_account", "hunter2")
    hit = await mgr.check("svc_account", "hunter2")
    assert hit is not None
    assert hit.times_used == 2


@pytest.mark.asyncio
async def test_list_baits_for_service(db):
    mgr = CredentialManager(db)
    await mgr.create("u1", "p1", "ssh", "desc1")
    await mgr.create("u2", "p2", "http", "desc2")
    await mgr.create("u3", "p3", "ssh", "desc3")
    ssh_baits = await mgr.list_for_service("ssh")
    assert len(ssh_baits) == 2
    assert all(b.service_type == "ssh" for b in ssh_baits)


# ---------------------------------------------------------------------------
# API tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_api_create_credential(client):
    resp = await client.post("/api/credentials", json={
        "username": "deploy_user",
        "password": "s3cret",
        "service_type": "ssh",
        "source_description": "CI/CD pipeline cred",
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["username"] == "deploy_user"
    assert data["service_type"] == "ssh"
    assert data["times_used"] == 0
    assert "id" in data
    assert "created_at" in data


@pytest.mark.asyncio
async def test_api_list_credentials(client):
    await client.post("/api/credentials", json={
        "username": "u1", "password": "p1", "service_type": "ssh",
        "source_description": "d1",
    })
    await client.post("/api/credentials", json={
        "username": "u2", "password": "p2", "service_type": "http",
        "source_description": "d2",
    })
    resp = await client.get("/api/credentials")
    assert resp.status_code == 200
    assert len(resp.json()) == 2

    # Filter by service_type
    resp = await client.get("/api/credentials?service_type=ssh")
    assert resp.status_code == 200
    assert len(resp.json()) == 1
    assert resp.json()[0]["service_type"] == "ssh"


@pytest.mark.asyncio
async def test_api_check_credential(client):
    await client.post("/api/credentials", json={
        "username": "trap_user", "password": "trap_pass",
        "service_type": "smb", "source_description": "SMB share bait",
    })
    resp = await client.post("/api/credentials/check", json={
        "username": "trap_user", "password": "trap_pass",
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["match"] is True
    assert data["bait"]["times_used"] == 1


@pytest.mark.asyncio
async def test_api_check_credential_no_match(client):
    resp = await client.post("/api/credentials/check", json={
        "username": "unknown", "password": "nope",
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["match"] is False
    assert data["bait"] is None


@pytest.mark.asyncio
async def test_api_delete_credential(client):
    create_resp = await client.post("/api/credentials", json={
        "username": "del_me", "password": "bye",
        "service_type": "ssh", "source_description": "temp",
    })
    bait_id = create_resp.json()["id"]
    resp = await client.delete(f"/api/credentials/{bait_id}")
    assert resp.status_code == 204

    # Verify it's gone
    resp = await client.get("/api/credentials")
    assert resp.status_code == 200
    assert all(b["id"] != bait_id for b in resp.json())
