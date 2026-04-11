from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.services.auth_service import AuthService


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
    mock_docker = MagicMock()
    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker
    from app.routers.decoys import get_docker_client as decoy_docker
    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    real_app.dependency_overrides[decoy_docker] = lambda: mock_docker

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
async def seeded_db(db):
    svc = AuthService(db)
    await svc.register("commander1", "cmd@test.local", "CmdPass123!", "commander")
    await svc.register("analyst1", "analyst@test.local", "AnalystPass123!", "analyst")
    return db


async def _login(client: AsyncClient, username: str, password: str) -> dict:
    resp = await client.post("/api/auth/login", json={"username": username, "password": password})
    return resp.json()


async def _auth_header(client: AsyncClient, username: str, password: str) -> dict:
    tokens = await _login(client, username, password)
    return {"Authorization": f"Bearer {tokens['access_token']}"}


@pytest.mark.asyncio
async def test_create_api_key(seeded_db, client):
    headers = await _auth_header(client, "commander1", "CmdPass123!")
    resp = await client.post(
        "/api/keys",
        json={"name": "test-key", "role": "analyst"},
        headers=headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["key"].startswith("cdf_")
    assert data["name"] == "test-key"


@pytest.mark.asyncio
async def test_list_api_keys(seeded_db, client):
    headers = await _auth_header(client, "commander1", "CmdPass123!")
    await client.post(
        "/api/keys",
        json={"name": "list-key", "role": "viewer"},
        headers=headers,
    )
    resp = await client.get("/api/keys", headers=headers)
    assert resp.status_code == 200
    assert len(resp.json()) >= 1


@pytest.mark.asyncio
async def test_delete_api_key(seeded_db, client):
    headers = await _auth_header(client, "commander1", "CmdPass123!")
    create_resp = await client.post(
        "/api/keys",
        json={"name": "del-key", "role": "viewer"},
        headers=headers,
    )
    key_id = create_resp.json()["id"]
    resp = await client.delete(f"/api/keys/{key_id}", headers=headers)
    assert resp.status_code == 204


@pytest.mark.asyncio
async def test_api_key_auth_works(seeded_db, client):
    headers = await _auth_header(client, "commander1", "CmdPass123!")
    create_resp = await client.post(
        "/api/keys",
        json={"name": "auth-key", "role": "commander"},
        headers=headers,
    )
    api_key = create_resp.json()["key"]
    # Use the API key to access a protected endpoint
    resp = await client.get("/api/health", headers={"X-API-Key": api_key})
    assert resp.status_code == 200
