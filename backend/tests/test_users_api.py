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


@pytest.fixture(autouse=True)
def clear_rate_limit():
    from app.routers.auth import _login_attempts
    _login_attempts.clear()
    yield
    _login_attempts.clear()


async def _login(client: AsyncClient, username: str, password: str) -> dict:
    resp = await client.post("/api/auth/login", json={"username": username, "password": password})
    return resp.json()


async def _auth_header(client: AsyncClient, username: str, password: str) -> dict:
    tokens = await _login(client, username, password)
    return {"Authorization": f"Bearer {tokens['access_token']}"}


@pytest.mark.asyncio
async def test_list_users(seeded_db, client):
    headers = await _auth_header(client, "commander1", "CmdPass123!")
    resp = await client.get("/api/users", headers=headers)
    assert resp.status_code == 200
    assert len(resp.json()) >= 2


@pytest.mark.asyncio
async def test_list_users_forbidden_for_analyst(seeded_db, client):
    headers = await _auth_header(client, "analyst1", "AnalystPass123!")
    resp = await client.get("/api/users", headers=headers)
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_get_user(seeded_db, client):
    headers = await _auth_header(client, "commander1", "CmdPass123!")
    users_resp = await client.get("/api/users", headers=headers)
    user_id = users_resp.json()[0]["id"]
    resp = await client.get(f"/api/users/{user_id}", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["id"] == user_id


@pytest.mark.asyncio
async def test_change_user_role(seeded_db, client):
    headers = await _auth_header(client, "commander1", "CmdPass123!")
    users_resp = await client.get("/api/users", headers=headers)
    analyst = [u for u in users_resp.json() if u["role"] == "analyst"][0]
    resp = await client.put(
        f"/api/users/{analyst['id']}/role",
        json={"role": "responder"},
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json()["role"] == "responder"


@pytest.mark.asyncio
async def test_deactivate_user(seeded_db, client):
    headers = await _auth_header(client, "commander1", "CmdPass123!")
    users_resp = await client.get("/api/users", headers=headers)
    analyst = [u for u in users_resp.json() if u["role"] == "analyst"][0]
    resp = await client.put(
        f"/api/users/{analyst['id']}/active",
        json={"is_active": False},
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json()["is_active"] is False


@pytest.mark.asyncio
async def test_delete_user(seeded_db, client):
    headers = await _auth_header(client, "commander1", "CmdPass123!")
    users_resp = await client.get("/api/users", headers=headers)
    analyst = [u for u in users_resp.json() if u["role"] == "analyst"][0]
    resp = await client.delete(f"/api/users/{analyst['id']}", headers=headers)
    assert resp.status_code == 204
