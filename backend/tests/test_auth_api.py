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


@pytest.mark.asyncio
async def test_login_success(seeded_db, client):
    resp = await client.post("/api/auth/login", json={"username": "commander1", "password": "CmdPass123!"})
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["role"] == "commander"


@pytest.mark.asyncio
async def test_login_wrong_password(seeded_db, client):
    resp = await client.post("/api/auth/login", json={"username": "commander1", "password": "wrong"})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_refresh_token(seeded_db, client):
    tokens = await _login(client, "commander1", "CmdPass123!")
    resp = await client.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert data["role"] == "commander"


@pytest.mark.asyncio
async def test_register_by_commander(seeded_db, client):
    tokens = await _login(client, "commander1", "CmdPass123!")
    resp = await client.post(
        "/api/auth/register",
        json={"username": "newuser", "email": "new@test.local", "password": "NewPassWord1!xx", "role": "viewer"},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert resp.status_code == 201
    assert resp.json()["username"] == "newuser"


@pytest.mark.asyncio
async def test_register_by_analyst_forbidden(seeded_db, client):
    tokens = await _login(client, "analyst1", "AnalystPass123!")
    resp = await client.post(
        "/api/auth/register",
        json={"username": "blocked", "email": "blocked@test.local", "password": "BlockedPass1!x", "role": "viewer"},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_get_me(seeded_db, client):
    tokens = await _login(client, "analyst1", "AnalystPass123!")
    resp = await client.get("/api/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert resp.status_code == 200
    assert resp.json()["username"] == "analyst1"


@pytest.mark.asyncio
async def test_change_password(seeded_db, client):
    tokens = await _login(client, "analyst1", "AnalystPass123!")
    resp = await client.put(
        "/api/auth/me/password",
        json={"current_password": "AnalystPass123!", "new_password": "NewAnalyst1!x"},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert resp.status_code == 200
    # Login with new password
    resp2 = await client.post("/api/auth/login", json={"username": "analyst1", "password": "NewAnalyst1!x"})
    assert resp2.status_code == 200


@pytest.mark.asyncio
async def test_unauthenticated_me(client):
    resp = await client.get("/api/auth/me")
    assert resp.status_code == 401
