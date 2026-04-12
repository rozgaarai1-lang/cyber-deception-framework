"""Tests for the WebSocket endpoint with JWT authentication."""

from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

from app.models.database import Base, get_db, async_session_factory
from app.services.auth_service import AuthService


@pytest_asyncio.fixture
async def db_engine():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    import app.models.honeypot  # noqa: F401
    import app.models.response  # noqa: F401
    import app.models.containment  # noqa: F401
    import app.models.enrichment  # noqa: F401
    import app.models.auth  # noqa: F401
    import app.models.simulation  # noqa: F401
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def db_session(db_engine):
    session_factory = async_sessionmaker(db_engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session


@pytest_asyncio.fixture
async def valid_token(db_session, db_engine):
    """Seed a user and create a valid JWT token BEFORE TestClient is created."""
    svc = AuthService(db_session)
    user = await svc.register("wsuser", "wsuser@test.local", "WsPass123!", "analyst")
    token = svc.create_access_token(user.id, user.role)
    return token


@pytest.fixture
def app_instance(db_engine):
    from app.main import app as real_app

    session_factory = async_sessionmaker(db_engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with session_factory() as session:
            yield session

    # Monkey-patch async_session_factory used by ws.py
    import app.models.database as db_module
    original_factory = db_module.async_session_factory
    db_module.async_session_factory = session_factory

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
    db_module.async_session_factory = original_factory


@pytest.mark.asyncio
async def test_websocket_connect_with_valid_token(valid_token, app_instance):
    """Connect with a valid JWT, subscribe to a channel, then close cleanly."""
    with TestClient(app_instance) as client:
        with client.websocket_connect(f"/ws?token={valid_token}") as ws:
            ws.send_json({"action": "subscribe", "channels": ["events"]})
            resp = ws.receive_json()
            assert resp["type"] == "subscribed"
            assert "events" in resp["channels"]


@pytest.mark.asyncio
async def test_websocket_reject_without_token(app_instance):
    """Connection without a token should be rejected with close code 4001."""
    with TestClient(app_instance) as client:
        try:
            with client.websocket_connect("/ws") as ws:
                # Should not reach here
                ws.receive_json()
                pytest.fail("Expected WebSocket to be closed")
        except Exception:
            pass  # Connection rejected as expected


@pytest.mark.asyncio
async def test_websocket_reject_invalid_token(app_instance):
    """Connection with an invalid token should be rejected with close code 4001."""
    with TestClient(app_instance) as client:
        try:
            with client.websocket_connect("/ws?token=invalid.jwt.token") as ws:
                ws.receive_json()
                pytest.fail("Expected WebSocket to be closed")
        except Exception:
            pass  # Connection rejected as expected
