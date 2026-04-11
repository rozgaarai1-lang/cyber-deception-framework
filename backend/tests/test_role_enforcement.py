"""Tests that verify role-based auth enforcement across all API endpoints."""

from unittest.mock import AsyncMock, MagicMock, patch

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
    mock_network = MagicMock()
    mock_network.id = "net-test-123"
    mock_docker.networks.create.return_value = mock_network
    mock_container = MagicMock()
    mock_container.id = "container-test-123"
    mock_container.status = "running"
    mock_docker.containers.run.return_value = mock_container

    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker
    from app.routers.decoys import get_docker_client as decoy_docker

    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    real_app.dependency_overrides[decoy_docker] = lambda: mock_docker

    # NOTE: No auth override — we use real tokens for these tests

    # Mock IptablesManager to avoid subprocess calls on Windows
    mock_ipt = AsyncMock()
    mock_ipt.flush_chain = AsyncMock()
    mock_ipt.ensure_chain_exists = AsyncMock()

    with patch("app.routers.containment.IptablesManager", return_value=mock_ipt):
        yield real_app

    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def tokens(db, client):
    """Register 4 users (one per role) and return dict of role -> access token."""
    svc = AuthService(db)
    result = {}
    for role in ("viewer", "analyst", "responder", "commander"):
        user = await svc.register(
            username=f"test_{role}",
            email=f"{role}@test.com",
            password="TestPass123!",
            role=role,
        )
        token = svc.create_access_token(user.id, user.role)
        result[role] = token
    return result


def _auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# 1. Unauthenticated request gets 401
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_unauthenticated_gets_401(client):
    resp = await client.get("/api/alerts")
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# 2. Health endpoint is public (no auth required)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_health_no_auth(client):
    resp = await client.get("/api/health")
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# 3. Viewer can list alerts
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_viewer_can_list_alerts(client, tokens):
    resp = await client.get("/api/alerts", headers=_auth_header(tokens["viewer"]))
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# 4. Viewer can list incidents
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_viewer_can_list_incidents(client, tokens):
    resp = await client.get("/api/incidents", headers=_auth_header(tokens["viewer"]))
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# 5. Viewer cannot acknowledge alert (requires analyst)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_viewer_cannot_acknowledge_alert(client, tokens):
    resp = await client.post(
        "/api/alerts/fake/acknowledge",
        json={"analyst_id": "x"},
        headers=_auth_header(tokens["viewer"]),
    )
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# 6. Viewer cannot deploy honeypot (requires responder)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_viewer_cannot_deploy_honeypot(client, tokens):
    resp = await client.post(
        "/api/honeypots",
        json={"segment_id": "seg-1", "service_type": "ssh"},
        headers=_auth_header(tokens["viewer"]),
    )
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# 7. Analyst cannot deploy honeypot (requires responder)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_analyst_cannot_deploy_honeypot(client, tokens):
    resp = await client.post(
        "/api/honeypots",
        json={"segment_id": "seg-1", "service_type": "ssh"},
        headers=_auth_header(tokens["analyst"]),
    )
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# 8. Responder can deploy honeypot (not 403 — may be 404 for missing segment)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_responder_can_deploy_honeypot(client, tokens):
    resp = await client.post(
        "/api/honeypots",
        json={"segment_id": "seg-1", "service_type": "ssh"},
        headers=_auth_header(tokens["responder"]),
    )
    assert resp.status_code != 403


# ---------------------------------------------------------------------------
# 9. Commander can flush containment (not 403)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_commander_can_flush_containment(client, tokens):
    resp = await client.post(
        "/api/containment/flush",
        headers=_auth_header(tokens["commander"]),
    )
    # Not 403 — may succeed or fail for other reasons
    assert resp.status_code != 403


# ---------------------------------------------------------------------------
# 10. Responder cannot flush containment (requires commander)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_responder_cannot_flush_containment(client, tokens):
    resp = await client.post(
        "/api/containment/flush",
        headers=_auth_header(tokens["responder"]),
    )
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# 11. Viewer can get SIEM connectors
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_viewer_can_get_siem_connectors(client, tokens):
    resp = await client.get(
        "/api/siem/connectors",
        headers=_auth_header(tokens["viewer"]),
    )
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# 12. Analyst cannot create SIEM connector (requires commander)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_analyst_cannot_create_siem_connector(client, tokens):
    resp = await client.post(
        "/api/siem/connectors",
        json={
            "name": "Test",
            "connector_type": "webhook",
            "config": {"url": "http://example.com"},
        },
        headers=_auth_header(tokens["analyst"]),
    )
    assert resp.status_code == 403
