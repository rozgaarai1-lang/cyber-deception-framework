import json
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch, MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import SIEMConnectorConfigORM
from app.services.siem.connectors import DispatchResult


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
async def sample_connector(db):
    connector = SIEMConnectorConfigORM(
        id=str(uuid.uuid4()),
        name="Test Webhook",
        connector_type="webhook",
        config=json.dumps({"url": "http://example.com/hook", "headers": {}}),
        enabled=True,
        health_status="unknown",
        error_count=0,
        created_at=datetime.now(timezone.utc),
    )
    db.add(connector)
    await db.commit()
    return connector


@pytest.mark.asyncio
async def test_list_connectors_empty(client):
    resp = await client.get("/api/siem/connectors")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_create_connector(client):
    resp = await client.post(
        "/api/siem/connectors",
        json={
            "name": "My Splunk",
            "connector_type": "splunk_hec",
            "config": {"endpoint": "https://splunk.local:8088", "token": "abc123"},
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "My Splunk"
    assert data["connector_type"] == "splunk_hec"
    assert data["enabled"] is True


@pytest.mark.asyncio
async def test_list_connectors(client, sample_connector):
    resp = await client.get("/api/siem/connectors")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["id"] == sample_connector.id


@pytest.mark.asyncio
async def test_update_connector(client, sample_connector):
    resp = await client.put(
        f"/api/siem/connectors/{sample_connector.id}",
        json={"name": "Updated Webhook", "enabled": False},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["name"] == "Updated Webhook"
    assert data["enabled"] is False


@pytest.mark.asyncio
async def test_update_connector_not_found(client):
    resp = await client.put(
        "/api/siem/connectors/nonexistent",
        json={"name": "Nope"},
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_delete_connector(client, sample_connector):
    resp = await client.delete(f"/api/siem/connectors/{sample_connector.id}")
    assert resp.status_code == 204

    # Verify deleted
    resp = await client.get("/api/siem/connectors")
    assert len(resp.json()) == 0


@pytest.mark.asyncio
async def test_health_check(client, sample_connector):
    with patch("app.routers.siem.CONNECTOR_CLASSES") as mock_classes:
        mock_instance = MagicMock()
        mock_instance.health_check = AsyncMock(return_value="healthy")
        mock_cls = MagicMock(return_value=mock_instance)
        mock_classes.get.return_value = mock_cls

        resp = await client.get(f"/api/siem/connectors/{sample_connector.id}/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["connector_id"] == sample_connector.id
        assert data["health_status"] == "healthy"


@pytest.mark.asyncio
async def test_test_connector(client, sample_connector):
    with patch("app.routers.siem.CONNECTOR_CLASSES") as mock_classes:
        mock_instance = MagicMock()
        mock_instance.serialize.return_value = b'{"test": true}'
        mock_instance.dispatch = AsyncMock(return_value=DispatchResult(success=True))
        mock_cls = MagicMock(return_value=mock_instance)
        mock_classes.get.return_value = mock_cls

        resp = await client.post(f"/api/siem/connectors/{sample_connector.id}/test")
        assert resp.status_code == 200
        data = resp.json()
        assert data["success"] is True


@pytest.mark.asyncio
async def test_test_connector_not_found(client):
    resp = await client.post("/api/siem/connectors/nonexistent/test")
    assert resp.status_code == 404
