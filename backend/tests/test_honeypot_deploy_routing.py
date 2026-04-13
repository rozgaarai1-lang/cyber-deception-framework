"""Tests for honeypot deploy routing by deployment_mode (container vs VM)."""

from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.honeypot import SegmentORM


@pytest.fixture
def mock_docker():
    client = MagicMock()
    client.networks = MagicMock()
    client.containers = MagicMock()

    mock_network = MagicMock()
    mock_network.id = "net-test-123"
    client.networks.create.return_value = mock_network

    mock_container = MagicMock()
    mock_container.id = "container-test-123"
    mock_container.status = "running"
    mock_container.logs.return_value = b"test log line\n"
    client.containers.run.return_value = mock_container
    client.containers.get.return_value = mock_container

    return client


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session

    await engine.dispose()


@pytest_asyncio.fixture
async def segment(db_session):
    seg = SegmentORM(id="seg-1", name="Test Segment", subnet="10.0.0.0/24")
    db_session.add(seg)
    await db_session.commit()
    return seg


@pytest.fixture
def app(db_session, mock_docker):
    from app.main import app as real_app

    async def override_get_db():
        yield db_session

    def override_get_docker():
        return mock_docker

    real_app.dependency_overrides[get_db] = override_get_db

    from app.core.security import CurrentUser, get_current_user

    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")

    real_app.dependency_overrides[get_current_user] = override_auth

    from app.routers.honeypots import get_docker_client as hp_docker

    real_app.dependency_overrides[hp_docker] = override_get_docker

    yield real_app

    real_app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_deploy_vm_returns_400_when_kvm_unavailable(app, segment):
    """VM deploy should fail with 400 on a non-KVM host (e.g. Windows CI)."""
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.post(
            "/api/honeypots",
            json={
                "segment_id": "seg-1",
                "service_type": "ssh",
                "deployment_mode": "vm",
            },
        )
    assert resp.status_code == 400
    detail = resp.json()["detail"].lower()
    assert "vm deployment" in detail or "kvm" in detail


@pytest.mark.asyncio
async def test_deploy_container_still_works(app, segment):
    """Container deploy should succeed with mocked Docker."""
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.post(
            "/api/honeypots",
            json={
                "segment_id": "seg-1",
                "service_type": "ssh",
                "deployment_mode": "container",
            },
        )
    assert resp.status_code == 201
    data = resp.json()
    assert data["deployment_mode"] == "container"
    assert data["status"] == "running"
