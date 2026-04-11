import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.services.containment_manager import ContainmentManager
from app.services.iptables_manager import IptablesManager


@pytest_asyncio.fixture
async def db_session(tmp_path):
    db_path = tmp_path / "test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def mock_iptables():
    ipt = AsyncMock(spec=IptablesManager)
    ipt.add_rule = AsyncMock()
    ipt.remove_rule = AsyncMock()
    ipt.flush_chain = AsyncMock()
    ipt.ensure_chain_exists = AsyncMock()
    return ipt


@pytest.fixture
def app(db_session, mock_iptables, tmp_path):
    from app.main import app as real_app

    async def override_get_db():
        yield db_session

    real_app.dependency_overrides[get_db] = override_get_db

    from app.core.security import get_current_user, CurrentUser

    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")

    real_app.dependency_overrides[get_current_user] = override_auth

    with patch("app.routers.containment.IptablesManager", return_value=mock_iptables):
        yield real_app

    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def seeded_containment(db_session, mock_iptables, tmp_path):
    from app.services.audit_logger import AuditLogger
    audit_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(db_session, audit_file)
    manager = ContainmentManager(db_session, mock_iptables, logger)
    record = await manager.isolate_segment("seg-001", "172.20.1.0/24", ttl=3600, created_by="test")
    return record


@pytest.mark.asyncio
async def test_list_containments_empty(client):
    response = await client.get("/api/containment")
    assert response.status_code == 200
    assert response.json() == []


@pytest.mark.asyncio
async def test_list_active_containments(client, seeded_containment):
    response = await client.get("/api/containment?status=active")
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["containment_type"] == "segment_isolation"
    assert data[0]["status"] == "active"


@pytest.mark.asyncio
async def test_get_containment_detail(client, seeded_containment):
    cid = seeded_containment.id
    response = await client.get(f"/api/containment/{cid}")
    assert response.status_code == 200
    data = response.json()
    assert data["containment"]["id"] == cid
    assert len(data["firewall_rules"]) == 2


@pytest.mark.asyncio
async def test_get_nonexistent_containment(client):
    response = await client.get("/api/containment/nonexistent")
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_release_containment(client, seeded_containment, mock_iptables):
    cid = seeded_containment.id
    response = await client.post(f"/api/containment/{cid}/release", json={"reason": "test release"})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "released"
    assert data["release_reason"] == "test release"
    mock_iptables.remove_rule.assert_called()


@pytest.mark.asyncio
async def test_flush_all(client, seeded_containment, mock_iptables):
    response = await client.post("/api/containment/flush")
    assert response.status_code == 200
    data = response.json()
    assert data["flushed"] == 1
    mock_iptables.flush_chain.assert_called_once()
