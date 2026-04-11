from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
# Import all ORM models so they register with Base.metadata before create_all
import app.models.honeypot  # noqa: F401
import app.models.response  # noqa: F401


@pytest_asyncio.fixture
async def db_session(tmp_path):
    db_file = tmp_path / "test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def playbook_dir(tmp_path: Path) -> Path:
    d = tmp_path / "playbooks"
    d.mkdir()
    (d / "test_pb.yml").write_text("""
id: test_pb
name: "Test"
description: "Test playbook"
enabled: true
trigger:
  event_type: "engagement_threshold"
  conditions:
    - field: "payload.interactions_24h"
      operator: "gte"
      value: 10
actions:
  - type: "log_only"
    escalation: "low"
    params:
      message: "Triggered on {source}"
""")
    return d


@pytest.fixture
def app(db_session, playbook_dir, tmp_path):
    import app.core.config as config_module
    import app.routers.events as events_module
    import app.routers.audit as audit_module
    import app.routers.playbooks_api as playbooks_module
    import app.routers.approvals as approvals_module

    audit_log_file = str(tmp_path / "audit.jsonl")
    playbooks_dir_str = str(playbook_dir)

    original_settings = config_module.settings

    # Patch settings attributes directly
    config_module.settings.playbooks_dir = playbooks_dir_str
    config_module.settings.audit_log_file = audit_log_file

    from app.main import app as real_app

    async def override_get_db():
        yield db_session

    real_app.dependency_overrides[get_db] = override_get_db

    from app.core.security import get_current_user, CurrentUser

    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")

    real_app.dependency_overrides[get_current_user] = override_auth
    yield real_app
    real_app.dependency_overrides.clear()

    # Restore original values
    config_module.settings.playbooks_dir = original_settings.playbooks_dir
    config_module.settings.audit_log_file = original_settings.audit_log_file


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest.mark.asyncio
async def test_ingest_event(client):
    response = await client.post("/api/events", json={
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 60, "unique_attackers_24h": 5},
    })
    assert response.status_code == 201
    data = response.json()
    assert data["event_type"] == "engagement_threshold"
    assert data["processed"] is True


@pytest.mark.asyncio
async def test_list_events(client):
    await client.post("/api/events", json={
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "low",
        "payload": {"interactions_24h": 5},
    })
    response = await client.get("/api/events")
    assert response.status_code == 200
    assert len(response.json()) == 1


@pytest.mark.asyncio
async def test_list_playbooks(client):
    response = await client.get("/api/playbooks")
    assert response.status_code == 200
    data = response.json()
    assert len(data) >= 1
    assert any(pb["id"] == "test_pb" for pb in data)


@pytest.mark.asyncio
async def test_get_playbook(client):
    response = await client.get("/api/playbooks/test_pb")
    assert response.status_code == 200
    data = response.json()
    assert data["playbook"]["id"] == "test_pb"
    assert "recent_executions" in data


@pytest.mark.asyncio
async def test_disable_enable_playbook(client):
    response = await client.post("/api/playbooks/test_pb/disable")
    assert response.status_code == 200
    assert response.json()["enabled"] is False
    response = await client.post("/api/playbooks/test_pb/enable")
    assert response.status_code == 200
    assert response.json()["enabled"] is True


@pytest.mark.asyncio
async def test_audit_query(client):
    await client.post("/api/events", json={
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 60, "unique_attackers_24h": 5},
    })
    response = await client.get("/api/audit")
    assert response.status_code == 200
    entries = response.json()
    assert len(entries) >= 1


@pytest.mark.asyncio
async def test_audit_verify(client):
    await client.post("/api/events", json={
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 60, "unique_attackers_24h": 5},
    })
    response = await client.get("/api/audit/verify")
    assert response.status_code == 200
    data = response.json()
    assert data["chain_intact"] is True


@pytest.mark.asyncio
async def test_approval_list_empty(client):
    response = await client.get("/api/approvals")
    assert response.status_code == 200
    assert response.json() == []
