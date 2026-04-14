"""Tests for the campaigns API router."""

import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db

# Import all model modules so create_all picks up every table
import app.models.honeypot  # noqa: F401
import app.models.response  # noqa: F401
import app.models.containment  # noqa: F401
import app.models.enrichment  # noqa: F401
import app.models.auth  # noqa: F401
import app.models.simulation  # noqa: F401
import app.models.forensics  # noqa: F401
import app.models.hardening  # noqa: F401
import app.models.vm_image  # noqa: F401
import app.models.campaign  # noqa: F401

from app.models.campaign import DeceptionCampaignORM


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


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


@pytest.fixture
def app(db, mock_docker):
    from app.main import app as real_app

    async def override_get_db():
        yield db

    def override_get_docker():
        return mock_docker

    real_app.dependency_overrides[get_db] = override_get_db

    from app.core.security import get_current_user, CurrentUser

    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")

    real_app.dependency_overrides[get_current_user] = override_auth

    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker
    from app.routers.decoys import get_docker_client as decoy_docker

    real_app.dependency_overrides[seg_docker] = override_get_docker
    real_app.dependency_overrides[hp_docker] = override_get_docker
    real_app.dependency_overrides[sug_docker] = override_get_docker
    real_app.dependency_overrides[decoy_docker] = override_get_docker

    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _seed_campaign(db: AsyncSession, cid: str, status: str = "active") -> DeceptionCampaignORM:
    now = datetime.now(timezone.utc)
    campaign = DeceptionCampaignORM(
        id=cid,
        title=f"Campaign {cid}",
        status=status,
        trigger_type="manual",
        trigger_rule="[]",
        incident_id=None,
        attacker_id="atk-1",
        target_segments=json.dumps(["seg-1"]),
        campaign_config=json.dumps({"name": "test"}),
        deployed_resources=json.dumps({"honeypots": [], "credentials": [], "decoys": []}),
        breadcrumb_chain=json.dumps([]),
        ttl_seconds=7200,
        cooldown_seconds=1800,
        expires_at=now + timedelta(hours=2),
        created_at=now,
        updated_at=now,
    )
    db.add(campaign)
    await db.commit()
    return campaign


# ------------------------------------------------------------------
# 1. List campaigns
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_list_campaigns(client, db):
    await _seed_campaign(db, "c-1", "active")
    await _seed_campaign(db, "c-2", "completed")
    resp = await client.get("/api/campaigns")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 2


# ------------------------------------------------------------------
# 2. List campaigns with status filter
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_list_campaigns_filter_status(client, db):
    await _seed_campaign(db, "c-3", "active")
    await _seed_campaign(db, "c-4", "completed")
    resp = await client.get("/api/campaigns?status=active")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["status"] == "active"


# ------------------------------------------------------------------
# 3. Get campaign
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_campaign(client, db):
    await _seed_campaign(db, "c-5", "active")
    resp = await client.get("/api/campaigns/c-5")
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == "c-5"
    assert isinstance(data["deployed_resources"], dict)
    assert "honeypots" in data["deployed_resources"]


# ------------------------------------------------------------------
# 4. Get campaign not found
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_campaign_not_found(client):
    resp = await client.get("/api/campaigns/nonexistent")
    assert resp.status_code == 404


# ------------------------------------------------------------------
# 5. Pause campaign
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pause_campaign(client, db):
    await _seed_campaign(db, "c-6", "active")
    resp = await client.post(
        "/api/campaigns/c-6/pause",
        json={"analyst_id": "analyst-1"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "paused"


# ------------------------------------------------------------------
# 6. Resume campaign
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_resume_campaign(client, db):
    await _seed_campaign(db, "c-7", "paused")
    resp = await client.post(
        "/api/campaigns/c-7/resume",
        json={"analyst_id": "analyst-1"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "active"


# ------------------------------------------------------------------
# 7. Teardown campaign
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_teardown_campaign(client, db):
    await _seed_campaign(db, "c-8", "active")
    resp = await client.post(
        "/api/campaigns/c-8/teardown",
        json={"analyst_id": "analyst-1", "reason": "test teardown"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "completed"
    assert resp.json()["completed_at"] is not None


# ------------------------------------------------------------------
# 8. List templates
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_list_templates(client):
    resp = await client.get("/api/campaigns/templates")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 3
    ids = [t["id"] for t in data]
    assert "lateral_movement_trap" in ids
    assert "apt_engagement" in ids
    assert "rapid_response" in ids
