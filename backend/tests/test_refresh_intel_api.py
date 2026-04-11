"""Tests for the threat-intel refresh endpoint."""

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

from app.models.enrichment import AttackerProfileORM
from app.services.enrichment.threat_feeds import FeedResult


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


# ------------------------------------------------------------------
# 1. Refresh intel endpoint
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_refresh_intel_endpoint(client, db):
    profile_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    profile = AttackerProfileORM(
        id=profile_id,
        ip_address="198.51.100.1",
        first_seen=now - timedelta(hours=2),
        last_seen=now,
        total_events=5,
        threat_score=0.5,
    )
    db.add(profile)
    await db.commit()

    feed_result = FeedResult(
        provider="abuseipdb",
        is_malicious=True,
        confidence=0.9,
        raw_data={"score": 90},
    )

    with patch(
        "app.routers.attackers.ThreatIntelProvider"
    ) as MockProvider:
        instance = MockProvider.return_value
        instance.enrich = AsyncMock(return_value=MagicMock(
            data={
                "cached": False,
                "is_known_malicious": True,
                "intel": {"abuseipdb": {"score": 90}, "cached_at": now.isoformat()},
            }
        ))

        resp = await client.post(f"/api/attackers/{profile_id}/refresh-intel")

    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == profile_id
    assert data["is_known_malicious"] is True


# ------------------------------------------------------------------
# 2. Refresh intel not found
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_refresh_intel_not_found(client):
    fake_id = str(uuid.uuid4())
    resp = await client.post(f"/api/attackers/{fake_id}/refresh-intel")
    assert resp.status_code == 404
