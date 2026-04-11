import json
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.honeypot import (
    CredentialBaitORM,
    FingerprintProfileORM,
    SegmentORM,
)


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


@pytest.fixture
def app(db_session, mock_docker):
    from app.main import app as real_app

    async def override_get_db():
        yield db_session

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


async def _seed_segment(client):
    await client.post("/api/segments", json={
        "id": "seg-001",
        "name": "Test Segment",
        "subnet": "172.20.1.0/24",
    })


@pytest.mark.asyncio
async def test_deploy_with_fingerprint(client, db_session, mock_docker):
    """Deploy a honeypot with a fingerprint profile and verify env injection."""
    await _seed_segment(client)

    fp = FingerprintProfileORM(
        id="fp-001",
        name="Linux SSH",
        service_type="ssh",
        config=json.dumps({"hostname": "prod-web-03", "ssh_banner": "OpenSSH_8.9"}),
    )
    db_session.add(fp)
    await db_session.commit()

    response = await client.post("/api/honeypots", json={
        "segment_id": "seg-001",
        "service_type": "ssh",
        "fingerprint_profile_id": "fp-001",
    })
    assert response.status_code == 201
    data = response.json()
    assert data["fingerprint_profile_id"] == "fp-001"
    assert data["container_id"] == "container-test-123"

    # Verify fingerprint env vars were passed to Docker
    call_kwargs = mock_docker.containers.run.call_args
    env = call_kwargs.kwargs.get("environment") or call_kwargs[1].get("environment")
    assert env["CDF_HOSTNAME"] == "prod-web-03"
    assert env["CDF_SSH_BANNER"] == "OpenSSH_8.9"


@pytest.mark.asyncio
async def test_deploy_with_credentials(client, db_session):
    """Deploy a honeypot with credential bait IDs and verify they are stored."""
    await _seed_segment(client)

    cred = CredentialBaitORM(
        id="cred-001",
        username="admin",
        password="P@ssw0rd",
        service_type="ssh",
        source_description="leaked database",
    )
    db_session.add(cred)
    await db_session.commit()

    response = await client.post("/api/honeypots", json={
        "segment_id": "seg-001",
        "service_type": "ssh",
        "credential_bait_ids": ["cred-001"],
    })
    assert response.status_code == 201
    data = response.json()
    assert data["credential_bait_ids"] == ["cred-001"]


@pytest.mark.asyncio
async def test_deploy_without_fingerprint_still_works(client):
    """Deploy a honeypot without fingerprint — backwards compatible."""
    await _seed_segment(client)

    response = await client.post("/api/honeypots", json={
        "segment_id": "seg-001",
        "service_type": "ssh",
    })
    assert response.status_code == 201
    data = response.json()
    assert data["fingerprint_profile_id"] is None
    assert data["credential_bait_ids"] == []
    assert data["status"] == "running"
