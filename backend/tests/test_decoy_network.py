import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.honeypot import DecoyServiceORM, SegmentORM
from app.services.decoy_network import DecoyNetworkManager


# ---- Fixtures ----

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
def mock_docker():
    client = MagicMock()
    container = MagicMock()
    container.id = "fake-container-id-1234"
    client.containers.run.return_value = container
    client.containers.get.return_value = container
    return client


@pytest_asyncio.fixture
async def segment(db):
    seg = SegmentORM(
        id="seg-test-1",
        name="Test Segment",
        subnet="10.0.1.0/24",
        created_at=datetime.now(timezone.utc),
    )
    db.add(seg)
    await db.commit()
    return seg


@pytest.fixture
def app(db, mock_docker):
    from app.main import app as real_app

    async def override_get_db():
        yield db

    real_app.dependency_overrides[get_db] = override_get_db

    from app.core.security import get_current_user, CurrentUser

    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")

    real_app.dependency_overrides[get_current_user] = override_auth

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


# ---- Service-level tests ----

@pytest.mark.asyncio
async def test_deploy_decoy_service(db, mock_docker, segment):
    mgr = DecoyNetworkManager(mock_docker, db)
    decoy = await mgr.deploy_decoy("seg-test-1", "10.0.1.50", "echo_http")

    assert decoy.segment_id == "seg-test-1"
    assert decoy.ip_address == "10.0.1.50"
    assert decoy.decoy_type == "echo_http"
    assert decoy.container_id == "fake-container-id-1234"
    assert decoy.status == "running"
    assert decoy.id is not None
    assert decoy.created_at is not None
    mock_docker.containers.run.assert_called_once()


@pytest.mark.asyncio
async def test_deploy_decoy_icmp_responder(db, mock_docker, segment):
    mgr = DecoyNetworkManager(mock_docker, db)
    decoy = await mgr.deploy_decoy("seg-test-1", "10.0.1.51", "icmp_responder")

    assert decoy.decoy_type == "icmp_responder"
    assert decoy.status == "running"
    mock_docker.containers.run.assert_called_once()


@pytest.mark.asyncio
async def test_list_decoys_for_segment(db, mock_docker, segment):
    mgr = DecoyNetworkManager(mock_docker, db)
    await mgr.deploy_decoy("seg-test-1", "10.0.1.50", "echo_http")
    # Reset mock so second call also returns a container
    container2 = MagicMock()
    container2.id = "fake-container-id-5678"
    mock_docker.containers.run.return_value = container2
    await mgr.deploy_decoy("seg-test-1", "10.0.1.51", "dns_responder")

    decoys = await mgr.list_for_segment("seg-test-1")
    assert len(decoys) == 2
    types = {d.decoy_type for d in decoys}
    assert types == {"echo_http", "dns_responder"}


@pytest.mark.asyncio
async def test_remove_decoy(db, mock_docker, segment):
    mgr = DecoyNetworkManager(mock_docker, db)
    decoy = await mgr.deploy_decoy("seg-test-1", "10.0.1.50", "echo_http")
    decoy_id = decoy.id

    await mgr.remove(decoy_id)

    result = await db.execute(
        select(DecoyServiceORM).where(DecoyServiceORM.id == decoy_id)
    )
    assert result.scalar_one_or_none() is None
    mock_docker.containers.get.assert_called_once_with("fake-container-id-1234")


# ---- API-level tests ----

@pytest.mark.asyncio
async def test_api_deploy_decoy(client, segment):
    resp = await client.post("/api/decoys", json={
        "segment_id": "seg-test-1",
        "ip_address": "10.0.1.60",
        "decoy_type": "echo_http",
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["segment_id"] == "seg-test-1"
    assert data["ip_address"] == "10.0.1.60"
    assert data["decoy_type"] == "echo_http"
    assert data["status"] == "running"


@pytest.mark.asyncio
async def test_api_list_decoys(client, db, segment):
    # Seed a decoy directly
    decoy = DecoyServiceORM(
        id=str(uuid.uuid4()),
        segment_id="seg-test-1",
        ip_address="10.0.1.70",
        decoy_type="icmp_responder",
        container_id="cid-abc",
        status="running",
        created_at=datetime.now(timezone.utc),
    )
    db.add(decoy)
    await db.commit()

    resp = await client.get("/api/decoys?segment_id=seg-test-1")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) >= 1
    assert any(d["decoy_type"] == "icmp_responder" for d in data)


@pytest.mark.asyncio
async def test_api_remove_decoy(client, db, segment):
    decoy = DecoyServiceORM(
        id=str(uuid.uuid4()),
        segment_id="seg-test-1",
        ip_address="10.0.1.80",
        decoy_type="echo_https",
        container_id="cid-xyz",
        status="running",
        created_at=datetime.now(timezone.utc),
    )
    db.add(decoy)
    await db.commit()

    resp = await client.delete(f"/api/decoys/{decoy.id}")
    assert resp.status_code == 204


@pytest.mark.asyncio
async def test_api_deploy_decoy_invalid_segment(client):
    resp = await client.post("/api/decoys", json={
        "segment_id": "nonexistent-segment",
        "ip_address": "10.0.1.99",
        "decoy_type": "echo_http",
    })
    assert resp.status_code == 404
