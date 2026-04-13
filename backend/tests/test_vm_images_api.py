import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.core.security import get_current_user, CurrentUser
from app.main import app as real_app


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
    import app.models.vm_image
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def client(db):
    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")

    async def override_db():
        yield db

    real_app.dependency_overrides[get_current_user] = override_auth
    real_app.dependency_overrides[get_db] = override_db
    transport = ASGITransport(app=real_app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    real_app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_list_images_empty(client):
    resp = await client.get("/api/vm-images")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_register_image(client):
    payload = {
        "os_template": "ubuntu_22_04",
        "image_path": "/tmp/golden/ubuntu.qcow2",
        "vcpus": 2,
        "memory_mb": 2048,
    }
    resp = await client.post("/api/vm-images", json=payload)
    assert resp.status_code == 201
    data = resp.json()
    assert data["os_template"] == "ubuntu_22_04"
    assert "ubuntu.qcow2" in data["image_path"]
    assert data["vcpus"] == 2
    assert data["memory_mb"] == 2048
    assert data["status"] == "ready"
    assert "id" in data


@pytest.mark.asyncio
async def test_get_image(client):
    # Create first
    payload = {
        "os_template": "centos_7",
        "image_path": "/tmp/golden/centos.qcow2",
    }
    create_resp = await client.post("/api/vm-images", json=payload)
    image_id = create_resp.json()["id"]

    # Get by id
    resp = await client.get(f"/api/vm-images/{image_id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == image_id
    assert resp.json()["os_template"] == "centos_7"


@pytest.mark.asyncio
async def test_get_image_not_found(client):
    resp = await client.get("/api/vm-images/nonexistent-id")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_update_image(client):
    # Create first
    payload = {
        "os_template": "debian_12",
        "image_path": "/tmp/golden/debian.qcow2",
        "vcpus": 1,
        "memory_mb": 1024,
    }
    create_resp = await client.post("/api/vm-images", json=payload)
    image_id = create_resp.json()["id"]

    # Update
    update_payload = {"vcpus": 4, "memory_mb": 4096}
    resp = await client.put(f"/api/vm-images/{image_id}", json=update_payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["vcpus"] == 4
    assert data["memory_mb"] == 4096
    # Unchanged fields preserved
    assert data["os_template"] == "debian_12"


@pytest.mark.asyncio
async def test_delete_image(client):
    # Create first
    payload = {
        "os_template": "ubuntu_22_04",
        "image_path": "/tmp/golden/ubuntu2.qcow2",
    }
    create_resp = await client.post("/api/vm-images", json=payload)
    image_id = create_resp.json()["id"]

    # Delete
    resp = await client.delete(f"/api/vm-images/{image_id}")
    assert resp.status_code == 204

    # Confirm gone
    resp = await client.get(f"/api/vm-images/{image_id}")
    assert resp.status_code == 404
