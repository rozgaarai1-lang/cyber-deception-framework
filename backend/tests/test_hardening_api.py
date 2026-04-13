import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.hardening import HardeningProfileORM


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot
    import app.models.response
    import app.models.containment
    import app.models.enrichment
    import app.models.forensics
    import app.models.hardening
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
async def sample_profile(db):
    profile = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Ubuntu Web",
        os_template="ubuntu_22_04",
        hostname_pattern="web-{nn}",
        vendor_oui="dell",
        user_count=8,
        uptime_days=30,
    )
    db.add(profile)
    await db.commit()
    return profile


@pytest.mark.asyncio
async def test_list_profiles_empty(client):
    resp = await client.get("/api/hardening-profiles")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_create_profile(client):
    resp = await client.post("/api/hardening-profiles", json={
        "name": "CentOS DB",
        "os_template": "centos_7",
        "hostname_pattern": "db-{nn}",
        "vendor_oui": "hp",
        "user_count": 6,
        "uptime_days": 45,
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "CentOS DB"
    assert data["os_template"] == "centos_7"
    assert data["vendor_oui"] == "hp"


@pytest.mark.asyncio
async def test_create_profile_invalid_template(client):
    resp = await client.post("/api/hardening-profiles", json={
        "name": "Bad",
        "os_template": "arch_linux",
    })
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_get_profile(client, sample_profile):
    resp = await client.get(f"/api/hardening-profiles/{sample_profile.id}")
    assert resp.status_code == 200
    assert resp.json()["name"] == "Ubuntu Web"


@pytest.mark.asyncio
async def test_get_profile_not_found(client):
    resp = await client.get("/api/hardening-profiles/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_update_profile(client, sample_profile):
    resp = await client.put(f"/api/hardening-profiles/{sample_profile.id}", json={
        "name": "Ubuntu Web Updated",
        "uptime_days": 60,
    })
    assert resp.status_code == 200
    assert resp.json()["name"] == "Ubuntu Web Updated"
    assert resp.json()["uptime_days"] == 60


@pytest.mark.asyncio
async def test_delete_profile(client, sample_profile):
    resp = await client.delete(f"/api/hardening-profiles/{sample_profile.id}")
    assert resp.status_code == 204

    resp2 = await client.get(f"/api/hardening-profiles/{sample_profile.id}")
    assert resp2.status_code == 404


@pytest.mark.asyncio
async def test_list_os_templates(client):
    resp = await client.get("/api/hardening-profiles/templates")
    assert resp.status_code == 200
    templates = resp.json()
    assert "ubuntu_22_04" in templates
    assert "centos_7" in templates
