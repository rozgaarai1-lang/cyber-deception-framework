"""Tests for the tenants API router."""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from unittest.mock import MagicMock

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
import app.models.tenant  # noqa: F401

from app.core.security import get_current_user, CurrentUser
from app.models.tenant import TenantORM


def _superadmin():
    return CurrentUser(id="sa1", username="superadmin", role="superadmin", tenant_id=None)


def _tenant_user():
    return CurrentUser(id="u1", username="analyst", role="analyst", tenant_id="t1")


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
def app_superadmin(db):
    from app.main import app as real_app

    async def override_get_db():
        yield db

    mock_docker = MagicMock()
    mock_docker.networks = MagicMock()
    mock_docker.containers = MagicMock()

    real_app.dependency_overrides[get_db] = override_get_db
    real_app.dependency_overrides[get_current_user] = lambda: _superadmin()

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


@pytest.fixture
def app_tenant_user(db):
    from app.main import app as real_app

    async def override_get_db():
        yield db

    mock_docker = MagicMock()
    mock_docker.networks = MagicMock()
    mock_docker.containers = MagicMock()

    real_app.dependency_overrides[get_db] = override_get_db
    real_app.dependency_overrides[get_current_user] = lambda: _tenant_user()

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
async def client_sa(app_superadmin):
    async with AsyncClient(transport=ASGITransport(app=app_superadmin), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def client_tenant(app_tenant_user):
    async with AsyncClient(transport=ASGITransport(app=app_tenant_user), base_url="http://test") as c:
        yield c


@pytest.mark.asyncio
async def test_create_tenant(client_sa):
    resp = await client_sa.post("/api/tenants", json={"name": "Acme Corp", "slug": "acme"})
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "Acme Corp"
    assert data["slug"] == "acme"
    assert data["enabled"] is True
    assert "id" in data


@pytest.mark.asyncio
async def test_list_tenants(client_sa, db):
    from datetime import datetime, timezone
    t1 = TenantORM(id="t-1", name="Tenant A", slug="tenant-a", enabled=True, created_at=datetime.now(timezone.utc))
    t2 = TenantORM(id="t-2", name="Tenant B", slug="tenant-b", enabled=True, created_at=datetime.now(timezone.utc))
    db.add(t1)
    db.add(t2)
    await db.commit()

    resp = await client_sa.get("/api/tenants")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) >= 2
    slugs = {t["slug"] for t in data}
    assert "tenant-a" in slugs
    assert "tenant-b" in slugs


@pytest.mark.asyncio
async def test_get_tenant(client_sa, db):
    from datetime import datetime, timezone
    t = TenantORM(id="t-get", name="GetMe", slug="get-me", enabled=True, created_at=datetime.now(timezone.utc))
    db.add(t)
    await db.commit()

    resp = await client_sa.get("/api/tenants/t-get")
    assert resp.status_code == 200
    assert resp.json()["name"] == "GetMe"


@pytest.mark.asyncio
async def test_update_tenant(client_sa, db):
    from datetime import datetime, timezone
    t = TenantORM(id="t-upd", name="Old", slug="upd", enabled=True, created_at=datetime.now(timezone.utc))
    db.add(t)
    await db.commit()

    resp = await client_sa.put("/api/tenants/t-upd", json={"name": "New Name"})
    assert resp.status_code == 200
    assert resp.json()["name"] == "New Name"


@pytest.mark.asyncio
async def test_disable_tenant(client_sa, db):
    from datetime import datetime, timezone
    t = TenantORM(id="t-dis", name="ToDisable", slug="dis", enabled=True, created_at=datetime.now(timezone.utc))
    db.add(t)
    await db.commit()

    resp = await client_sa.delete("/api/tenants/t-dis")
    assert resp.status_code == 200
    assert resp.json()["enabled"] is False


@pytest.mark.asyncio
async def test_tenant_user_forbidden(client_tenant):
    resp = await client_tenant.get("/api/tenants")
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_seed_admin(client_sa, db):
    from datetime import datetime, timezone
    t = TenantORM(id="t-seed", name="Seed", slug="seed", enabled=True, created_at=datetime.now(timezone.utc))
    db.add(t)
    await db.commit()

    resp = await client_sa.post(
        "/api/tenants/t-seed/seed-admin",
        json={"username": "tenant-admin", "email": "ta@cdf.local", "password": "Str0ng!Pass"},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["username"] == "tenant-admin"
    assert data["role"] == "commander"
    assert data["tenant_id"] == "t-seed"
