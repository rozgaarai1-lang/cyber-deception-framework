import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.hardening import HardeningProfileORM
from app.models.honeypot import HoneypotORM, SegmentORM
from app.services.honeypot_manager import HoneypotManager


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


@pytest_asyncio.fixture
async def segment(db):
    seg = SegmentORM(
        id="seg-hard-001",
        name="Hardened Segment",
        network_id="net-abc",
        subnet="172.20.1.0/24",
    )
    db.add(seg)
    await db.commit()
    return seg


@pytest_asyncio.fixture
async def hardening_profile(db):
    p = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Ubuntu Test",
        os_template="ubuntu_22_04",
        hostname_pattern="test-{nn}",
        vendor_oui="dell",
        user_count=5,
        uptime_days=14,
    )
    db.add(p)
    await db.commit()
    return p


@pytest.mark.asyncio
async def test_deploy_with_hardening(db, segment, hardening_profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))

    mock_docker = MagicMock()
    mock_container = MagicMock()
    mock_container.id = "container-hardened"
    mock_docker.containers.run.return_value = mock_container

    manager = HoneypotManager(mock_docker, db)
    honeypot = await manager.deploy(
        segment_id="seg-hard-001",
        service_type="ssh",
        hardening_profile_id=hardening_profile.id,
    )

    assert honeypot.hardening_profile_id == hardening_profile.id
    assert honeypot.status == "running"

    # Verify Docker was called with hardening params
    call_kwargs = mock_docker.containers.run.call_args
    assert call_kwargs is not None
    _, kwargs = call_kwargs
    assert "mac_address" in kwargs
    assert kwargs["mac_address"].startswith("D0:94:66:")
    assert "cap_drop" in kwargs
    assert "ALL" in kwargs["cap_drop"]
    assert "entrypoint" in kwargs
    assert kwargs["entrypoint"] == ["/bin/sh", "/cdf-init.sh"]
    assert "volumes" in kwargs
    assert kwargs["volumes"] is not None


@pytest.mark.asyncio
async def test_deploy_without_hardening(db, segment):
    mock_docker = MagicMock()
    mock_container = MagicMock()
    mock_container.id = "container-plain"
    mock_docker.containers.run.return_value = mock_container

    manager = HoneypotManager(mock_docker, db)
    honeypot = await manager.deploy(
        segment_id="seg-hard-001",
        service_type="ssh",
    )

    assert honeypot.hardening_profile_id is None
    call_kwargs = mock_docker.containers.run.call_args
    _, kwargs = call_kwargs
    assert "mac_address" not in kwargs
    assert "cap_drop" not in kwargs
