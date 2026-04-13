import re
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.hardening import HardeningProfileORM
from app.services.hardening_service import HardeningService, HARDENING_BASE_DIR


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
async def profile(db):
    p = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Test Ubuntu",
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
async def test_prepare_returns_valid_config(db, profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    svc = HardeningService(db)
    config = await svc.prepare("hp-test-001", profile.id, "ssh")

    # MAC address format: XX:XX:XX:XX:XX:XX
    assert re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", config.mac_address)
    # Dell OUI prefix
    assert config.mac_address.startswith("D0:94:66:")

    assert len(config.volumes) > 10
    assert config.entrypoint == ["/bin/sh", "/cdf-init.sh"]
    assert "ALL" in config.cap_drop
    assert "NET_BIND_SERVICE" in config.cap_add
    assert config.environment["LANG"] == "en_US.UTF-8"


@pytest.mark.asyncio
async def test_prepare_ics_gets_net_raw(db, profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    svc = HardeningService(db)
    config = await svc.prepare("hp-test-002", profile.id, "ics")
    assert "NET_RAW" in config.cap_add


@pytest.mark.asyncio
async def test_prepare_hp_oui(db, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    p = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="HP Server",
        os_template="centos_7",
        vendor_oui="hp",
        user_count=5,
        uptime_days=7,
    )
    db.add(p)
    await db.commit()

    svc = HardeningService(db)
    config = await svc.prepare("hp-test-003", p.id, "ssh")
    assert config.mac_address.startswith("3C:D9:2B:")


@pytest.mark.asyncio
async def test_prepare_non_linux_skips_proc(db, profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    monkeypatch.setattr("app.services.hardening_service.is_linux_host", lambda: False)
    svc = HardeningService(db)
    config = await svc.prepare("hp-test-004", profile.id, "ssh")

    container_paths = [v["bind"] for v in config.volumes.values()]
    assert "/proc/1/cgroup" not in container_paths
    assert "/proc/version" not in container_paths
    # Non-proc mounts should still be present
    assert "/etc/passwd" in container_paths
    assert "/etc/os-release" in container_paths


@pytest.mark.asyncio
async def test_prepare_profile_not_found(db, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    svc = HardeningService(db)
    with pytest.raises(ValueError, match="not found"):
        await svc.prepare("hp-test-005", "nonexistent", "ssh")


@pytest.mark.asyncio
async def test_cleanup_removes_directory(db, profile, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.hardening_service.HARDENING_BASE_DIR", str(tmp_path))
    svc = HardeningService(db)
    await svc.prepare("hp-test-006", profile.id, "ssh")
    assert (tmp_path / "hp-test-006").exists()
    svc.cleanup("hp-test-006")
    assert not (tmp_path / "hp-test-006").exists()


@pytest.mark.asyncio
async def test_cleanup_nonexistent_is_noop(db):
    svc = HardeningService(db)
    svc.cleanup("nonexistent-id")  # Should not raise
