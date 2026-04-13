"""Tests for the VM image registry service."""

import uuid

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.hardening import HardeningProfileORM
from app.models.vm_image import VMImageORM
from app.services.vm_image_registry import VMImageRegistry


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


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _make_profile(os_template: str = "ubuntu_22_04", **kwargs) -> HardeningProfileORM:
    defaults = dict(
        id=str(uuid.uuid4()),
        name="Test Profile",
        os_template=os_template,
        hostname_pattern="test-srv-{nn}",
        vendor_oui="dell",
        user_count=8,
        uptime_days=30,
        timezone="America/New_York",
        extra_config="{}",
    )
    defaults.update(kwargs)
    return HardeningProfileORM(**defaults)


# ------------------------------------------------------------------
# Tests
# ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_image_for_template(db):
    """Register an image, then query it back by template."""
    registry = VMImageRegistry(db)
    image = await registry.register_image("ubuntu_22_04", "/fake/ubuntu.qcow2")
    found = await registry.get_image_for_template("ubuntu_22_04")
    assert found is not None
    assert found.id == image.id
    assert found.os_template == "ubuntu_22_04"


@pytest.mark.asyncio
async def test_get_image_returns_none_for_missing(db):
    """Querying a nonexistent template returns None."""
    registry = VMImageRegistry(db)
    assert await registry.get_image_for_template("nonexistent") is None


@pytest.mark.asyncio
async def test_register_image(db, tmp_path):
    """Register with a real file — checksum and size are computed."""
    img_file = tmp_path / "golden.qcow2"
    img_file.write_bytes(b"FAKE QCOW2 DATA FOR TESTING")

    registry = VMImageRegistry(db)
    image = await registry.register_image("debian_12", str(img_file), vcpus=2, memory_mb=2048)

    assert image.status == "ready"
    assert image.size_bytes == len(b"FAKE QCOW2 DATA FOR TESTING")
    assert len(image.checksum_sha256) == 64  # hex SHA-256
    assert image.vcpus == 2
    assert image.memory_mb == 2048


@pytest.mark.asyncio
async def test_clone_image_dev_fallback(db, tmp_path, monkeypatch):
    """Without qemu-img, a placeholder file is created."""
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))

    registry = VMImageRegistry(db)
    clone = await registry.clone_image("/fake/base.qcow2", "hp-001")

    assert clone.exists()
    assert "PLACEHOLDER" in clone.read_text()
    assert "hp-001" in str(clone.parent)


@pytest.mark.asyncio
async def test_prepare_vm_disk(db, tmp_path, monkeypatch):
    """Full flow: profile + golden image -> cloned disk + cloud-init."""
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))

    # Seed a profile and golden image
    profile = _make_profile()
    db.add(profile)

    img_file = tmp_path / "golden.qcow2"
    img_file.write_bytes(b"GOLDEN")
    image = VMImageORM(
        id=str(uuid.uuid4()),
        os_template="ubuntu_22_04",
        image_path=str(img_file),
        size_bytes=6,
        checksum_sha256="aaa",
        status="ready",
    )
    db.add(image)
    await db.commit()

    registry = VMImageRegistry(db)
    disk_path, ci_path, img_orm = await registry.prepare_vm_disk("hp-100", profile.id)

    assert disk_path.exists()
    # cloud-init produces either an ISO or a fallback dir
    assert ci_path.exists()
    assert img_orm.id == image.id


@pytest.mark.asyncio
async def test_prepare_vm_disk_missing_profile(db, tmp_path, monkeypatch):
    """ValueError when hardening profile does not exist."""
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))
    registry = VMImageRegistry(db)
    with pytest.raises(ValueError, match="Hardening profile not found"):
        await registry.prepare_vm_disk("hp-999", "nonexistent-profile-id")


@pytest.mark.asyncio
async def test_prepare_vm_disk_missing_image(db, tmp_path, monkeypatch):
    """ValueError when no golden image exists for the template."""
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))

    profile = _make_profile(os_template="centos_7")
    db.add(profile)
    await db.commit()

    registry = VMImageRegistry(db)
    with pytest.raises(ValueError, match="No ready golden image"):
        await registry.prepare_vm_disk("hp-888", profile.id)


@pytest.mark.asyncio
async def test_cleanup_removes_artifacts(db, tmp_path, monkeypatch):
    """After prepare + cleanup, instance directory is gone."""
    monkeypatch.setattr("app.services.vm_image_registry.settings.vm_instance_dir", str(tmp_path))

    # Seed profile + image
    profile = _make_profile()
    db.add(profile)

    img_file = tmp_path / "golden.qcow2"
    img_file.write_bytes(b"GOLDEN")
    image = VMImageORM(
        id=str(uuid.uuid4()),
        os_template="ubuntu_22_04",
        image_path=str(img_file),
        size_bytes=6,
        checksum_sha256="bbb",
        status="ready",
    )
    db.add(image)
    await db.commit()

    registry = VMImageRegistry(db)
    disk_path, ci_path, _ = await registry.prepare_vm_disk("hp-cleanup", profile.id)
    instance_dir = tmp_path / "hp-cleanup"
    assert instance_dir.exists()

    await registry.cleanup("hp-cleanup")
    assert not instance_dir.exists()
