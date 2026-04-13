"""Tests for the VM lifecycle manager."""

import uuid
from pathlib import Path
from xml.etree import ElementTree

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.honeypot import HoneypotORM, SegmentORM
from app.services.vm_manager import VMManager, _build_domain_xml, is_vm_capable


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
# Tests
# ------------------------------------------------------------------


def test_build_domain_xml():
    """Verify generated XML contains correct name, vcpus, memory, MAC, bridge,
    virtio channel, and cloud-init disk."""
    xml_str = _build_domain_xml(
        name="cdf-test-vm",
        vcpus=2,
        memory_mb=2048,
        disk_path="/var/lib/cdf/disk.qcow2",
        cloud_init_path="/var/lib/cdf/cloud-init.iso",
        mac_address="02:aa:bb:cc:dd:ee",
        network_bridge="br-segment1",
        virtio_socket_path="/var/run/cdf/test.sock",
    )

    root = ElementTree.fromstring(xml_str)

    # Domain type and name
    assert root.attrib["type"] == "kvm"
    assert root.findtext("name") == "cdf-test-vm"

    # vCPUs and memory
    assert root.findtext("vcpu") == "2"
    memory_el = root.find("memory")
    assert memory_el is not None
    assert memory_el.text == str(2048 * 1024)
    assert memory_el.attrib["unit"] == "KiB"

    # Disks
    disks = root.findall(".//devices/disk")
    assert len(disks) == 2

    # Primary virtio disk
    primary = [d for d in disks if d.attrib.get("device") == "disk"][0]
    assert primary.find("source").attrib["file"] == "/var/lib/cdf/disk.qcow2"
    assert primary.find("target").attrib["bus"] == "virtio"
    assert primary.find("driver").attrib["type"] == "qcow2"

    # Cloud-init CDROM
    cdrom = [d for d in disks if d.attrib.get("device") == "cdrom"][0]
    assert cdrom.find("source").attrib["file"] == "/var/lib/cdf/cloud-init.iso"
    assert cdrom.find("readonly") is not None

    # Network bridge interface with MAC
    iface = root.find(".//devices/interface")
    assert iface is not None
    assert iface.attrib["type"] == "bridge"
    assert iface.find("mac").attrib["address"] == "02:aa:bb:cc:dd:ee"
    assert iface.find("source").attrib["bridge"] == "br-segment1"
    assert iface.find("model").attrib["type"] == "virtio"

    # Virtio-serial channel for guest agent
    channel = root.find(".//devices/channel")
    assert channel is not None
    assert channel.attrib["type"] == "unix"
    assert channel.find("source").attrib["path"] == "/var/run/cdf/test.sock"
    assert channel.find("target").attrib["name"] == "org.qemu.guest_agent.0"


def test_is_vm_capable_returns_false_on_windows():
    """On Windows (or any non-Linux), is_vm_capable must return False."""
    import platform

    if platform.system() != "Linux":
        assert is_vm_capable() is False
    else:
        # On Linux without KVM this may still be False, but that's fine
        pass


@pytest.mark.asyncio
async def test_deploy_fails_without_kvm(db, monkeypatch):
    """When is_vm_capable returns False, deploy raises RuntimeError."""
    monkeypatch.setattr("app.services.vm_manager.is_vm_capable", lambda: False)

    manager = VMManager(db)
    with pytest.raises(RuntimeError, match="VM deployment requires Linux"):
        await manager.deploy("seg-1", "ssh", "profile-1")


@pytest.mark.asyncio
async def test_deploy_fails_missing_segment(db, monkeypatch):
    """When is_vm_capable is True but segment doesn't exist, deploy raises ValueError."""
    monkeypatch.setattr("app.services.vm_manager.is_vm_capable", lambda: True)

    manager = VMManager(db)
    with pytest.raises(ValueError, match="Segment .* not found"):
        await manager.deploy("nonexistent-segment", "ssh", "profile-1")


@pytest.mark.asyncio
async def test_remove_cleans_up(db, tmp_path, monkeypatch):
    """Create a HoneypotORM record + fake files, call remove, verify DB record
    and files are gone."""
    # Monkeypatch settings so artifact dirs use tmp_path
    socket_dir = tmp_path / "sockets"
    socket_dir.mkdir()
    instance_dir = tmp_path / "instances"
    instance_dir.mkdir()

    monkeypatch.setattr(
        "app.services.vm_manager.settings.vm_agent_socket_dir", str(socket_dir)
    )
    monkeypatch.setattr(
        "app.services.vm_image_registry.settings.vm_instance_dir", str(instance_dir)
    )
    # Disable libvirt calls in remove
    monkeypatch.setattr("app.services.vm_manager.LIBVIRT_AVAILABLE", False)

    honeypot_id = str(uuid.uuid4())

    # Create fake socket file
    sock_file = socket_dir / f"{honeypot_id}.sock"
    sock_file.write_text("fake-socket")

    # Create fake instance directory (as cleanup would remove)
    hp_instance_dir = instance_dir / honeypot_id
    hp_instance_dir.mkdir()
    (hp_instance_dir / "disk.qcow2").write_text("fake-disk")

    # Insert HoneypotORM record
    honeypot = HoneypotORM(
        id=honeypot_id,
        container_id=None,
        segment_id="seg-1",
        service_type="ssh",
        status="stopped",
        host_port=0,
        container_image="vm:ubuntu_22_04",
        deployment_mode="vm",
        vm_domain_name=f"cdf-{honeypot_id[:12]}",
    )
    db.add(honeypot)
    await db.commit()

    # Call remove
    manager = VMManager(db)
    await manager.remove(honeypot_id)

    # Verify socket is gone
    assert not sock_file.exists()

    # Verify instance dir is gone
    assert not hp_instance_dir.exists()

    # Verify DB record is gone
    from sqlalchemy import select as sa_select

    result = await db.execute(
        sa_select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
    )
    assert result.scalar_one_or_none() is None
