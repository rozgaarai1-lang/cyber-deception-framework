import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.vm_image import VMImageORM, VMImageCreate, VMImageResponse
from app.models.honeypot import HoneypotORM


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


@pytest.mark.asyncio
async def test_vm_image_crud(db):
    image = VMImageORM(
        id=str(uuid.uuid4()),
        os_template="ubuntu_22_04",
        image_path="/data/vm-images/ubuntu.qcow2",
        size_bytes=2147483648,
        checksum_sha256="abc123def456",
        status="ready",
        vcpus=2,
        memory_mb=2048,
    )
    db.add(image)
    await db.commit()
    result = await db.execute(select(VMImageORM))
    fetched = result.scalar_one()
    assert fetched.os_template == "ubuntu_22_04"
    assert fetched.image_path == "/data/vm-images/ubuntu.qcow2"
    assert fetched.size_bytes == 2147483648
    assert fetched.checksum_sha256 == "abc123def456"
    assert fetched.status == "ready"
    assert fetched.vcpus == 2
    assert fetched.memory_mb == 2048
    assert fetched.created_at is not None


@pytest.mark.asyncio
async def test_vm_image_response_from_orm(db):
    image = VMImageORM(
        id=str(uuid.uuid4()),
        os_template="centos_7",
        image_path="/data/vm-images/centos.qcow2",
    )
    db.add(image)
    await db.commit()
    resp = VMImageResponse.model_validate(image)
    assert resp.os_template == "centos_7"
    assert resp.size_bytes == 0
    assert resp.checksum_sha256 == ""
    assert resp.vcpus == 1
    assert resp.memory_mb == 1024


def test_vm_image_create_defaults():
    schema = VMImageCreate(
        os_template="debian_12",
        image_path="/data/vm-images/debian.qcow2",
    )
    assert schema.size_bytes == 0
    assert schema.checksum_sha256 == ""
    assert schema.status == "ready"
    assert schema.vcpus == 1
    assert schema.memory_mb == 1024


@pytest.mark.asyncio
async def test_honeypot_vm_deployment_mode(db):
    honeypot = HoneypotORM(
        id=str(uuid.uuid4()),
        segment_id="seg-1",
        service_type="cowrie-ssh",
        host_port=10022,
        container_image="cowrie/cowrie",
        deployment_mode="vm",
        vm_domain_name="cdf-honeypot-001",
    )
    db.add(honeypot)
    await db.commit()
    result = await db.execute(select(HoneypotORM))
    fetched = result.scalar_one()
    assert fetched.deployment_mode == "vm"
    assert fetched.vm_domain_name == "cdf-honeypot-001"
