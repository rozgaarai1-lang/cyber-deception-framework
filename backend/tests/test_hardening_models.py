import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.hardening import (
    HardeningProfileORM,
    HardeningProfileCreate,
    HardeningProfileResponse,
    DockerHardeningConfig,
    VALID_OS_TEMPLATES,
    VALID_VENDOR_OUIS,
)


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


@pytest.mark.asyncio
async def test_hardening_profile_crud(db):
    profile = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Ubuntu Web Server",
        os_template="ubuntu_22_04",
        hostname_pattern="web-{nn}",
        vendor_oui="dell",
        user_count=8,
        uptime_days=30,
    )
    db.add(profile)
    await db.commit()
    from sqlalchemy import select
    result = await db.execute(select(HardeningProfileORM))
    fetched = result.scalar_one()
    assert fetched.name == "Ubuntu Web Server"
    assert fetched.os_template == "ubuntu_22_04"


@pytest.mark.asyncio
async def test_hardening_profile_response_parses_json(db):
    profile = HardeningProfileORM(
        id=str(uuid.uuid4()),
        name="Test",
        os_template="centos_7",
        extra_config='{"custom_key": "value"}',
    )
    db.add(profile)
    await db.commit()
    resp = HardeningProfileResponse.model_validate(profile)
    assert resp.extra_config == {"custom_key": "value"}


def test_create_schema_validates_os_template():
    with pytest.raises(ValueError, match="os_template"):
        HardeningProfileCreate(name="x", os_template="invalid_os")


def test_create_schema_validates_vendor_oui():
    with pytest.raises(ValueError, match="vendor_oui"):
        HardeningProfileCreate(name="x", os_template="ubuntu_22_04", vendor_oui="invalid")


def test_create_schema_validates_user_count():
    with pytest.raises(ValueError, match="user_count"):
        HardeningProfileCreate(name="x", os_template="ubuntu_22_04", user_count=2)


def test_docker_hardening_config():
    config = DockerHardeningConfig(
        mac_address="D0:94:66:A3:1F:82",
        volumes={"/tmp/etc-passwd": {"bind": "/etc/passwd", "mode": "ro"}},
        entrypoint=["/bin/sh", "/cdf-init.sh"],
        cap_add=["NET_BIND_SERVICE"],
        cap_drop=["ALL"],
        environment={"LANG": "en_US.UTF-8"},
    )
    assert config.mac_address == "D0:94:66:A3:1F:82"
    assert config.cap_drop == ["ALL"]


def test_load_template():
    from app.services.os_templates import load_template, list_templates
    templates = list_templates()
    assert "ubuntu_22_04" in templates
    assert "centos_7" in templates
    assert "debian_12" in templates
    assert "windows_server_2019" in templates

    t = load_template("ubuntu_22_04")
    assert t["os_id"] == "ubuntu"
    assert t["kernel_version"] == "5.15.0-91-generic"
    assert len(t["system_users"]) > 10


def test_load_template_not_found():
    from app.services.os_templates import load_template
    import pytest
    with pytest.raises(FileNotFoundError):
        load_template("nonexistent_os")
