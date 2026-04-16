import uuid

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.honeypot import CredentialBaitORM
from app.services.credential_manager import CredentialManager


@pytest_asyncio.fixture
async def async_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


async def _create_bait(db: AsyncSession, username: str, password: str, service_type: str) -> str:
    bait_id = str(uuid.uuid4())
    bait = CredentialBaitORM(
        id=bait_id,
        username=username,
        password=password,
        service_type=service_type,
        source_description="test bait",
        times_used=0,
    )
    db.add(bait)
    await db.commit()
    return bait_id


@pytest.mark.asyncio
async def test_build_injection_env_vars(async_db):
    mgr = CredentialManager(async_db)
    id1 = await _create_bait(async_db, "admin", "p@ss1", "ssh")
    id2 = await _create_bait(async_db, "root", "toor", "http")

    env = await mgr.build_injection_env([id1, id2])

    assert env["HONEYPOT_CRED_0_USER"] == "admin"
    assert env["HONEYPOT_CRED_0_PASS"] == "p@ss1"
    assert env["HONEYPOT_CRED_0_SVC"] == "ssh"
    assert env["HONEYPOT_CRED_1_USER"] == "root"
    assert env["HONEYPOT_CRED_1_PASS"] == "toor"
    assert env["HONEYPOT_CRED_1_SVC"] == "http"
    assert env["HONEYPOT_CRED_COUNT"] == "2"


@pytest.mark.asyncio
async def test_build_injection_env_empty_list(async_db):
    mgr = CredentialManager(async_db)
    env = await mgr.build_injection_env([])
    assert env == {}


@pytest.mark.asyncio
async def test_build_injection_env_missing_bait_skipped(async_db):
    mgr = CredentialManager(async_db)
    id1 = await _create_bait(async_db, "admin", "secret", "ssh")
    missing_id = str(uuid.uuid4())

    env = await mgr.build_injection_env([id1, missing_id])

    assert env["HONEYPOT_CRED_0_USER"] == "admin"
    assert env["HONEYPOT_CRED_COUNT"] == "1"
    assert "HONEYPOT_CRED_1_USER" not in env


@pytest.mark.asyncio
async def test_generate_authorized_keys(async_db):
    mgr = CredentialManager(async_db)
    id1 = await _create_bait(async_db, "deploy", "key123", "ssh")
    # Non-SSH bait should be excluded
    id2 = await _create_bait(async_db, "webuser", "pass", "http")

    keys = await mgr.generate_authorized_keys([id1, id2])

    assert "ssh-ed25519" in keys
    assert "deploy@workstation" in keys
    assert "webuser" not in keys


@pytest.mark.asyncio
async def test_generate_htpasswd(async_db):
    mgr = CredentialManager(async_db)
    id1 = await _create_bait(async_db, "webadmin", "hunter2", "http")
    # Non-HTTP bait should be excluded
    id2 = await _create_bait(async_db, "sshuser", "pass", "ssh")

    htpasswd = await mgr.generate_htpasswd([id1, id2])

    assert "webadmin:" in htpasswd
    assert "{SHA}" in htpasswd
    assert "sshuser" not in htpasswd
