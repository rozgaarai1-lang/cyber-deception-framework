import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.models.auth import APIKeyORM
from app.models.database import Base
from app.services.api_key_service import APIKeyService


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async_session = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with async_session() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_create_api_key(db_session: AsyncSession):
    svc = APIKeyService(db_session)
    key_orm, plaintext = await svc.create("test-key", "analyst", "user-1")

    assert key_orm.name == "test-key"
    assert key_orm.role == "analyst"
    assert key_orm.key_prefix.startswith("cdf_")
    assert len(plaintext) > 20


@pytest.mark.asyncio
async def test_validate_api_key_success(db_session: AsyncSession):
    svc = APIKeyService(db_session)
    key_orm, plaintext = await svc.create("val-key", "viewer", "user-1")

    validated = await svc.validate(plaintext)
    assert validated is not None
    assert validated.name == "val-key"
    assert validated.last_used_at is not None


@pytest.mark.asyncio
async def test_validate_api_key_invalid(db_session: AsyncSession):
    svc = APIKeyService(db_session)
    result = await svc.validate("totally-bogus-key-value")
    assert result is None


@pytest.mark.asyncio
async def test_validate_inactive_key(db_session: AsyncSession):
    svc = APIKeyService(db_session)
    key_orm, plaintext = await svc.create("inactive-key", "viewer", "user-1")

    key_orm.is_active = False
    await db_session.commit()

    result = await svc.validate(plaintext)
    assert result is None


@pytest.mark.asyncio
async def test_list_keys(db_session: AsyncSession):
    svc = APIKeyService(db_session)
    await svc.create("key-a", "viewer", "user-1")
    await svc.create("key-b", "analyst", "user-2")

    keys = await svc.list_all()
    assert len(keys) == 2


@pytest.mark.asyncio
async def test_list_keys_by_creator(db_session: AsyncSession):
    svc = APIKeyService(db_session)
    await svc.create("key-a", "viewer", "user-1")
    await svc.create("key-b", "analyst", "user-2")

    keys = await svc.list_by_creator("user-1")
    assert len(keys) == 1
    assert keys[0].name == "key-a"


@pytest.mark.asyncio
async def test_revoke_key(db_session: AsyncSession):
    svc = APIKeyService(db_session)
    key_orm, _ = await svc.create("revoke-me", "viewer", "user-1")

    await svc.revoke(key_orm.id)

    keys = await svc.list_all()
    assert len(keys) == 0
