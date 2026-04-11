import pytest
import pytest_asyncio
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.auth import UserORM
from app.models.database import Base
from app.services.auth_service import AuthService


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def svc(db_session: AsyncSession):
    return AuthService(db_session)


def _make_svc() -> AuthService:
    """Create an AuthService without a DB session (for pure/sync tests)."""
    s = AuthService.__new__(AuthService)
    return s


# ---------------------------------------------------------------------------
# 1-4: Pure / sync tests (no DB)
# ---------------------------------------------------------------------------

def test_hash_and_verify_password():
    svc = _make_svc()
    hashed = svc.hash_password("secret123")
    assert hashed != "secret123"
    assert svc.verify_password("secret123", hashed) is True
    assert svc.verify_password("wrong", hashed) is False


def test_create_access_token():
    svc = _make_svc()
    token = svc.create_access_token("user-1", "analyst")
    payload = svc.decode_token(token)
    assert payload is not None
    assert payload["sub"] == "user-1"
    assert payload["role"] == "analyst"
    assert payload["type"] == "access"


def test_create_refresh_token():
    svc = _make_svc()
    token = svc.create_refresh_token("user-2")
    payload = svc.decode_token(token)
    assert payload is not None
    assert payload["sub"] == "user-2"
    assert payload["type"] == "refresh"
    assert "role" not in payload


def test_decode_invalid_token():
    svc = _make_svc()
    assert svc.decode_token("garbage.token.value") is None


# ---------------------------------------------------------------------------
# 5-11: Async / DB tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_register_user(svc: AuthService):
    user = await svc.register("alice", "alice@example.com", "pa$$word", "analyst")
    assert user.username == "alice"
    assert user.role == "analyst"
    assert user.hashed_password != "pa$$word"


@pytest.mark.asyncio
async def test_register_duplicate_username(svc: AuthService):
    await svc.register("bob", "bob@example.com", "pass1", "viewer")
    with pytest.raises(ValueError, match="already exists"):
        await svc.register("bob", "bob2@example.com", "pass2", "viewer")


@pytest.mark.asyncio
async def test_authenticate_success(svc: AuthService):
    await svc.register("carol", "carol@example.com", "correct-horse", "responder")
    user = await svc.authenticate("carol", "correct-horse")
    assert user is not None
    assert user.username == "carol"
    assert user.last_login_at is not None


@pytest.mark.asyncio
async def test_authenticate_wrong_password(svc: AuthService):
    await svc.register("dave", "dave@example.com", "realpass", "viewer")
    assert await svc.authenticate("dave", "wrongpass") is None


@pytest.mark.asyncio
async def test_authenticate_inactive_user(svc: AuthService, db_session: AsyncSession):
    user = await svc.register("eve", "eve@example.com", "pass", "viewer")
    user.is_active = False
    await db_session.commit()
    assert await svc.authenticate("eve", "pass") is None


@pytest.mark.asyncio
async def test_seed_admin(svc: AuthService, db_session: AsyncSession):
    await svc.seed_default_admin()
    result = await db_session.execute(select(UserORM).where(UserORM.username == "admin"))
    admin = result.scalar_one_or_none()
    assert admin is not None
    assert admin.role == "commander"


@pytest.mark.asyncio
async def test_seed_admin_idempotent(svc: AuthService, db_session: AsyncSession):
    await svc.seed_default_admin()
    await svc.seed_default_admin()
    result = await db_session.execute(select(func.count()).select_from(UserORM))
    count = result.scalar()
    assert count == 1
