import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.auth import (
    APIKeyORM,
    APIKeyResponse,
    RegisterRequest,
    ROLE_HIERARCHY,
    UserORM,
    UserResponse,
    VALID_ROLES,
)
from app.models.database import Base


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_user_crud(db):
    user = UserORM(
        id=str(uuid.uuid4()),
        username="analyst01",
        email="analyst01@example.com",
        hashed_password="hashed_pw_placeholder",
        role="analyst",
    )
    db.add(user)
    await db.commit()
    result = await db.execute(select(UserORM).where(UserORM.username == "analyst01"))
    fetched = result.scalar_one()
    assert fetched.email == "analyst01@example.com"
    assert fetched.role == "analyst"
    assert fetched.is_active is True


@pytest.mark.asyncio
async def test_user_unique_username(db):
    u1 = UserORM(
        id=str(uuid.uuid4()),
        username="dupuser",
        email="a@example.com",
        hashed_password="hash1",
    )
    db.add(u1)
    await db.commit()
    u2 = UserORM(
        id=str(uuid.uuid4()),
        username="dupuser",
        email="b@example.com",
        hashed_password="hash2",
    )
    db.add(u2)
    with pytest.raises(Exception):
        await db.commit()


@pytest.mark.asyncio
async def test_api_key_crud(db):
    key = APIKeyORM(
        id=str(uuid.uuid4()),
        name="CI Pipeline Key",
        key_hash="sha256_placeholder",
        key_prefix="cdf_abc1",
        role="viewer",
        created_by="admin-user-id",
    )
    db.add(key)
    await db.commit()
    result = await db.execute(select(APIKeyORM).where(APIKeyORM.name == "CI Pipeline Key"))
    fetched = result.scalar_one()
    assert fetched.key_prefix == "cdf_abc1"
    assert fetched.role == "viewer"
    assert fetched.is_active is True


def test_role_hierarchy():
    assert ROLE_HIERARCHY["commander"] > ROLE_HIERARCHY["responder"]
    assert ROLE_HIERARCHY["responder"] > ROLE_HIERARCHY["analyst"]
    assert ROLE_HIERARCHY["analyst"] > ROLE_HIERARCHY["viewer"]


def test_valid_roles():
    assert VALID_ROLES == {"viewer", "analyst", "responder", "commander"}


def test_user_response_schema():
    now = datetime.now(timezone.utc)
    resp = UserResponse.model_validate({
        "id": "u1",
        "username": "testuser",
        "email": "test@example.com",
        "role": "responder",
        "is_active": True,
        "created_at": now,
        "last_login_at": None,
    })
    assert resp.username == "testuser"
    assert resp.role == "responder"
    assert resp.last_login_at is None


def test_register_request_validates_role():
    req = RegisterRequest(
        username="newuser",
        email="new@example.com",
        password="StrongPass1!xx",
        role="commander",
    )
    assert req.role == "commander"

    with pytest.raises(ValidationError):
        RegisterRequest(
            username="newuser",
            email="new@example.com",
            password="StrongPass1!xx",
            role="superadmin",
        )
